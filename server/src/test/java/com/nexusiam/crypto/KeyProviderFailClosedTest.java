package com.nexusiam.crypto;

import com.nexusiam.common.util.CodecUtils;
import org.bouncycastle.jce.provider.BouncyCastleProvider;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;
import org.springframework.test.util.ReflectionTestUtils;

import javax.crypto.Cipher;
import javax.crypto.SecretKey;
import javax.crypto.spec.GCMParameterSpec;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.SecureRandom;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

/**
 * KEK 文件与 DEK 长度：两者都决定库里已有的 {@code *_cipher} 能否解密。
 *
 * <p>KEK 是包裹所有租户 DEK 的那一层。长度非法的 KEK 文件必须拒绝启动，不得用新随机密钥覆盖：
 * 覆盖后 {@code nxi_master_key.key_cipher} 全部解封失败，以这些 DEK 加密的业务列永久不可读，
 * 无备份时为不可逆的数据丢失。错误挂载或一次损坏的落盘即可触发，且现象在下次重启才出现。
 * 因此断言重点是<b>抛出异常后磁盘字节完全不变</b>：拒绝启动可恢复，覆盖密钥不可恢复。</p>
 *
 * <p>另一项断言是 {@code generateDek} 的长度：AES 256 位、SM4 128 位。存量 128 位 AES DEK 的
 * 封装/解封兼容性由 {@code MasterKeyRepositoryCompatTest} 覆盖。</p>
 */
class KeyProviderFailClosedTest {

    private static final String TEST_MASTER_KEY = "unit-test-master-key-not-for-production";

    @TempDir
    Path tempDir;

    @ParameterizedTest(name = "[{index}] KEK 文件 {0} 字节")
    @ValueSource(ints = {0, 1, 16, 31, 33, 64})
    @DisplayName("已存在的 KEK 文件长度不是 32 字节：拒绝启动，且绝不覆盖那份字节")
    void wrongLengthKekFileRefusesStartupAndIsNeverOverwritten(int length) throws Exception {
        Path kekFile = tempDir.resolve("kek.bin");
        byte[] original = new byte[length];
        new SecureRandom().nextBytes(original);
        Files.write(kekFile, original);
        KeyProvider provider = provider(kekFile, "");

        assertThatThrownBy(provider::init)
                .isInstanceOf(IllegalStateException.class)
                .hasMessageContaining("invalid length " + length)
                .hasMessageContaining("expected 32 bytes");

        assertThat(Files.readAllBytes(kekFile))
                .as("覆盖 KEK 会使库中所有 *_cipher 永久无法解密，拒绝启动优于覆盖")
                .isEqualTo(original);
        assertThat(provider.kek()).isNull();
    }

    @Test
    @DisplayName("合法的 32 字节 KEK 文件原样使用：不重新生成，也不改动文件")
    void validKekFileIsUsedVerbatim() throws Exception {
        Path kekFile = tempDir.resolve("kek.bin");
        byte[] original = CodecUtils.randomBytes(32);
        Files.write(kekFile, original);
        KeyProvider provider = provider(kekFile, "");

        provider.init();

        assertThat(provider.kek().getEncoded()).isEqualTo(original);
        assertThat(provider.kek().getAlgorithm()).isEqualTo("AES");
        assertThat(Files.readAllBytes(kekFile)).isEqualTo(original);
    }

    @Test
    @DisplayName("文件不存在时才生成：落盘 32 字节，父目录一并建出来，且与内存里的 KEK 同一份")
    void missingKekFileIsGeneratedOnceAndPersisted() throws Exception {
        Path kekFile = tempDir.resolve("nested/data/kek.bin");
        KeyProvider provider = provider(kekFile, "");

        provider.init();

        assertThat(Files.exists(kekFile)).isTrue();
        byte[] persisted = Files.readAllBytes(kekFile);
        assertThat(persisted).hasSize(32);
        assertThat(provider.kek().getEncoded()).isEqualTo(persisted);
    }

    @Test
    @DisplayName("配了 master-key 就走 SHA-256 派生：磁盘上那份长度不对的文件既不读也不写")
    void configuredMasterKeyDerivesKekAndLeavesTheFileAlone() throws Exception {
        Path kekFile = tempDir.resolve("kek.bin");
        byte[] unrelated = "not a kek at all".getBytes(StandardCharsets.UTF_8);
        Files.write(kekFile, unrelated);
        KeyProvider provider = provider(kekFile, TEST_MASTER_KEY);

        provider.init();

        assertThat(provider.kek().getEncoded())
                .isEqualTo(CodecUtils.sha256(TEST_MASTER_KEY.getBytes(StandardCharsets.UTF_8)))
                .hasSize(32);
        assertThat(Files.readAllBytes(kekFile)).isEqualTo(unrelated);
    }

    @Test
    @DisplayName("新生成的 DEK：AES 是 256 位（文档口径），SM4 仍是 128 位（国密分组长度）")
    void generatedDekLengthsMatchTheDocumentedAlgorithms() throws Exception {
        KeyProvider provider = provider(tempDir.resolve("kek.bin"), TEST_MASTER_KEY);
        provider.init();

        assertThat(provider.generateDek(KeyProvider.ALG_AES).getEncoded()).hasSize(32);
        assertThat(provider.generateDek("aes").getEncoded()).hasSize(32);
        assertThat(provider.generateDek(KeyProvider.ALG_SM4).getEncoded()).hasSize(16);
        assertThat(provider.generateDek("sm4").getEncoded()).hasSize(16);
    }

    @Test
    @DisplayName("256 位 AES DEK 能跑完 DataCryptoService 用的那条 AES/GCM 链路，不是只长度对了")
    void generatedAesDekWorksWithTheGcmTransformationUsedByTheService() throws Exception {
        KeyProvider provider = provider(tempDir.resolve("kek.bin"), TEST_MASTER_KEY);
        provider.init();
        SecretKey dek = provider.generateDek(KeyProvider.ALG_AES);
        byte[] iv = CodecUtils.randomBytes(12);

        Cipher encrypt = Cipher.getInstance("AES/GCM/NoPadding", BouncyCastleProvider.PROVIDER_NAME);
        encrypt.init(Cipher.ENCRYPT_MODE, dek, new GCMParameterSpec(128, iv));
        byte[] sealed = encrypt.doFinal("字段级加密".getBytes(StandardCharsets.UTF_8));
        Cipher decrypt = Cipher.getInstance("AES/GCM/NoPadding", BouncyCastleProvider.PROVIDER_NAME);
        decrypt.init(Cipher.DECRYPT_MODE, dek, new GCMParameterSpec(128, iv));

        assertThat(new String(decrypt.doFinal(sealed), StandardCharsets.UTF_8)).isEqualTo("字段级加密");
    }

    private KeyProvider provider(Path kekFile, String masterKey) {
        KeyProvider provider = new KeyProvider();
        ReflectionTestUtils.setField(provider, "configuredMasterKey", masterKey);
        ReflectionTestUtils.setField(provider, "keyFilePath", kekFile.toString());
        ReflectionTestUtils.setField(provider, "defaultAlgorithm", KeyProvider.ALG_SM4);
        return provider;
    }
}