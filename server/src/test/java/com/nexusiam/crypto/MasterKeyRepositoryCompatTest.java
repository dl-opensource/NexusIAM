package com.nexusiam.crypto;

import com.baomidou.mybatisplus.core.MybatisConfiguration;
import com.baomidou.mybatisplus.core.conditions.Wrapper;
import com.baomidou.mybatisplus.core.conditions.query.LambdaQueryWrapper;
import com.baomidou.mybatisplus.core.metadata.TableInfoHelper;
import com.nexusiam.common.util.CodecUtils;
import com.nexusiam.crypto.DataCryptoService.MasterKeyRecord;
import com.nexusiam.crypto.DataCryptoService.MasterKeyRepository;
import com.nexusiam.session.impl.RedisLockSupport;
import org.apache.ibatis.builder.MapperBuilderAssistant;
import org.bouncycastle.jce.provider.BouncyCastleProvider;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.mockito.ArgumentCaptor;
import org.springframework.test.util.ReflectionTestUtils;

import javax.crypto.Cipher;
import javax.crypto.SecretKey;
import javax.crypto.spec.GCMParameterSpec;
import javax.crypto.spec.SecretKeySpec;
import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

import static org.assertj.core.api.Assertions.assertThat;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

/**
 * DEK 的封装/解封链路与生效密钥查询的确定性（真 KEK + 真 GCM，只把 Mapper 换成桩）。
 *
 * <p>新生成的 AES DEK 是 256 位，但<b>存量</b> 128 位 AES DEK 必须仍能解密：
 * {@code SecretKeySpec} 的长度取自库中 {@code key_cipher} 解封出的字节数
 * （{@code toRecord} 使用 {@code unwrap(entity.getKeyCipher())}，而非生成器）。
 * 本类用一把真实的 16 字节 AES 密钥执行 create → wrap → 落库桩 → findByKeyId → unwrap → decrypt，
 * 证明该往返与生成器位数无关。</p>
 *
 * <p>另一项断言是 {@code findActive} 的排序：{@code uk_master_key(tenant_id, key_id)} 因 keyId 带随机
 * 后缀不会冲突，库中可能同时存在多把 {@code active=1} 的同算法密钥。仅按
 * {@code ORDER BY version DESC LIMIT 1} 时同版本多行的命中顺序由存储引擎决定，同一租户的字段
 * 会在不同密钥之间漂移，因此必须再按 {@code id ASC} 定位到确定的一条。</p>
 */
class MasterKeyRepositoryCompatTest {

    private static final long TENANT = 7L;
    private static final String AES = KeyProvider.ALG_AES;
    private static final String LEGACY_KEY_ID = "dek-7-aes-LEGACY01";
    private static final Pattern ASSIGNMENT =
            Pattern.compile("(\\w+)\\s*=\\s*#\\{ew\\.paramNameValuePairs\\.(\\w+)}");

    private KeyProvider keyProvider;
    private MasterKeyMapper mapper;
    private MasterKeyRepository repository;
    private DataCryptoService service;

    /** LambdaQueryWrapper 在拼 SQL 时才解析列名，脱离 Spring/MyBatis 需手工初始化表元数据缓存。 */
    @BeforeAll
    static void initMybatisPlusTableInfo() {
        MapperBuilderAssistant assistant = new MapperBuilderAssistant(new MybatisConfiguration(), "");
        TableInfoHelper.initTableInfo(assistant, MasterKeyEntity.class);
    }

    @BeforeEach
    void setUp() {
        keyProvider = new KeyProvider();
        ReflectionTestUtils.setField(keyProvider, "configuredMasterKey", "unit-test-master-key");
        ReflectionTestUtils.setField(keyProvider, "keyFilePath", "target/never-used-kek.bin");
        ReflectionTestUtils.setField(keyProvider, "defaultAlgorithm", AES);
        keyProvider.init();
        mapper = mock(MasterKeyMapper.class);
        repository = new MasterKeyRepository(keyProvider, mapper);
        service = new DataCryptoService(keyProvider, repository, mock(RedisLockSupport.class));
    }

    @Test
    @DisplayName("存量 128 位 AES DEK：封装落库后解封仍是 16 字节，以其加密的字段仍可解密")
    void aLegacy128BitAesDekStillUnwrapsAndDecrypts() throws Exception {
        byte[] legacyBytes = new byte[16];
        for (int i = 0; i < legacyBytes.length; i++) {
            legacyBytes[i] = (byte) (i + 1);
        }
        SecretKey legacy = new SecretKeySpec(legacyBytes, AES);
        MasterKeyEntity stored = insertAndCapture(LEGACY_KEY_ID, legacy);
        when(mapper.selectOne(any())).thenReturn(stored);
        String ciphertext = seal(legacy, LEGACY_KEY_ID, "改成 256 位之前写下的字段");

        MasterKeyRecord loaded = repository.findByKeyId(LEGACY_KEY_ID);

        assertThat(loaded.secretKey().getEncoded())
                .as("密钥长度取自库中解封出的字节，而非生成器的位数")
                .isEqualTo(legacyBytes);
        assertThat(service.decrypt(ciphertext)).isEqualTo("改成 256 位之前写下的字段");
    }

    @Test
    @DisplayName("新生成的 AES DEK 是 256 位：封装再解封后仍是 32 字节，且能完成加解密")
    void aNewlyGeneratedAesDekIs256BitThroughTheWholeWrapRoundTrip() throws Exception {
        SecretKey fresh = keyProvider.generateDek(AES);
        assertThat(fresh.getEncoded()).hasSize(32);
        MasterKeyEntity stored = insertAndCapture("dek-7-aes-NEW00001", fresh);
        when(mapper.selectOne(any())).thenReturn(stored);

        MasterKeyRecord loaded = repository.findByKeyId("dek-7-aes-NEW00001");
        String ciphertext = service.encrypt(TENANT, "新写入的字段");

        assertThat(loaded.secretKey().getEncoded()).hasSize(32);
        assertThat(ciphertext.split(":")[2]).isEqualTo("dek-7-aes-NEW00001");
        assertThat(service.decrypt(ciphertext)).isEqualTo("新写入的字段");
    }

    @Test
    @DisplayName("SM4 分支是 128 位：国密分组长度未被改为 256 位")
    void sm4DekStaysAt128Bit() {
        SecretKey sm4 = keyProvider.generateDek(KeyProvider.ALG_SM4);
        MasterKeyEntity stored = insertAndCapture("dek-7-sm4-NEW00001", sm4);
        when(mapper.selectOne(any())).thenReturn(stored);

        assertThat(sm4.getEncoded()).hasSize(16);
        assertThat(repository.findByKeyId("dek-7-sm4-NEW00001").secretKey().getEncoded()).hasSize(16);
        assertThat(stored.getAlgorithm()).isEqualTo(KeyProvider.ALG_SM4);
    }

    @Test
    @DisplayName("findActive 的排序确定：version DESC 之后必须再按 id ASC，同版本多行不会随机命中")
    void findActiveHasADeterministicTiebreaker() {
        when(mapper.selectOne(any())).thenReturn(null);

        assertThat(repository.findActive(TENANT, AES)).isNull();

        LambdaQueryWrapper<MasterKeyEntity> wrapper = capturedLookup();
        Map<String, Object> where = assignments(wrapper.getSqlSegment(), wrapper.getParamNameValuePairs());
        assertThat(where.get("tenant_id")).isEqualTo(TENANT);
        assertThat(where.get("algorithm")).isEqualTo(AES);
        assertThat(where.get("active")).isEqualTo(1);
        String sql = wrapper.getSqlSegment().replaceAll("\\s+", " ").trim();
        assertTrue(sql.contains("version DESC"), "缺少版本排序，实际是: " + sql);
        assertTrue(sql.contains("id ASC"), "同版本多把 active=1 时命中哪把全看存储引擎，实际是: " + sql);
        assertTrue(sql.indexOf("version DESC") < sql.indexOf("id ASC"),
                "id ASC 必须是 version DESC 之后的次级排序键，实际是: " + sql);
        assertTrue(sql.endsWith("LIMIT 1"), "实际是: " + sql);
    }

    // ============================== 桩与断言辅助 ==============================

    /** 执行真实 create（真实 KEK 封装），取回落库行作为库中已有的存量行。 */
    private MasterKeyEntity insertAndCapture(String keyId, SecretKey dek) {
        String algorithm = dek.getAlgorithm();
        repository.create(TENANT, keyId, algorithm, dek);
        ArgumentCaptor<MasterKeyEntity> captor = ArgumentCaptor.forClass(MasterKeyEntity.class);
        verify(mapper).insert(captor.capture());
        MasterKeyEntity entity = captor.getValue();
        entity.setId(1L);
        assertThat(entity.getKeyCipher()).isNotBlank();
        assertThat(entity.getActive()).isEqualTo(1);
        assertThat(entity.getVersion()).isEqualTo(1);
        return entity;
    }

    @SuppressWarnings("unchecked")
    private LambdaQueryWrapper<MasterKeyEntity> capturedLookup() {
        ArgumentCaptor<Wrapper<MasterKeyEntity>> captor = ArgumentCaptor.forClass(Wrapper.class);
        verify(mapper).selectOne(captor.capture());
        Wrapper<MasterKeyEntity> wrapper = captor.getValue();
        assertTrue(wrapper instanceof LambdaQueryWrapper, "生效密钥查询必须走显式谓词的 LambdaQueryWrapper");
        return (LambdaQueryWrapper<MasterKeyEntity>) wrapper;
    }

    private static Map<String, Object> assignments(String clause, Map<String, Object> params) {
        Map<String, Object> result = new LinkedHashMap<>();
        for (Matcher matcher = ASSIGNMENT.matcher(clause == null ? "" : clause); matcher.find(); ) {
            result.put(matcher.group(1), params.get(matcher.group(2)));
        }
        return result;
    }

    private static String seal(SecretKey key, String keyId, String plaintext) throws Exception {
        byte[] iv = CodecUtils.randomBytes(12);
        Cipher cipher = Cipher.getInstance(key.getAlgorithm() + "/GCM/NoPadding", BouncyCastleProvider.PROVIDER_NAME);
        cipher.init(Cipher.ENCRYPT_MODE, key, new GCMParameterSpec(128, iv));
        byte[] body = cipher.doFinal(plaintext.getBytes(StandardCharsets.UTF_8));
        ByteBuffer buffer = ByteBuffer.allocate(iv.length + body.length).put(iv).put(body);
        return "v1:" + key.getAlgorithm() + ":" + keyId + ":" + CodecUtils.base64Encode(buffer.array());
    }
}