package com.nexusiam.crypto;

import com.nexusiam.common.util.CodecUtils;
import jakarta.annotation.PostConstruct;
import lombok.extern.slf4j.Slf4j;
import org.bouncycastle.jce.provider.BouncyCastleProvider;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Component;

import javax.crypto.KeyGenerator;
import javax.crypto.SecretKey;
import javax.crypto.spec.SecretKeySpec;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.Security;

/**
 * 密钥封装加密（Envelope Encryption）中的 KEK 提供者。
 * KEK 优先从配置读取，否则首次启动生成并落盘到 data/ 目录（权限 600）。
 */
@Slf4j
@Component
public class KeyProvider {

    public static final String ALG_SM4 = "SM4";
    public static final String ALG_AES = "AES";

    @Value("${nexusiam.crypto.master-key:}")
    private String configuredMasterKey;

    @Value("${nexusiam.crypto.key-file:${nexusiam.data-dir:data}/kek.bin}")
    private String keyFilePath;

    @Value("${nexusiam.crypto.default-algorithm:SM4}")
    private String defaultAlgorithm;

    private SecretKey kek;

    @PostConstruct
    public void init() {
        if (Security.getProvider(BouncyCastleProvider.PROVIDER_NAME) == null) {
            Security.addProvider(new BouncyCastleProvider());
        }
        this.kek = loadOrCreateKek();
        log.info("crypto KEK initialized, algorithm={}, defaultCipher={}", kek.getAlgorithm(), defaultAlgorithm);
    }

    private SecretKey loadOrCreateKek() {
        if (configuredMasterKey != null && !configuredMasterKey.isBlank()) {
            byte[] derived = CodecUtils.sha256(configuredMasterKey.getBytes(StandardCharsets.UTF_8));
            return new SecretKeySpec(derived, "AES");
        }
        try {
            Path path = Path.of(keyFilePath);
            if (Files.exists(path)) {
                byte[] raw = Files.readAllBytes(path);
                if (raw.length != 32) {
                    // 覆盖这个文件会让库里所有 *_cipher 永久无法解密，因此拒绝启动
                    throw new IllegalStateException("KEK file " + path.toAbsolutePath() + " has invalid length "
                            + raw.length + " (expected 32 bytes); refusing to start rather than overwrite it, "
                            + "which would make every existing ciphertext undecryptable");
                }
                return new SecretKeySpec(raw, "AES");
            }
            if (path.getParent() != null) {
                Files.createDirectories(path.getParent());
            }
            byte[] raw = CodecUtils.randomBytes(32);
            Files.write(path, raw);
            try {
                Files.setPosixFilePermissions(path, java.util.Set.of(
                        java.nio.file.attribute.PosixFilePermission.OWNER_READ,
                        java.nio.file.attribute.PosixFilePermission.OWNER_WRITE));
            } catch (UnsupportedOperationException ignored) {
                // 非 POSIX 文件系统（Windows）忽略
            }
            log.warn("KEK not configured, generated a random one at {}. DO NOT use this in production clusters.",
                    path.toAbsolutePath());
            return new SecretKeySpec(raw, "AES");
        } catch (IOException e) {
            throw new IllegalStateException("failed to initialize KEK", e);
        }
    }

    public SecretKey kek() {
        return kek;
    }

    public String defaultAlgorithm() {
        return ALG_SM4.equalsIgnoreCase(defaultAlgorithm) ? ALG_SM4 : ALG_AES;
    }

    public SecretKey generateDek(String algorithm) {
        try {
            String jceAlg = ALG_SM4.equalsIgnoreCase(algorithm) ? ALG_SM4 : ALG_AES;
            KeyGenerator generator = KeyGenerator.getInstance(jceAlg, BouncyCastleProvider.PROVIDER_NAME);
            generator.init(ALG_SM4.equals(jceAlg) ? 128 : 256);
            return generator.generateKey();
        } catch (Exception e) {
            throw new IllegalStateException("failed to generate DEK for " + algorithm, e);
        }
    }
}
