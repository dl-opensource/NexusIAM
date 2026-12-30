package com.nexusiam.crypto;

import com.nexusiam.common.api.BizException;
import com.nexusiam.common.api.ErrorCode;
import com.nexusiam.common.tenant.TenantContext;
import com.nexusiam.common.util.CodecUtils;
import com.nexusiam.session.impl.RedisLockSupport;
import com.baomidou.mybatisplus.core.conditions.query.LambdaQueryWrapper;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.stereotype.Service;

import javax.crypto.Cipher;
import javax.crypto.SecretKey;
import javax.crypto.spec.GCMParameterSpec;
import javax.crypto.spec.SecretKeySpec;
import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.time.LocalDateTime;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;

/**
 * 字段级数据加密服务。支持国密 SM4-GCM 与 AES-256-GCM，
 * 采用密钥封装：租户级 DEK 由平台 KEK 包裹后存于 nxi_master_key。
 * 密文格式：v1:{ALG}:{keyId}:{base64(iv || ciphertext)}
 */
@Slf4j
@Service
@RequiredArgsConstructor
public class DataCryptoService {

    private static final String PREFIX = "v1:";
    private static final int GCM_IV_LENGTH = 12;
    private static final int GCM_TAG_BITS = 128;
    private static final Duration CREATE_LOCK_TTL = Duration.ofSeconds(30);
    private static final int CREATE_LOCK_ATTEMPTS = 3;
    private static final long CREATE_LOCK_RETRY_PAUSE_MS = 50L;

    private final KeyProvider keyProvider;
    private final MasterKeyRepository masterKeyRepository;
    private final RedisLockSupport lockSupport;

    // 两个键空间都缓存整条记录：命中即用，不会拿缓存里的密钥配上另一次查询出来的 keyId
    private final Map<String, MasterKeyRecord> dekCache = new ConcurrentHashMap<>();
    private final Map<String, MasterKeyRecord> activeDekCache = new ConcurrentHashMap<>();

    public String encrypt(String plaintext) {
        // 用生效租户的 DEK：平台管理员切到租户 B 后写入的字段行属于 B，用 A 的密钥包裹会让
        // B 的管理员无法解密。解密按密文里的 keyId 取密钥，不看上下文。
        return encrypt(TenantContext.effectiveTenantId(), plaintext);
    }

    public String encrypt(long tenantId, String plaintext) {
        if (plaintext == null) {
            return null;
        }
        if (plaintext.isEmpty()) {
            return plaintext;
        }
        if (isEncrypted(plaintext)) {
            return plaintext;
        }
        String algorithm = keyProvider.defaultAlgorithm();
        MasterKeyRecord key = resolveDek(tenantId, algorithm);
        try {
            byte[] iv = CodecUtils.randomBytes(GCM_IV_LENGTH);
            Cipher cipher = Cipher.getInstance(algorithm + "/GCM/NoPadding",
                    org.bouncycastle.jce.provider.BouncyCastleProvider.PROVIDER_NAME);
            cipher.init(Cipher.ENCRYPT_MODE, key.secretKey(), new GCMParameterSpec(GCM_TAG_BITS, iv));
            byte[] encrypted = cipher.doFinal(plaintext.getBytes(StandardCharsets.UTF_8));
            ByteBuffer buffer = ByteBuffer.allocate(iv.length + encrypted.length);
            buffer.put(iv).put(encrypted);
            return PREFIX + algorithm + ":" + key.keyId() + ":" + CodecUtils.base64Encode(buffer.array());
        } catch (Exception e) {
            throw new BizException(ErrorCode.CRYPTO_ERROR, "字段加密失败: " + e.getMessage(), e);
        }
    }

    public String decrypt(String ciphertext) {
        if (ciphertext == null || ciphertext.isEmpty()) {
            return ciphertext;
        }
        if (!isEncrypted(ciphertext)) {
            return ciphertext;
        }
        String[] parts = ciphertext.split(":");
        if (parts.length != 4) {
            throw new BizException(ErrorCode.CRYPTO_ERROR, "密文格式非法");
        }
        String algorithm = parts[1];
        String keyId = parts[2];
        byte[] payload = CodecUtils.base64Decode(parts[3]);
        SecretKey dek = lookupDek(keyId);
        try {
            ByteBuffer buffer = ByteBuffer.wrap(payload);
            byte[] iv = new byte[GCM_IV_LENGTH];
            buffer.get(iv);
            byte[] encrypted = new byte[buffer.remaining()];
            buffer.get(encrypted);
            Cipher cipher = Cipher.getInstance(algorithm + "/GCM/NoPadding",
                    org.bouncycastle.jce.provider.BouncyCastleProvider.PROVIDER_NAME);
            cipher.init(Cipher.DECRYPT_MODE, dek, new GCMParameterSpec(GCM_TAG_BITS, iv));
            return new String(cipher.doFinal(encrypted), StandardCharsets.UTF_8);
        } catch (Exception e) {
            throw new BizException(ErrorCode.CRYPTO_ERROR, "字段解密失败: " + e.getMessage(), e);
        }
    }

    public boolean isEncrypted(String value) {
        return value != null && value.startsWith(PREFIX);
    }

    private MasterKeyRecord resolveDek(long tenantId, String algorithm) {
        MasterKeyRecord cached = activeDekCache.get(tenantId + ":" + algorithm);
        if (cached != null) {
            return cached;
        }
        MasterKeyRecord record = masterKeyRepository.findActive(tenantId, algorithm);
        if (record != null) {
            cacheActive(record);
            return record;
        }
        return createDek(tenantId, algorithm);
    }

    /**
     * 首次为租户创建 DEK：按 (租户, 算法) 串行化，取得锁后再查一次以复用其它节点刚创建的密钥。
     * 无锁创建会留下多把 active=1 的密钥，此后加密使用哪一把取决于查询顺序，密文可能无法解密。
     */
    private MasterKeyRecord createDek(long tenantId, String algorithm) {
        String lockName = "crypto:dek:" + tenantId + ":" + algorithm;
        for (int attempt = 1; attempt <= CREATE_LOCK_ATTEMPTS; attempt++) {
            String token = lockSupport.tryLock(lockName, CREATE_LOCK_TTL);
            if (token == null) {
                MasterKeyRecord existing = masterKeyRepository.findActive(tenantId, algorithm);
                if (existing != null) {
                    cacheActive(existing);
                    return existing;
                }
                if (attempt < CREATE_LOCK_ATTEMPTS) {
                    pauseBeforeRetry();
                }
                continue;
            }
            try {
                MasterKeyRecord existing = masterKeyRepository.findActive(tenantId, algorithm);
                if (existing != null) {
                    cacheActive(existing);
                    return existing;
                }
                SecretKey generated = keyProvider.generateDek(algorithm);
                String keyId = "dek-" + tenantId + "-" + algorithm.toLowerCase() + "-" + CodecUtils.randomAlphanumeric(8);
                MasterKeyRecord created = masterKeyRepository.create(tenantId, keyId, algorithm, generated);
                cacheActive(created);
                return created;
            } finally {
                lockSupport.unlock(lockName, token);
            }
        }
        throw new BizException(ErrorCode.CRYPTO_ERROR,
                "数据加密密钥创建失败：未取得分布式锁 " + lockName + "（Redis 不可用或并发创建中），拒绝无锁创建");
    }

    private void cacheActive(MasterKeyRecord record) {
        activeDekCache.put(record.tenantId() + ":" + record.algorithm(), record);
        dekCache.put(record.keyId(), record);
    }

    private static void pauseBeforeRetry() {
        try {
            Thread.sleep(CREATE_LOCK_RETRY_PAUSE_MS);
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            throw new BizException(ErrorCode.CRYPTO_ERROR, "等待数据加密密钥创建锁被中断");
        }
    }

    private SecretKey lookupDek(String keyId) {
        MasterKeyRecord cached = dekCache.get(keyId);
        if (cached != null) {
            return cached.secretKey();
        }
        MasterKeyRecord record = masterKeyRepository.findByKeyId(keyId);
        if (record == null) {
            throw new BizException(ErrorCode.CRYPTO_ERROR, "密钥不存在: " + keyId);
        }
        // 只写 keyId 空间：历史密钥未必是生效密钥，写进 active 空间会让后续加密用错密钥
        dekCache.put(keyId, record);
        return record.secretKey();
    }

    public record MasterKeyRecord(String keyId, String algorithm, SecretKey secretKey, long tenantId) {
    }

    /**
     * DEK 持久化：用 KEK 包裹后写入 nxi_master_key。
     * 独立成类以避免 Service 与 Mapper 的循环依赖，并方便单元测试替换。
     */
    @Slf4j
    @Service
    @RequiredArgsConstructor
    public static class MasterKeyRepository {

        private final KeyProvider keyProvider;
        private final MasterKeyMapper mapper;

        MasterKeyRecord findActive(long tenantId, String algorithm) {
            MasterKeyEntity entity = mapper.selectOne(new LambdaQueryWrapper<MasterKeyEntity>()
                    .eq(MasterKeyEntity::getTenantId, tenantId)
                    .eq(MasterKeyEntity::getAlgorithm, algorithm)
                    .eq(MasterKeyEntity::getActive, 1)
                    .orderByDesc(MasterKeyEntity::getVersion)
                    .orderByAsc(MasterKeyEntity::getId)
                    .last("LIMIT 1"));
            return entity == null ? null : toRecord(entity);
        }

        MasterKeyRecord findByKeyId(String keyId) {
            MasterKeyEntity entity = mapper.selectOne(new LambdaQueryWrapper<MasterKeyEntity>()
                    .eq(MasterKeyEntity::getKeyId, keyId)
                    .last("LIMIT 1"));
            return entity == null ? null : toRecord(entity);
        }

        MasterKeyRecord create(long tenantId, String keyId, String algorithm, SecretKey dek) {
            MasterKeyEntity entity = new MasterKeyEntity();
            entity.setTenantId(tenantId);
            entity.setKeyId(keyId);
            entity.setAlgorithm(algorithm);
            entity.setUsageScope("DATA_ENCRYPTION");
            entity.setVersion(1);
            entity.setActive(1);
            entity.setKeyCipher(wrap(dek.getEncoded()));
            entity.setCreatedAt(LocalDateTime.now());
            entity.setUpdatedAt(LocalDateTime.now());
            mapper.insert(entity);
            log.info("created data encryption key {} for tenant {}", keyId, tenantId);
            return new MasterKeyRecord(keyId, algorithm, dek, tenantId);
        }

        private MasterKeyRecord toRecord(MasterKeyEntity entity) {
            byte[] raw = unwrap(entity.getKeyCipher());
            SecretKey key = new SecretKeySpec(raw, entity.getAlgorithm());
            return new MasterKeyRecord(entity.getKeyId(), entity.getAlgorithm(), key, entity.getTenantId());
        }

        private String wrap(byte[] dekBytes) {
            try {
                Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");
                byte[] iv = CodecUtils.randomBytes(GCM_IV_LENGTH);
                cipher.init(Cipher.ENCRYPT_MODE, keyProvider.kek(), new GCMParameterSpec(GCM_TAG_BITS, iv));
                byte[] wrapped = cipher.doFinal(dekBytes);
                ByteBuffer buffer = ByteBuffer.allocate(iv.length + wrapped.length);
                buffer.put(iv).put(wrapped);
                return CodecUtils.base64Encode(buffer.array());
            } catch (Exception e) {
                throw new BizException(ErrorCode.CRYPTO_ERROR, "DEK 封装失败: " + e.getMessage(), e);
            }
        }

        private byte[] unwrap(String wrapped) {
            try {
                byte[] payload = CodecUtils.base64Decode(wrapped);
                ByteBuffer buffer = ByteBuffer.wrap(payload);
                byte[] iv = new byte[GCM_IV_LENGTH];
                buffer.get(iv);
                byte[] body = new byte[buffer.remaining()];
                buffer.get(body);
                Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");
                cipher.init(Cipher.DECRYPT_MODE, keyProvider.kek(), new GCMParameterSpec(GCM_TAG_BITS, iv));
                return cipher.doFinal(body);
            } catch (Exception e) {
                throw new BizException(ErrorCode.CRYPTO_ERROR, "DEK 解封失败: " + e.getMessage(), e);
            }
        }
    }
}
