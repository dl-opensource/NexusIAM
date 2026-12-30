package com.nexusiam.mfa.impl.factor;

import com.baomidou.mybatisplus.core.conditions.query.LambdaQueryWrapper;
import com.baomidou.mybatisplus.core.conditions.update.LambdaUpdateWrapper;
import com.nexusiam.common.api.BizException;
import com.nexusiam.common.api.ErrorCode;
import com.nexusiam.common.util.CodecUtils;
import com.nexusiam.mfa.impl.MfaProperties;
import com.nexusiam.mfa.impl.entity.MfaRecoveryCodeEntity;
import com.nexusiam.mfa.impl.mapper.MfaRecoveryCodeMapper;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import java.time.LocalDateTime;
import java.util.ArrayList;
import java.util.List;

/**
 * 一次性恢复码。明文只在生成时返回一次，库里只存哈希。
 */
@Slf4j
@Service
@RequiredArgsConstructor
public class RecoveryCodeService {

    /** 去除易混淆字符 I/O/0/1 */
    private static final String ALPHABET = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789";

    private final MfaRecoveryCodeMapper recoveryCodeMapper;
    private final MfaProperties mfaProperties;

    /** 生成恢复码并作废旧的，返回明文（仅此次可见）。 */
    @Transactional(rollbackFor = Exception.class)
    public List<String> regenerate(long tenantId, long userId) {
        int count = Math.max(1, mfaProperties.getRecoveryCode().getCount());
        int length = Math.max(8, mfaProperties.getRecoveryCode().getLength());
        revokeAll(tenantId, userId);

        List<String> plaintext = new ArrayList<>(count);
        LocalDateTime expireAt = mfaProperties.getRecoveryCode().getTtlDays() > 0
                ? LocalDateTime.now().plusDays(mfaProperties.getRecoveryCode().getTtlDays()) : null;
        for (int i = 0; i < count; i++) {
            String code = randomCode(length);
            MfaRecoveryCodeEntity entity = new MfaRecoveryCodeEntity();
            entity.setTenantId(tenantId);
            entity.setUserId(userId);
            entity.setCodeHash(hash(userId, code));
            entity.setUsed(0);
            entity.setExpireAt(expireAt);
            recoveryCodeMapper.insert(entity);
            plaintext.add(format(code));
        }
        return plaintext;
    }

    /**
     * 消费一个恢复码。数据库层用条件更新保证一次性，重复消费返回 false。
     */
    public boolean consume(long tenantId, long userId, String code) {
        if (code == null || code.isBlank()) {
            return false;
        }
        String normalized = normalize(code);
        if (normalized.length() < 6) {
            return false;
        }
        MfaRecoveryCodeEntity entity = recoveryCodeMapper.selectOne(new LambdaQueryWrapper<MfaRecoveryCodeEntity>()
                .eq(MfaRecoveryCodeEntity::getTenantId, tenantId)
                .eq(MfaRecoveryCodeEntity::getUserId, userId)
                .eq(MfaRecoveryCodeEntity::getCodeHash, hash(userId, normalized))
                .eq(MfaRecoveryCodeEntity::getUsed, 0)
                .last("LIMIT 1"));
        if (entity == null) {
            return false;
        }
        if (entity.getExpireAt() != null && entity.getExpireAt().isBefore(LocalDateTime.now())) {
            return false;
        }
        return recoveryCodeMapper.consumeById(entity.getId()) == 1;
    }

    public void requireConsume(long tenantId, long userId, String code) {
        if (!consume(tenantId, userId, code)) {
            throw new BizException(ErrorCode.RECOVERY_CODE_INVALID, "恢复码无效或已被使用");
        }
    }

    public int remaining(long tenantId, long userId) {
        return recoveryCodeMapper.countRemaining(tenantId, userId);
    }

    public boolean hasRemaining(long tenantId, long userId) {
        return remaining(tenantId, userId) > 0;
    }

    public void revokeAll(long tenantId, long userId) {
        recoveryCodeMapper.delete(new LambdaQueryWrapper<MfaRecoveryCodeEntity>()
                .eq(MfaRecoveryCodeEntity::getTenantId, tenantId)
                .eq(MfaRecoveryCodeEntity::getUserId, userId));
    }

    public void revokeUsed(long tenantId, long userId) {
        recoveryCodeMapper.update(null, new LambdaUpdateWrapper<MfaRecoveryCodeEntity>()
                .eq(MfaRecoveryCodeEntity::getTenantId, tenantId)
                .eq(MfaRecoveryCodeEntity::getUserId, userId)
                .eq(MfaRecoveryCodeEntity::getUsed, 1)
                .set(MfaRecoveryCodeEntity::getExpireAt, LocalDateTime.now()));
    }

    private String randomCode(int length) {
        byte[] random = CodecUtils.randomBytes(length);
        StringBuilder sb = new StringBuilder(length);
        for (int i = 0; i < length; i++) {
            sb.append(ALPHABET.charAt((random[i] & 0xFF) % ALPHABET.length()));
        }
        return sb.toString();
    }

    private String format(String code) {
        int mid = code.length() / 2;
        return code.substring(0, mid) + "-" + code.substring(mid);
    }

    public static String normalize(String code) {
        return code == null ? "" : code.trim().toUpperCase().replace("-", "").replace(" ", "");
    }

    private String hash(long userId, String normalizedCode) {
        return CodecUtils.sha256Hex(userId + ":" + normalizedCode);
    }
}
