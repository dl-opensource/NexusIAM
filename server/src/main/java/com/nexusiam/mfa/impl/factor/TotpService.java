package com.nexusiam.mfa.impl.factor;

import com.baomidou.mybatisplus.core.conditions.query.LambdaQueryWrapper;
import com.baomidou.mybatisplus.core.conditions.update.LambdaUpdateWrapper;
import com.nexusiam.common.api.BizException;
import com.nexusiam.common.api.ErrorCode;
import com.nexusiam.common.util.CodecUtils;
import com.nexusiam.crypto.DataCryptoService;
import com.nexusiam.mfa.impl.MfaProperties;
import com.nexusiam.mfa.impl.QrCodeUtils;
import com.nexusiam.mfa.impl.RedisKeys;
import com.nexusiam.mfa.impl.entity.MfaTotpEntity;
import com.nexusiam.mfa.impl.mapper.MfaTotpMapper;
import lombok.Data;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.data.redis.core.StringRedisTemplate;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import java.time.Duration;
import java.time.LocalDateTime;
import java.util.ArrayList;
import java.util.List;

/**
 * TOTP 因子：绑定、校验（含防重放）、解绑。
 */
@Slf4j
@Service
@RequiredArgsConstructor
public class TotpService {

    private static final String STATUS_ACTIVE = "ACTIVE";

    private final MfaTotpMapper totpMapper;
    private final DataCryptoService dataCryptoService;
    private final MfaProperties mfaProperties;
    private final StringRedisTemplate redis;
    private final RecoveryCodeService recoveryCodeService;

    @Data
    public static class SetupResult {
        private Long id;
        private String secret;
        private String algorithm;
        private int digits;
        private int period;
        private String otpauthUri;
        private String qrCodeDataUrl;
        private String deviceName;
    }

    public SetupResult setup(long tenantId, long userId, String accountName, String deviceName) {
        MfaProperties.Totp cfg = mfaProperties.getTotp();
        String secret = TotpAlgorithm.generateSecret(cfg.getSecretBytes());
        String algorithm = TotpAlgorithm.normalizeAlgorithm(cfg.getAlgorithm());

        MfaTotpEntity entity = new MfaTotpEntity();
        entity.setTenantId(tenantId);
        entity.setUserId(userId);
        entity.setSecretCipher(dataCryptoService.encrypt(tenantId, secret));
        entity.setAlgorithm(algorithm);
        entity.setDigits(cfg.getDigits());
        entity.setPeriod(cfg.getPeriod());
        entity.setDeviceName(deviceName == null || deviceName.isBlank() ? "默认认证器" : deviceName);
        entity.setVerified(0);
        entity.setStatus(STATUS_ACTIVE);
        totpMapper.insert(entity);

        String account = accountName == null || accountName.isBlank() ? String.valueOf(userId) : accountName;
        String uri = TotpAlgorithm.otpAuthUri(cfg.getIssuer(), account, secret, algorithm, cfg.getDigits(), cfg.getPeriod());

        SetupResult result = new SetupResult();
        result.setId(entity.getId());
        result.setSecret(secret);
        result.setAlgorithm(algorithm);
        result.setDigits(cfg.getDigits());
        result.setPeriod(cfg.getPeriod());
        result.setOtpauthUri(uri);
        result.setQrCodeDataUrl(QrCodeUtils.pngDataUrl(uri, cfg.getQrSize()));
        result.setDeviceName(entity.getDeviceName());
        return result;
    }

    /** 用户输入验证码完成绑定，绑定成功后立即占用该 counter，防止同一码被复用于登录。 */
    public MfaTotpEntity confirm(long tenantId, long userId, Long totpId, String code) {
        MfaTotpEntity entity = requireEntity(tenantId, userId, totpId);
        if (Integer.valueOf(1).equals(entity.getVerified())) {
            throw new BizException(ErrorCode.CONFLICT, "该 TOTP 已完成绑定");
        }
        String secret = dataCryptoService.decrypt(entity.getSecretCipher());
        long matched = TotpAlgorithm.verify(secret, entity.getAlgorithm(), entity.getDigits(),
                entity.getPeriod(), mfaProperties.getTotp().getWindow(), code, System.currentTimeMillis());
        if (matched < 0) {
            throw new BizException(ErrorCode.OTP_INVALID, "验证码错误或已失效");
        }
        markCounterUsed(tenantId, entity.getId(), matched, entity.getPeriod());
        entity.setVerified(1);
        entity.setLastUsedAt(LocalDateTime.now());
        totpMapper.updateById(entity);
        return entity;
    }

    /** 登录时校验。返回命中的 TOTP 记录，失败抛 BizException。 */
    public MfaTotpEntity validate(long tenantId, long userId, String code) {
        List<MfaTotpEntity> candidates = listActive(tenantId, userId, true);
        if (candidates.isEmpty()) {
            throw new BizException(ErrorCode.MFA_FAILED, "尚未绑定 TOTP 认证器");
        }
        BizException lastError = null;
        for (MfaTotpEntity entity : candidates) {
            try {
                String secret = dataCryptoService.decrypt(entity.getSecretCipher());
                long matched = TotpAlgorithm.verify(secret, entity.getAlgorithm(), entity.getDigits(),
                        entity.getPeriod(), mfaProperties.getTotp().getWindow(), code, System.currentTimeMillis());
                if (matched < 0) {
                    continue;
                }
                if (!markCounterUsed(tenantId, entity.getId(), matched, entity.getPeriod())) {
                    throw new BizException(ErrorCode.MFA_FAILED, "该验证码已被使用，请等待下一个时间窗口");
                }
                MfaTotpEntity update = new MfaTotpEntity();
                update.setId(entity.getId());
                update.setLastUsedAt(LocalDateTime.now());
                totpMapper.updateById(update);
                return entity;
            } catch (BizException e) {
                lastError = e;
            } catch (Exception e) {
                log.warn("totp validate failed for user {}: {}", userId, e.getMessage());
            }
        }
        throw lastError != null ? lastError
                : new BizException(ErrorCode.OTP_INVALID, "验证码错误或已过期");
    }

    public List<MfaTotpEntity> listActive(long tenantId, long userId, boolean onlyVerified) {
        LambdaQueryWrapper<MfaTotpEntity> wrapper = new LambdaQueryWrapper<MfaTotpEntity>()
                .eq(MfaTotpEntity::getTenantId, tenantId)
                .eq(MfaTotpEntity::getUserId, userId)
                .eq(MfaTotpEntity::getStatus, STATUS_ACTIVE)
                .orderByDesc(MfaTotpEntity::getId);
        if (onlyVerified) {
            wrapper.eq(MfaTotpEntity::getVerified, 1);
        }
        return totpMapper.selectList(wrapper);
    }

    public void unbind(long tenantId, long userId, Long totpId) {
        MfaTotpEntity entity = requireEntity(tenantId, userId, totpId);
        totpMapper.update(null, new LambdaUpdateWrapper<MfaTotpEntity>()
                .eq(MfaTotpEntity::getId, entity.getId())
                .eq(MfaTotpEntity::getTenantId, tenantId)
                .eq(MfaTotpEntity::getUserId, userId)
                .set(MfaTotpEntity::getStatus, "REVOKED")
                .set(MfaTotpEntity::getVerified, 0));
    }

    /**
     * 重新绑定：作废旧记录后重新下发密钥。
     *
     * <p>换绑是 MFA 的重置动作，恢复码必须一并作废：恢复码是旧认证器发放时一并交给用户的兜底通道，
     * 保留它会使已获取恢复码的攻击者绕过新登记的认证器，重置不产生安全效果。用户需要在新认证器
     * 绑定完成后自行重新生成一组。</p>
     */
    @Transactional(rollbackFor = Exception.class)
    public SetupResult rebind(long tenantId, long userId, String accountName, String deviceName, Long oldTotpId) {
        if (oldTotpId != null) {
            unbind(tenantId, userId, oldTotpId);
        } else {
            List<MfaTotpEntity> existing = listActive(tenantId, userId, false);
            if (!existing.isEmpty()) {
                totpMapper.update(null, new LambdaUpdateWrapper<MfaTotpEntity>()
                        .eq(MfaTotpEntity::getTenantId, tenantId)
                        .eq(MfaTotpEntity::getUserId, userId)
                        .set(MfaTotpEntity::getStatus, "REVOKED"));
            }
        }
        SetupResult result = setup(tenantId, userId, accountName, deviceName);
        recoveryCodeService.revokeAll(tenantId, userId);
        return result;
    }

    public int countVerified(long tenantId, long userId) {
        return listActive(tenantId, userId, true).size();
    }

    private MfaTotpEntity requireEntity(long tenantId, long userId, Long totpId) {
        if (totpId == null) {
            throw new BizException(ErrorCode.BAD_REQUEST, "缺少 TOTP 记录 ID");
        }
        MfaTotpEntity entity = totpMapper.selectOne(new LambdaQueryWrapper<MfaTotpEntity>()
                .eq(MfaTotpEntity::getId, totpId)
                .eq(MfaTotpEntity::getTenantId, tenantId)
                .eq(MfaTotpEntity::getUserId, userId)
                .last("LIMIT 1"));
        if (entity == null) {
            throw new BizException(ErrorCode.NOT_FOUND, "TOTP 记录不存在");
        }
        return entity;
    }

    /** setIfAbsent 保证同一时间窗口的验证码只能被消费一次。 */
    private boolean markCounterUsed(long tenantId, long totpId, long counter, Integer period) {
        String key = RedisKeys.totpUsedCounter(tenantId, totpId, counter);
        int step = period == null || period <= 0 ? 30 : period;
        Boolean absent = redis.opsForValue().setIfAbsent(key, "1", Duration.ofSeconds((long) step * 4));
        return Boolean.TRUE.equals(absent);
    }

    public List<String> describe(long tenantId, long userId) {
        List<String> result = new ArrayList<>();
        for (MfaTotpEntity entity : listActive(tenantId, userId, true)) {
            result.add(entity.getDeviceName() + "(" + entity.getDigits() + "位/" + entity.getAlgorithm() + ")");
        }
        return result;
    }

    static String fingerprint(String secret) {
        return CodecUtils.sha256Hex(secret);
    }
}
