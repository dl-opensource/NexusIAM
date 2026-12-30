package com.nexusiam.mfa.impl.factor;

import com.nexusiam.common.api.BizException;
import com.nexusiam.common.api.ErrorCode;
import com.nexusiam.common.util.CodecUtils;
import com.nexusiam.common.util.JsonUtils;
import com.nexusiam.mfa.impl.MaskUtils;
import com.nexusiam.mfa.impl.MfaFactors;
import com.nexusiam.mfa.impl.MfaProperties;
import com.nexusiam.mfa.impl.RedisKeys;
import com.nexusiam.mfa.spi.MfaPort;
import com.nexusiam.notify.spi.NotificationPort;
import com.nexusiam.template.TemplateSeedData;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.data.redis.core.StringRedisTemplate;
import org.springframework.stereotype.Service;

import java.time.Duration;
import java.time.LocalDateTime;
import java.time.format.DateTimeFormatter;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;

/**
 * 邮箱 / 短信 OTP。含发送频率限制（60 秒 1 次、1 小时 10 次、1 天 20 次）
 * 与校验次数限制（默认 5 次后作废 challenge）。
 */
@Slf4j
@Service
@RequiredArgsConstructor
public class OtpService {

    public static final String CHANNEL_EMAIL = "EMAIL";
    public static final String CHANNEL_SMS = "SMS";
    public static final String SCENE_MFA_CODE = "MFA_CODE";
    private static final DateTimeFormatter TIME_FORMAT = DateTimeFormatter.ofPattern("yyyy-MM-dd HH:mm:ss");

    private final StringRedisTemplate redis;
    private final MfaProperties mfaProperties;
    private final UserContactResolver contactResolver;
    private final Optional<NotificationPort> notificationPort;

    public MfaPort.MfaChallenge issue(long tenantId, long userId, String factor, String target,
                                      String locale, String sessionId, String appName,
                                      String ip, String geoLocation, String deviceName, String browser,
                                      String relatedEventId, boolean forceResend) {
        String channel = MfaFactors.SMS_OTP.equalsIgnoreCase(factor) ? CHANNEL_SMS : CHANNEL_EMAIL;
        String resolvedTarget = channel.equals(CHANNEL_SMS)
                ? contactResolver.resolveMobile(tenantId, userId, target)
                : contactResolver.resolveEmail(tenantId, userId, target);

        int ttl = channel.equals(CHANNEL_SMS)
                ? mfaProperties.getOtp().getSmsTtlSeconds() : mfaProperties.getOtp().getEmailTtlSeconds();
        int resendAfter = mfaProperties.getOtp().getResendIntervalSeconds();

        enforceSendRate(tenantId, userId, channel, resendAfter, forceResend);

        String code = CodecUtils.numericOtp(Math.max(4, mfaProperties.getOtp().getDigits()));
        String challengeId = CodecUtils.uuid();

        Map<String, String> payload = new LinkedHashMap<>();
        payload.put("code", code);
        payload.put("tenantId", String.valueOf(tenantId));
        payload.put("userId", String.valueOf(userId));
        payload.put("factor", MfaFactors.normalize(factor));
        payload.put("channel", channel);
        payload.put("target", resolvedTarget);
        payload.put("attempts", "0");
        payload.put("maxAttempts", String.valueOf(mfaProperties.getOtp().getMaxAttempts()));
        payload.put("issuedAt", String.valueOf(System.currentTimeMillis()));
        if (sessionId != null) {
            payload.put("sessionId", sessionId);
        }
        if (appName != null) {
            payload.put("appName", appName);
        }
        redis.opsForHash().putAll(RedisKeys.otpChallenge(challengeId), payload);
        redis.expire(RedisKeys.otpChallenge(challengeId), Duration.ofSeconds(ttl));

        deliver(tenantId, userId, channel, resolvedTarget, locale, code, ttl, appName,
                ip, geoLocation, deviceName, browser, relatedEventId);

        return MfaPort.MfaChallenge.builder()
                .challengeId(challengeId)
                .factor(MfaFactors.normalize(factor))
                .channel(channel)
                .maskedTarget(MaskUtils.mask(resolvedTarget, channel))
                .expiresInSeconds(ttl)
                .resendAfterSeconds(resendAfter)
                .message(channel.equals(CHANNEL_SMS) ? "短信验证码已发送" : "邮件验证码已发送")
                .build();
    }

    private void deliver(long tenantId, long userId, String channel, String target, String locale,
                         String code, int ttl, String appName, String ip, String geoLocation,
                         String deviceName, String browser, String relatedEventId) {
        Map<String, Object> variables = new LinkedHashMap<>();
        variables.put("code", code);
        variables.put("ttlMinutes", Math.max(1, ttl / 60));
        variables.put("appName", appName == null ? "NexusIAM" : appName);
        variables.put("ip", ip);
        variables.put("geoLocation", geoLocation);
        variables.put("deviceName", deviceName);
        variables.put("browser", browser);
        variables.put("time", LocalDateTime.now().format(TIME_FORMAT));
        variables.put("username", contactResolver.username(tenantId, userId, null));

        // 编码必须来自内置模板清单：自造的 MFA_CODE_SMS / MFA_CODE_EMAIL 在模板表中不存在，
        // 投递时一律 TEMPLATE_NOT_FOUND，邮箱与短信 MFA 完全不可用
        String templateCode = TemplateSeedData.builtinCode(channel, SCENE_MFA_CODE);
        if (notificationPort.isEmpty()) {
            log.warn("NotificationPort 未就绪，{} 验证码仅记录日志。target={}, code={}",
                    channel, MaskUtils.mask(target, channel), code);
            return;
        }
        if (templateCode == null) {
            throw new BizException(ErrorCode.OTP_SEND_FAILED, "缺少 " + channel + " 渠道的验证码模板");
        }
        try {
            NotificationPort.SendResult result = notificationPort.get().send(NotificationPort.SendRequest.builder()
                    .tenantId(tenantId)
                    .channel(channel)
                    .templateCode(templateCode)
                    .scene(SCENE_MFA_CODE)
                    .locale(locale)
                    .recipients(List.of(target))
                    .recipientUserId(userId)
                    .recipientName(contactResolver.displayName(tenantId, userId, null))
                    .variables(variables)
                    .relatedEventId(relatedEventId)
                    .bizType("MFA_OTP")
                    .bizId(channel)
                    .recordInbox(channel.equals(CHANNEL_EMAIL))
                    .build());
            if (result != null && !result.isSuccess()) {
                throw new BizException(ErrorCode.OTP_SEND_FAILED,
                        "验证码发送失败: " + result.getErrorMessage());
            }
        } catch (BizException e) {
            throw e;
        } catch (Exception e) {
            throw new BizException(ErrorCode.OTP_SEND_FAILED, "验证码发送失败: " + e.getMessage(), e);
        }
    }

    /**
     * 校验验证码。成功即销毁；失败累计次数，超过上限直接作废。
     *
     * @return 剩余可尝试次数
     */
    public VerifyOutcome verify(String challengeId, String code, Long expectTenantId, Long expectUserId) {
        if (challengeId == null || challengeId.isBlank()) {
            throw new BizException(ErrorCode.OTP_INVALID, "缺少 challengeId");
        }
        String key = RedisKeys.otpChallenge(challengeId);
        Map<Object, Object> raw = redis.opsForHash().entries(key);
        if (raw == null || raw.isEmpty()) {
            throw new BizException(ErrorCode.OTP_INVALID, "验证码已过期，请重新获取");
        }
        Map<String, String> payload = new LinkedHashMap<>();
        raw.forEach((k, v) -> payload.put(String.valueOf(k), v == null ? null : String.valueOf(v)));

        if (expectTenantId != null && !String.valueOf(expectTenantId).equals(payload.get("tenantId"))) {
            throw new BizException(ErrorCode.OTP_INVALID, "验证码与会话不匹配");
        }
        if (expectUserId != null && !String.valueOf(expectUserId).equals(payload.get("userId"))) {
            throw new BizException(ErrorCode.OTP_INVALID, "验证码与会话不匹配");
        }

        int maxAttempts = Integer.parseInt(payload.getOrDefault("maxAttempts",
                String.valueOf(mfaProperties.getOtp().getMaxAttempts())));
        /*
         * 次数必须用 HINCRBY 自增，不能「读出后 +1 再写回」：N 个并发的错误请求会同时读到
         * 同一个旧值、各自写回同一个新值，上限永远无法达到，等同于允许对验证码并行暴力猜解。
         */
        int attempts = redis.opsForHash().increment(key, "attempts", 1L).intValue();

        if (!CodecUtils.constantTimeEquals(payload.get("code"), code == null ? "" : code.trim())) {
            if (attempts >= maxAttempts) {
                redis.delete(key);
                return VerifyOutcome.failure(0, "验证码错误次数过多，本次校验已作废，请重新获取");
            }
            return VerifyOutcome.failure(maxAttempts - attempts, "验证码错误");
        }
        /*
         * 销毁必须以「本次 DEL 实际删除了键」为通过条件：先读后删时，两个并发请求都能读到同一份验证码、
         * 都比对成功，第二次 DEL 只是空操作，同一个验证码即可被使用两次。DEL 本身是原子的，
         * 返回 false 表示已被其他请求消费。
         */
        if (!Boolean.TRUE.equals(redis.delete(key))) {
            throw new BizException(ErrorCode.OTP_INVALID, "验证码已过期，请重新获取");
        }
        return VerifyOutcome.success(payload);
    }

    public static class VerifyOutcome {
        private final boolean success;
        private final int remainingAttempts;
        private final String message;
        private final Map<String, String> payload;

        private VerifyOutcome(boolean success, int remainingAttempts, String message, Map<String, String> payload) {
            this.success = success;
            this.remainingAttempts = remainingAttempts;
            this.message = message;
            this.payload = payload;
        }

        static VerifyOutcome success(Map<String, String> payload) {
            return new VerifyOutcome(true, 0, "校验通过", payload);
        }

        static VerifyOutcome failure(int remainingAttempts, String message) {
            return new VerifyOutcome(false, remainingAttempts, message, null);
        }

        public boolean isSuccess() {
            return success;
        }

        public int getRemainingAttempts() {
            return remainingAttempts;
        }

        public String getMessage() {
            return message;
        }

        public Map<String, String> getPayload() {
            return payload == null ? Map.of() : payload;
        }

        public String payloadJson() {
            return JsonUtils.toJson(getPayload());
        }
    }

    private void enforceSendRate(long tenantId, long userId, String channel, int resendAfter, boolean force) {
        String resendKey = RedisKeys.otpResendGuard(tenantId, userId, channel);
        Long ttl = redis.getExpire(resendKey, java.util.concurrent.TimeUnit.SECONDS);
        if (!force && ttl != null && ttl > 0) {
            throw new BizException(ErrorCode.RATE_LIMITED, "验证码发送过于频繁，请 " + ttl + " 秒后重试");
        }
        MfaProperties.Otp cfg = mfaProperties.getOtp();
        checkWindow(tenantId, userId, channel, "m", 60, cfg.getLimitPerMinute(), "每分钟");
        checkWindow(tenantId, userId, channel, "h", 3600, cfg.getLimitPerHour(), "每小时");
        checkWindow(tenantId, userId, channel, "d", 86400, cfg.getLimitPerDay(), "每天");
        redis.opsForValue().set(resendKey, String.valueOf(System.currentTimeMillis()), Duration.ofSeconds(resendAfter));
    }

    private void checkWindow(long tenantId, long userId, String channel, String window,
                             int ttlSeconds, int limit, String label) {
        if (limit <= 0) {
            return;
        }
        String key = RedisKeys.otpLimit(tenantId, userId, channel, window);
        Long count = redis.opsForValue().increment(key);
        if (count != null && count == 1L) {
            redis.expire(key, Duration.ofSeconds(ttlSeconds));
        }
        if (count != null && count > limit) {
            throw new BizException(ErrorCode.RATE_LIMITED,
                    "验证码发送次数超出限制（" + label + "最多 " + limit + " 次）");
        }
    }
}
