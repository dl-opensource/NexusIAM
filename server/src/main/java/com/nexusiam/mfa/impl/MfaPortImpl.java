package com.nexusiam.mfa.impl;

import com.nexusiam.audit.AuditCategory;
import com.nexusiam.audit.AuditEvent;
import com.nexusiam.audit.AuditResult;
import com.nexusiam.audit.AuditService;
import com.nexusiam.audit.AuditSeverity;
import com.nexusiam.common.api.BizException;
import com.nexusiam.common.api.ErrorCode;
import com.nexusiam.common.event.IdentityEvent;
import com.nexusiam.common.event.IdentityEventPublisher;
import com.nexusiam.common.event.IdentityEvents;
import com.nexusiam.common.util.CodecUtils;
import com.nexusiam.device.DeviceService;
import com.nexusiam.device.entity.DeviceEntity;
import com.nexusiam.mfa.impl.entity.AuthAttemptEntity;
import com.nexusiam.mfa.impl.entity.MfaPolicyEntity;
import com.nexusiam.mfa.impl.factor.MagicLinkService;
import com.nexusiam.mfa.impl.factor.OtpService;
import com.nexusiam.mfa.impl.factor.PushAuthService;
import com.nexusiam.mfa.impl.factor.RecoveryCodeService;
import com.nexusiam.mfa.impl.factor.TotpService;
import com.nexusiam.mfa.impl.factor.WebAuthnService;
import com.nexusiam.mfa.spi.MfaPort;
import com.nexusiam.risk.impl.GeoLocationService;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.data.redis.core.StringRedisTemplate;
import org.springframework.stereotype.Service;

import java.time.Duration;
import java.time.LocalDate;
import java.time.LocalTime;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/**
 * MfaPort 默认实现：策略解析 → 是否需要 MFA → 因子分发校验 → 审计与事件。
 * 失败计数与风险引擎共用 nexusiam:mfa:fail:&lt;tenant&gt;:&lt;user&gt;，登录成功后清零。
 */
@Slf4j
@Service
@RequiredArgsConstructor
public class MfaPortImpl implements MfaPort {

    private static final int DEFAULT_MAX_ATTEMPTS = 5;
    private static final int FAILURE_WINDOW_MINUTES = 10;

    private final MfaProperties mfaProperties;
    private final MfaPolicyService mfaPolicyService;
    private final MfaEnrollmentService mfaEnrollmentService;
    private final MfaConditionEvaluator conditionEvaluator;
    private final MfaPendingStore pendingStore;
    private final AppMetaReader appMetaReader;
    private final TotpService totpService;
    private final WebAuthnService webAuthnService;
    private final OtpService otpService;
    private final PushAuthService pushAuthService;
    private final RecoveryCodeService recoveryCodeService;
    private final MagicLinkService magicLinkService;
    private final AuthAttemptService authAttemptService;
    private final DeviceService deviceService;
    private final GeoLocationService geoLocationService;
    private final AuditService auditService;
    private final IdentityEventPublisher eventPublisher;
    private final StringRedisTemplate redis;

    // ==================== evaluate ====================

    @Override
    public MfaRequirement evaluate(MfaEvaluationContext context) {
        MfaEvaluationContext safe = context == null ? MfaEvaluationContext.builder().build() : context;
        long tenantId = safe.getTenantId() == null ? 0L : safe.getTenantId();
        MfaPolicyEntity policy = mfaPolicyService.resolveEffective(tenantId, safe.getAppId(), safe.getMfaPolicyId());
        String mode = policy == null || policy.getMode() == null
                ? MfaPolicyService.MODE_ADAPTIVE : policy.getMode().toUpperCase();
        List<String> policyFactors = MfaPolicyService.factorList(policy == null ? null : policy.getEnabledFactors());
        boolean enforceEnrollment = policy != null && Integer.valueOf(1).equals(policy.getEnforceEnrollment());

        List<String> enrolled = safe.getUserId() == null
                ? new ArrayList<>()
                : mfaEnrollmentService.enrolledFactors(tenantId, safe.getUserId(), policyFactors);

        String reason;
        boolean required;
        switch (mode) {
            case MfaPolicyService.MODE_NEVER -> {
                required = false;
                reason = "策略模式为 NEVER，本次登录不需要多因素认证";
            }
            case MfaPolicyService.MODE_ALWAYS -> {
                required = true;
                reason = "策略模式为 ALWAYS，任何登录都必须完成多因素认证";
            }
            case MfaPolicyService.MODE_CONDITIONAL -> {
                MfaConditionEvaluator.ConditionResult result = conditionEvaluator.evaluate(
                        policy == null ? null : policy.getConditions(), conditionInput(safe, tenantId));
                required = result.isMatched();
                reason = required
                        ? "命中条件策略：" + String.join("、", result.getReasons())
                        : "未命中条件策略：" + String.join("、", result.getMissed());
            }
            default -> {
                int threshold = policy == null || policy.getRiskThreshold() == null ? 60 : policy.getRiskThreshold();
                required = safe.getRiskScore() >= threshold;
                reason = required
                        ? String.format("自适应策略：风险分 %d 达到阈值 %d", safe.getRiskScore(), threshold)
                        : String.format("自适应策略：风险分 %d 低于阈值 %d", safe.getRiskScore(), threshold);
            }
        }

        int rememberDays = policy == null || policy.getRememberDeviceDays() == null ? 0 : policy.getRememberDeviceDays();
        if (required && safe.isTrustedDevice() && rememberDays > 0
                && !MfaPolicyService.MODE_ALWAYS.equals(mode)) {
            required = false;
            reason = "命中有效期内的可信设备（remember_device_days=" + rememberDays + "），豁免二次验证";
        }

        if (required && safe.isFirstFactorPasswordless()
                && mfaProperties.getAdaptive().isPasswordlessExempt()
                && !MfaPolicyService.MODE_ALWAYS.equals(mode)) {
            required = false;
            reason = "第一因子为无密码认证（Passkey/Magic Link，已含持有者证明），豁免二次验证";
        }

        if (!required && enforceEnrollment && enrolled.isEmpty()
                && !MfaPolicyService.MODE_NEVER.equals(mode) && safe.getUserId() != null) {
            required = true;
            // enrolled 已被策略收窄，空名单有两种成因，提示必须区分：
            // 一种是未注册任何因子，另一种是已注册但当前策略全部不放行。
            // 后者若也提示「尚未注册」，用户会反复注册，而实际原因是策略名单。
            reason = mfaEnrollmentService.hasAnyEnrolled(tenantId, safe.getUserId())
                    ? "策略要求强制注册多因素，但当前策略未放行该账号已注册的任何因子"
                    : "策略要求强制注册多因素，但当前账号尚未注册任何可用因子";
        }

        List<String> available = new ArrayList<>(enrolled);
        if (required && safe.getUserId() != null && recoveryCodeAllowed(policy)
                && !available.contains(MfaFactors.RECOVERY_CODE)
                && Boolean.TRUE.equals(mfaEnrollmentService.enrollmentMap(tenantId, safe.getUserId())
                .get(MfaFactors.RECOVERY_CODE))) {
            available.add(MfaFactors.RECOVERY_CODE);
        }
        String preferred = preferredFactor(policy, policyFactors, available, safe.isFirstFactorPasswordless());

        return MfaRequirement.builder()
                .required(required)
                .availableFactors(available)
                .preferredFactor(preferred)
                .reason(reason)
                .enforceEnrollment(enforceEnrollment)
                .policyId(policy == null || policy.getId() == null || policy.getId() <= 0 ? null : policy.getId())
                .build();
    }

    private static boolean recoveryCodeAllowed(MfaPolicyEntity policy) {
        return policy == null || policy.getAllowRecoveryCode() == null || policy.getAllowRecoveryCode() != 0;
    }

    private MfaConditionEvaluator.ConditionInput conditionInput(MfaEvaluationContext context, long tenantId) {
        String compliance = DeviceEntity.COMPLIANCE_UNKNOWN;
        boolean newDevice = true;
        if (context.getDeviceFingerprint() != null && !context.getDeviceFingerprint().isBlank()) {
            DeviceService.DeviceSnapshot snapshot = deviceService.inspect(tenantId, context.getUserId(),
                    context.getDeviceFingerprint());
            newDevice = snapshot.isNewForUser();
            compliance = snapshot.getComplianceStatus() == null
                    ? DeviceEntity.COMPLIANCE_UNKNOWN : snapshot.getComplianceStatus();
        }
        GeoLocationService.GeoInfo geo = geoLocationService.resolve(context.getIp(), tenantId);
        String sensitivity = context.getAppId() == null ? null
                : (String) appMetaReader.findApp(tenantId, context.getAppId()).get("sensitivity");
        LocalTime now = LocalTime.now();
        return MfaConditionEvaluator.ConditionInput.builder()
                .ip(context.getIp())
                .country(geo.getCountry())
                .appSensitivity(sensitivity)
                .complianceStatus(compliance)
                .newDevice(newDevice)
                .trustedDevice(context.isTrustedDevice())
                .riskScore(context.getRiskScore())
                .dayOfWeek(LocalDate.now().getDayOfWeek().getValue())
                .hour(now.getHour())
                .minute(now.getMinute())
                .build();
    }

    private String preferredFactor(MfaPolicyEntity policy, List<String> policyFactors,
                                   List<String> available, boolean passwordlessFirst) {
        if (available.isEmpty()) {
            return null;
        }
        if (!passwordlessFirst && policy != null && policy.getPreferredFactor() != null
                && !policy.getPreferredFactor().isBlank()) {
            String preferred = MfaFactors.normalize(policy.getPreferredFactor());
            if (available.contains(preferred)) {
                return preferred;
            }
        }
        for (String factor : policyFactors) {
            if (available.contains(factor)) {
                return factor;
            }
        }
        return available.get(0);
    }

    // ==================== issueChallenge ====================

    @Override
    public MfaChallenge issueChallenge(MfaChallengeRequest request) {
        MfaChallengeRequest safe = request == null ? MfaChallengeRequest.builder().build() : request;
        long tenantId = safe.getTenantId() == null ? 0L : safe.getTenantId();
        String factor = MfaFactors.normalize(safe.getFactor());
        // 无用户名 Passkey 挑战此时主体未知，userId 由认证器选中的可发现凭证反查得到
        if (safe.getUserId() == null && !(safe.isUsernameless() && MfaFactors.isPasswordless(factor))) {
            throw new BizException(ErrorCode.BAD_REQUEST, "缺少 userId");
        }
        String appName = safe.getAppName() != null ? safe.getAppName()
                : appMetaReader.appName(tenantId, safe.getAppId());
        MfaChallenge challenge = switch (factor) {
            case MfaFactors.EMAIL_OTP, MfaFactors.SMS_OTP -> otpService.issue(tenantId, safe.getUserId(), factor,
                    safe.getTarget(), safe.getLocale(), safe.getSessionId(), appName,
                    safe.getIp(), safe.getGeoLocation(), safe.getDeviceName(), safe.getBrowser(),
                    safe.getRelatedEventId(), safe.isForceResend());
            case MfaFactors.PUSH -> pushAuthService.issueChallenge(tenantId, safe.getUserId(), null,
                    safe.getSessionId(), appName, safe.getIp(), safe.getGeoLocation(), safe.getDeviceName(),
                    safe.getBrowser(), safe.getRelatedEventId());
            case MfaFactors.MAGIC_LINK -> magicLinkService.issue(tenantId, safe.getUserId(), safe.getTarget(),
                    safe.getLocale(), safe.getSessionId(), safe.getAppId(), null, safe.getIp(),
                    safe.getDeviceName(), safe.getRelatedEventId());
            case MfaFactors.WEBAUTHN, MfaFactors.PASSKEY -> webAuthnChallenge(tenantId, safe);
            default -> throw new BizException(ErrorCode.BAD_REQUEST, "该因子无需下发挑战: " + safe.getFactor());
        };
        if (safe.getSessionId() != null && challenge != null) {
            pendingStore.recordChallenge(safe.getSessionId(), challenge.getChallengeId());
        }
        authAttemptService.challenge(tenantId, safe.getUserId(), safe.getUsername(), safe.getAppId(), factor,
                safe.getIp(), null, null);
        return challenge;
    }

    @Override
    public String challengeStatus(String challengeId) {
        if (challengeId == null || challengeId.isBlank()) {
            return "NOT_FOUND";
        }
        // 只有推送类挑战存在「移动端已批准而浏览器尚未获知」的中间态，其余因子在 verify 中同步返回结果
        return pushAuthService.pollStatus(challengeId);
    }

    private MfaChallenge webAuthnChallenge(long tenantId, MfaChallengeRequest request) {
        WebAuthnService.WebAuthnOptions options = webAuthnService.beginAuthentication(
                tenantId, request.getUserId(), request.isUsernameless());
        return MfaChallenge.builder()
                .challengeId(options.getChallengeId())
                .factor(MfaFactors.normalize(request.getFactor()))
                .channel("WEBAUTHN")
                .expiresInSeconds(options.getExpiresInSeconds())
                .resendAfterSeconds(0)
                .message("请在浏览器中完成 Passkey / 安全密钥认证")
                .publicKeyOptions(options.getPublicKey())
                .build();
    }

    // ==================== verify ====================

    @Override
    public MfaVerifyResult verify(MfaVerifyRequest request) {
        return verifyDetailed(request).getResult();
    }

    /**
     * 带 UV 位的校验结果。SPI 的 {@link MfaVerifyResult} 只返回 success/factor，而「Passkey 断言是否
     * 执行了用户验证」决定它是否构成完成 MFA——免 PIN 的密钥只证明持有，登录链路必须能取得该位。
     */
    public DetailedOutcome verifyDetailed(MfaVerifyRequest request) {
        MfaVerifyRequest safe = request == null ? MfaVerifyRequest.builder().build() : request;
        long tenantId = safe.getTenantId() == null ? 0L : safe.getTenantId();
        String factor = MfaFactors.normalize(safe.getFactor());
        if (safe.getUserId() == null && !MfaFactors.isPasswordless(factor)) {
            throw new BizException(ErrorCode.BAD_REQUEST, "缺少 userId");
        }
        try {
            VerifyOutcome outcome = dispatch(tenantId, safe, factor);
            onSuccess(tenantId, safe, factor, outcome);
            MfaVerifyResult result = MfaVerifyResult.builder().success(true).factor(factor).remainingAttempts(0)
                    .userId(outcome.getUserId())
                    .tenantId(outcome.getTenantId() == null ? tenantId : outcome.getTenantId())
                    .passkey(outcome.isPasskey())
                    .build();
            return DetailedOutcome.builder().result(result).userVerified(outcome.isUserVerified()).build();
        } catch (BizException e) {
            int remaining = onFailure(tenantId, safe, factor, e.getMessage(), e.getErrorCode());
            return DetailedOutcome.builder().result(MfaVerifyResult.builder().success(false).factor(factor)
                    .failureReason(e.getMessage()).remainingAttempts(remaining).build()).build();
        } catch (Exception e) {
            log.warn("mfa verify unexpected failure: {}", e.getMessage(), e);
            int remaining = onFailure(tenantId, safe, factor, "多因素校验异常", ErrorCode.INTERNAL_ERROR);
            return DetailedOutcome.builder().result(MfaVerifyResult.builder().success(false).factor(factor)
                    .failureReason("多因素校验异常，请稍后重试").remainingAttempts(remaining).build()).build();
        }
    }

    @lombok.Data
    @lombok.Builder
    public static class DetailedOutcome {
        private MfaVerifyResult result;
        private boolean userVerified;
    }

    @lombok.Data
    @lombok.Builder
    public static class VerifyOutcome {
        private Long userId;
        private Long tenantId;
        private String username;
        private String credentialId;
        private String loginTicket;
        private boolean passkey;
        private boolean userVerified;
    }

    private VerifyOutcome dispatch(long tenantId, MfaVerifyRequest request, String factor) {
        return switch (factor) {
            case MfaFactors.TOTP -> {
                requireCode(request);
                totpService.validate(tenantId, request.getUserId(), request.getCode().trim());
                yield VerifyOutcome.builder().tenantId(tenantId).userId(request.getUserId()).build();
            }
            case MfaFactors.WEBAUTHN, MfaFactors.PASSKEY -> {
                if (request.getAuthenticatorResponseJson() == null || request.getAuthenticatorResponseJson().isBlank()) {
                    throw new BizException(ErrorCode.WEBAUTHN_FAILED, "缺少 WebAuthn 认证响应");
                }
                WebAuthnService.AuthenticationOutcome outcome = webAuthnService.finishAuthentication(
                        tenantId, request.getUserId(), request.getChallengeId(),
                        request.getAuthenticatorResponseJson());
                yield VerifyOutcome.builder()
                        .tenantId(outcome.getTenantId() == null ? tenantId : outcome.getTenantId())
                        .userId(outcome.getUserId())
                        .credentialId(outcome.getCredentialId())
                        .passkey(outcome.isPasskey())
                        .userVerified(outcome.isUserVerified())
                        .build();
            }
            case MfaFactors.EMAIL_OTP, MfaFactors.SMS_OTP -> {
                requireCode(request);
                OtpService.VerifyOutcome outcome = otpService.verify(request.getChallengeId(),
                        request.getCode().trim(), tenantId, request.getUserId());
                if (!outcome.isSuccess()) {
                    throw new BizException(ErrorCode.OTP_INVALID, outcome.getMessage());
                }
                yield VerifyOutcome.builder().tenantId(tenantId).userId(request.getUserId()).build();
            }
            case MfaFactors.PUSH -> {
                String challengeId = request.getChallengeId() != null ? request.getChallengeId() : request.getCode();
                if (challengeId == null || challengeId.isBlank()) {
                    throw new BizException(ErrorCode.MFA_FAILED, "缺少推送挑战 ID");
                }
                if (!pushAuthService.verify(tenantId, request.getUserId(), challengeId)) {
                    throw new BizException(ErrorCode.MFA_FAILED, "推送认证未通过或已过期");
                }
                yield VerifyOutcome.builder().tenantId(tenantId).userId(request.getUserId()).build();
            }
            case MfaFactors.RECOVERY_CODE -> {
                requireCode(request);
                recoveryCodeService.requireConsume(tenantId, request.getUserId(), request.getCode());
                yield VerifyOutcome.builder().tenantId(tenantId).userId(request.getUserId()).build();
            }
            case MfaFactors.MAGIC_LINK -> {
                String token = request.getCode() != null && !request.getCode().isBlank()
                        ? request.getCode() : request.getChallengeId();
                if (token == null || token.isBlank()) {
                    throw new BizException(ErrorCode.TOKEN_INVALID, "缺少 Magic Link 令牌");
                }
                MagicLinkService.ConsumeResult result = magicLinkService.consume(token);
                // 令牌只证明有人打开过某封邮件，身份必须由本次请求声明的租户/用户裁决，
                // 否则使用他人链接即可通过本人的第二因子
                if (result.getTenantId() == null || result.getTenantId() != tenantId
                        || result.getUserId() == null || !result.getUserId().equals(request.getUserId())) {
                    throw new BizException(ErrorCode.MFA_FAILED, "Magic Link 令牌不属于当前认证的用户");
                }
                yield VerifyOutcome.builder()
                        .tenantId(tenantId)
                        .userId(request.getUserId())
                        .username(result.getUsername())
                        .loginTicket(result.getLoginTicket())
                        .build();
            }
            default -> throw new BizException(ErrorCode.BAD_REQUEST, "不支持的认证因子: " + request.getFactor());
        };
    }

    private void requireCode(MfaVerifyRequest request) {
        if (request.getCode() == null || request.getCode().isBlank()) {
            throw new BizException(ErrorCode.BAD_REQUEST, "缺少验证码");
        }
    }

    private int maxAttempts() {
        int configured = mfaProperties.getOtp().getMaxAttempts();
        return configured <= 0 ? DEFAULT_MAX_ATTEMPTS : configured;
    }

    private void onSuccess(long tenantId, MfaVerifyRequest request, String factor, VerifyOutcome outcome) {
        Long userId = outcome.getUserId() == null ? request.getUserId() : outcome.getUserId();
        String username = resolveUsername(request, outcome.getUsername());
        authAttemptService.success(tenantId, userId, username,
                null, factor, request.getIp(), request.getDeviceFingerprint(), request.getUserAgent());
        Map<String, Object> detail = new LinkedHashMap<>();
        detail.put("factor", factor);
        detail.put("credentialId", outcome.getCredentialId());
        detail.put("passkey", outcome.isPasskey());
        detail.put("loginTicketIssued", outcome.getLoginTicket() != null);
        audit(tenantId, userId, username, factor, AuditResult.SUCCESS,
                AuditSeverity.INFO, request, detail, null, null);
        eventPublisher.publish(IdentityEvent.of(IdentityEvents.MFA_VERIFIED, tenantId)
                .with("userId", userId)
                .with("factor", factor)
                .with("ip", request.getIp())
                .with("sessionId", request.getSessionId()));
        if (request.getSessionId() != null) {
            pendingStore.remove(request.getSessionId());
        }
        clearFailureCounter(tenantId, userId);
    }

    private int onFailure(long tenantId, MfaVerifyRequest request, String factor, String message, ErrorCode code) {
        Long userId = request.getUserId();
        String username = resolveUsername(request, null);
        int remaining = remainingAttempts(tenantId, userId);
        authAttemptService.failure(tenantId, userId, username, null, factor, message, null, null,
                request.getIp(), request.getDeviceFingerprint(), request.getUserAgent());
        Map<String, Object> detail = new LinkedHashMap<>();
        detail.put("factor", factor);
        detail.put("remainingAttempts", remaining);
        audit(tenantId, userId, username, factor, AuditResult.FAILURE,
                AuditSeverity.WARN, request, detail, code.name(), message);
        eventPublisher.publish(IdentityEvent.of(IdentityEvents.MFA_FAILED, tenantId)
                .with("userId", userId)
                .with("factor", factor)
                .with("reason", message)
                .with("ip", request.getIp())
                .with("remainingAttempts", remaining));
        recordFailureCounter(tenantId, userId);
        return remaining;
    }

    /** 校验请求本身不带用户名，优先取登录流程写入的中间态。 */
    private String resolveUsername(MfaVerifyRequest request, String fallback) {
        if (request.getSessionId() != null) {
            MfaPendingStore.PendingMfa pending = pendingStore.find(request.getSessionId());
            if (pending != null && pending.getUsername() != null) {
                return pending.getUsername();
            }
        }
        return fallback;
    }

    private void audit(long tenantId, Long userId, String username, String factor, AuditResult result,
                       AuditSeverity severity, MfaVerifyRequest request, Map<String, Object> detail,
                       String errorCode, String errorMessage) {
        auditService.record(AuditEvent.builder()
                .tenantId(tenantId)
                .category(AuditCategory.AUTHENTICATION)
                .eventType(result == AuditResult.SUCCESS ? IdentityEvents.MFA_VERIFIED : IdentityEvents.MFA_FAILED)
                .action("mfa.verify")
                .result(result)
                .severity(severity)
                .actorType("USER")
                .actorId(userId == null ? null : String.valueOf(userId))
                .actorName(username)
                .actorIp(request.getIp())
                .actorDevice(request.getDeviceFingerprint())
                .actorUserAgent(request.getUserAgent())
                .targetType("MFA_FACTOR")
                .targetId(factor)
                .targetName(factor)
                .resource("mfa:" + factor)
                .detail(detail)
                .errorCode(errorCode)
                .errorMessage(errorMessage)
                .build());
    }

    // ==================== 失败计数 ====================

    private int remainingAttempts(Long tenantId, Long userId) {
        int max = maxAttempts();
        if (tenantId == null || userId == null) {
            return max;
        }
        try {
            String value = redis.opsForValue().get(RedisKeys.mfaFailure(tenantId, userId));
            int used = value == null ? 0 : Integer.parseInt(value);
            return Math.max(0, max - used - 1);
        } catch (Exception e) {
            return max;
        }
    }

    private void recordFailureCounter(Long tenantId, Long userId) {
        if (tenantId == null || userId == null) {
            return;
        }
        try {
            String key = RedisKeys.mfaFailure(tenantId, userId);
            Long count = redis.opsForValue().increment(key);
            if (count != null && count == 1L) {
                redis.expire(key, Duration.ofMinutes(FAILURE_WINDOW_MINUTES));
            }
        } catch (Exception e) {
            log.debug("record mfa failure counter failed: {}", e.getMessage());
        }
    }

    private void clearFailureCounter(Long tenantId, Long userId) {
        if (tenantId == null || userId == null) {
            return;
        }
        try {
            redis.delete(RedisKeys.mfaFailure(tenantId, userId));
        } catch (Exception ignored) {
            // 计数清理失败不影响主流程
        }
    }

    // ==================== enrolledFactors ====================

    @Override
    public List<String> enrolledFactors(Long tenantId, Long userId) {
        if (tenantId == null || userId == null) {
            return new ArrayList<>();
        }
        return mfaEnrollmentService.enrolledFactors(tenantId, userId);
    }

    /** 认证流程用：第一因子通过后登记 MFA 中间态。 */
    public MfaPendingStore.PendingMfa beginPending(MfaEvaluationContext context, MfaRequirement requirement) {
        return beginPending(CodecUtils.uuid(), context, requirement);
    }

    public MfaPendingStore.PendingMfa beginPending(String sessionId, MfaEvaluationContext context,
                                                   MfaRequirement requirement) {
        return pendingStore.save(MfaPendingStore.PendingMfa.builder()
                .sessionId(sessionId)
                .tenantId(context.getTenantId())
                .userId(context.getUserId())
                .username(context.getUsername())
                .appId(context.getAppId())
                .ip(context.getIp())
                .userAgent(context.getUserAgent())
                .deviceFingerprint(context.getDeviceFingerprint())
                .riskScore(context.getRiskScore())
                .firstFactorPasswordless(context.isFirstFactorPasswordless())
                .trustedDevice(context.isTrustedDevice())
                .mfaPolicyId(requirement.getPolicyId())
                .availableFactors(requirement.getAvailableFactors())
                .preferredFactor(requirement.getPreferredFactor())
                .remainingAttempts(maxAttempts())
                .build());
    }

    public MfaPendingStore.PendingMfa pending(String sessionId) {
        return pendingStore.find(sessionId);
    }

    /** 认证尝试记录的对外入口，供登录流程直接落库。 */
    public AuthAttemptEntity recordAttempt(AuthAttemptService.AttemptContext context) {
        return authAttemptService.record(context);
    }
}
