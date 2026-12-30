package com.nexusiam.mfa.impl;

import com.nexusiam.mfa.impl.factor.PushAuthService;
import com.nexusiam.mfa.impl.factor.RecoveryCodeService;
import com.nexusiam.mfa.impl.factor.TotpService;
import com.nexusiam.mfa.impl.factor.UserContactResolver;
import com.nexusiam.mfa.impl.factor.WebAuthnService;
import lombok.Builder;
import lombok.Data;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.stereotype.Service;

import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/**
 * 因子注册态查询。策略里 enabled_factors 的顺序即优先级。
 *
 * <p>两份名单语义不同：带策略的返回「策略允许且用户已注册」的因子，
 * 直接决定登录二段可用的因子；不带策略的返回用户已注册的全部因子，
 * 供自助中心展示，策略未放行的因子同样列出。</p>
 */
@Slf4j
@Service
@RequiredArgsConstructor
public class MfaEnrollmentService {

    private final TotpService totpService;
    private final WebAuthnService webAuthnService;
    private final RecoveryCodeService recoveryCodeService;
    private final PushAuthService pushAuthService;
    private final UserContactResolver contactResolver;
    private final MfaPolicyService mfaPolicyService;

    @Data
    @Builder
    public static class EnrollmentStatus {
        private String factor;
        private String label;
        private boolean enrolled;
        private int count;
        /** 未注册时的引导文案 */
        private String hint;
        private Map<String, Object> detail;
    }

    /**
     * 已注册且被策略允许的因子，按策略优先级排序。
     *
     * <p>这份名单原样成为登录二段的可选因子（{@code MfaPortImpl#evaluate} 的 availableFactors），
     * {@code LoginOrchestrator#requireAllowedFactor} 又以它为白名单复核客户端提交的因子。
     * 名单内的因子即用户可通过二段的因子。</p>
     *
     * <p>因此此处必须严格按策略的 {@code enabled_factors} 收窄。若在策略顺序之后追加
     * 「所有已注册因子」，策略白名单即被扩成全集：策略只放行 TOTP 时名单仍会出现
     * EMAIL_OTP / SMS_OTP（这两者无需注册因子，有联系方式即可下发），策略开关失去作用。
     * LoginOrchestrator 中「已注册因子取 MFA 评估结果里那份：它已经按租户 MFA 策略过滤过」
     * 依赖的正是这份过滤。</p>
     */
    public List<String> enrolledFactors(long tenantId, long userId, List<String> policyFactors) {
        Map<String, Boolean> enrolled = enrollmentMap(tenantId, userId);
        List<String> result = new ArrayList<>();
        for (String factor : orderedFactors(policyFactors)) {
            if (Boolean.TRUE.equals(enrolled.get(factor))) {
                result.add(factor);
            }
        }
        return result;
    }

    /**
     * 当前用户已注册的因子（<b>不</b>按策略过滤）。
     *
     * <p>与 {@link #enrolledFactors(long, long, List)} 的差别在于是否叠加策略层：
     * 自助中心展示用户持有的全部因子，当前策略未放行的同样列出（含由
     * {@code allow_recovery_code} 单独管理、不在因子白名单内的恢复码）；
     * 登录二段只返回本次可用的因子，必须按策略收窄。</p>
     */
    public List<String> enrolledFactors(long tenantId, long userId) {
        Map<String, Boolean> enrolled = enrollmentMap(tenantId, userId);
        List<String> result = new ArrayList<>();
        for (String factor : orderedFactors(null)) {
            if (Boolean.TRUE.equals(enrolled.get(factor))) {
                result.add(factor);
            }
        }
        for (Map.Entry<String, Boolean> entry : enrolled.entrySet()) {
            if (Boolean.TRUE.equals(entry.getValue()) && !result.contains(entry.getKey())) {
                result.add(entry.getKey());
            }
        }
        return result;
    }

    /** 策略给出的因子顺序即优先级；策略未配置或为空时按内置默认档处理。 */
    private List<String> orderedFactors(List<String> policyFactors) {
        return policyFactors == null || policyFactors.isEmpty()
                ? MfaPolicyService.factorList(MfaPolicyService.DEFAULT_FACTORS)
                : policyFactors;
    }

    public Map<String, Boolean> enrollmentMap(long tenantId, long userId) {
        Map<String, Boolean> map = new LinkedHashMap<>();
        map.put(MfaFactors.TOTP, safeInt(() -> totpService.countVerified(tenantId, userId)) > 0);
        map.put(MfaFactors.WEBAUTHN, safeInt(() -> webAuthnService.countCredentials(tenantId, userId)) > 0);
        map.put(MfaFactors.PASSKEY, safeInt(() -> webAuthnService.countPasskeys(tenantId, userId)) > 0);
        map.put(MfaFactors.EMAIL_OTP, safeBool(() -> contactResolver.hasEmail(tenantId, userId)));
        map.put(MfaFactors.SMS_OTP, safeBool(() -> contactResolver.hasMobile(tenantId, userId)));
        map.put(MfaFactors.PUSH, safeInt(() -> pushAuthService.countDevices(tenantId, userId)) > 0);
        map.put(MfaFactors.RECOVERY_CODE, safeBool(() -> recoveryCodeService.hasRemaining(tenantId, userId)));
        map.put(MfaFactors.MAGIC_LINK, safeBool(() -> contactResolver.hasEmail(tenantId, userId)));
        return map;
    }

    /** 自助中心用：全量因子的注册状态清单，含引导文案。 */
    public List<EnrollmentStatus> describe(long tenantId, long userId) {
        List<EnrollmentStatus> result = new ArrayList<>();
        result.add(status(MfaFactors.PASSKEY, "通行密钥 / 安全密钥",
                safeInt(() -> webAuthnService.countCredentials(tenantId, userId)),
                "使用指纹、面容或安全密钥登录，推荐优先注册"));
        result.add(status(MfaFactors.TOTP, "TOTP 认证器",
                safeInt(() -> totpService.countVerified(tenantId, userId)),
                "绑定 Google Authenticator / 阿里郎等时间口令应用"));
        result.add(status(MfaFactors.PUSH, "推送认证",
                safeInt(() -> pushAuthService.countDevices(tenantId, userId)),
                "在手机端批准登录请求"));
        result.add(status(MfaFactors.EMAIL_OTP, "邮箱验证码",
                safeBool(() -> contactResolver.hasEmail(tenantId, userId)) ? 1 : 0,
                "请先在个人资料中维护并验证邮箱"));
        result.add(status(MfaFactors.SMS_OTP, "短信验证码",
                safeBool(() -> contactResolver.hasMobile(tenantId, userId)) ? 1 : 0,
                "请先在个人资料中维护并验证手机号"));
        result.add(status(MfaFactors.MAGIC_LINK, "魔法链接",
                safeBool(() -> contactResolver.hasEmail(tenantId, userId)) ? 1 : 0,
                "邮箱收到链接后点击即可免密登录"));
        result.add(status(MfaFactors.RECOVERY_CODE, "恢复码",
                safeInt(() -> recoveryCodeService.remaining(tenantId, userId)),
                "丢失认证器时的兜底登录方式，仅生成时可见明文"));
        return result;
    }

    private EnrollmentStatus status(String factor, String label, int count, String hint) {
        Map<String, Object> detail = new LinkedHashMap<>();
        detail.put("count", count);
        return EnrollmentStatus.builder()
                .factor(factor)
                .label(label)
                .enrolled(count > 0)
                .count(count)
                .hint(count > 0 ? null : hint)
                .detail(detail)
                .build();
    }

    /**
     * 用户是否注册过任何因子（不看策略）。
     *
     * <p>用于区分「未注册任何因子」与「已注册但当前策略全部不放行」两种情况，
     * 否则被策略阻止的账号会收到「尚未注册因子」的误导提示。</p>
     */
    public boolean hasAnyEnrolled(long tenantId, long userId) {
        return enrollmentMap(tenantId, userId).values().stream().anyMatch(Boolean.TRUE::equals);
    }

    /** 策略是否允许恢复码作为兜底因子。 */
    public boolean recoveryCodeAllowed(long tenantId, Long appId, Long policyId) {
        var policy = mfaPolicyService.resolveEffective(tenantId, appId, policyId);
        if (policy == null || policy.getAllowRecoveryCode() == null) {
            return true;
        }
        return policy.getAllowRecoveryCode() != 0;
    }

    private static int safeInt(java.util.function.IntSupplier supplier) {
        try {
            return supplier.getAsInt();
        } catch (Exception e) {
            log.debug("查询因子注册数失败: {}", e.getMessage());
            return 0;
        }
    }

    private static boolean safeBool(java.util.function.BooleanSupplier supplier) {
        try {
            return supplier.getAsBoolean();
        } catch (Exception e) {
            log.debug("查询因子注册态失败: {}", e.getMessage());
            return false;
        }
    }
}
