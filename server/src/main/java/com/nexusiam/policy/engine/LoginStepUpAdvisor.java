package com.nexusiam.policy.engine;

import com.nexusiam.authz.spi.AuthzDecision;
import com.nexusiam.authz.spi.AuthzRequest;
import com.nexusiam.common.api.TraceContext;
import lombok.Builder;
import lombok.Data;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.stereotype.Component;

import java.util.ArrayList;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Objects;
import java.util.Set;

/**
 * 登录链路的升级认证（STEP_UP）判定入口。
 *
 * <p>本类把 PDP 接到认证编排上：编排只询问本次登录是否需要补充更强的因子，
 * 求值细节仍归引擎。缺少该入口时，管理员在控制台配置的「认证强度升级」策略
 * 不会作用于真实登录。</p>
 *
 * <p>登录链路消费 STEP_UP 与「显式命中的 DENY」两种结论。ALLOW 放行；显式命中 DENY 的
 * 策略翻译成「禁止登录」。INDETERMINATE 与「没有策略命中、按引擎默认效果 DENY」都不翻译成
 * 禁止登录——后者会使所有未配策略的租户被锁定，两种 DENY 靠 {@code matchedPolicyCode} 区分。
 * 资源访问的拒绝仍由 PDP 各自的 PEP 负责。</p>
 */
@Slf4j
@Component
@RequiredArgsConstructor
public class LoginStepUpAdvisor {

    /** 登录动作在 PDP 里的资源标识，策略可用 resource="auth:login" 精确限定到认证场景。 */
    public static final String RESOURCE_LOGIN = "auth:login";
    public static final String ACTION_LOGIN = "login";
    public static final String PEP_SOURCE = "LOGIN";
    private static final String RESOURCE_TYPE_LOGIN = "AUTH_SESSION";

    /** 门户二段认证可渲染的因子。MAGIC_LINK 作为二段会打开新标签页并丢失 mfaToken，故排除。 */
    private static final Set<String> SERVED_SECOND_FACTORS =
            Set.of("TOTP", "PASSKEY", "WEBAUTHN", "EMAIL_OTP", "SMS_OTP", "PUSH", "RECOVERY_CODE");

    /** 泛化要求：策略写 MFA 表示「任意比一段更强的因子」，而不是某个具体因子编码。 */
    private static final Set<String> GENERIC_DEMANDS = Set.of("MFA", "ANY", "STEP_UP", "*");

    /** 因子强度序，下标即强度。补充的因子必须严格强于本次已呈现的一段因子，否则不构成升级。 */
    private static final List<String> STRENGTH_ORDER = List.of(
            "PASSWORD",
            "MAGIC_LINK", "EMAIL_OTP", "SMS_OTP", "RECOVERY_CODE",
            "TOTP", "PUSH",
            "WEBAUTHN", "PASSKEY");

    private final PolicyEngine policyEngine;
    private final PolicyEngineProperties properties;
    private final AuthzDecisionLogService decisionLogService;

    /** 判定结论。 */
    public enum Outcome {
        /** 不需要升级认证，按普通登录继续 */
        NOT_REQUIRED,
        /** 需要升级认证，factors 为可以接受的具体因子 */
        REQUIRED,
        /** 策略要求升级，但该用户没有任何可满足要求的因子 */
        UNENFORCEABLE,
        /** 引擎不可用，按 fail-open 放行；调用方必须留痕，不得视为「已判定且无需升级」 */
        UNAVAILABLE_OPEN,
        /** 引擎不可用且部署选择 fail-closed，本次登录应被拒绝 */
        BLOCKED
    }

    public record Verdict(Outcome outcome, List<String> factors, String reason, String policyCode) {

        static Verdict notRequired(String reason) {
            return new Verdict(Outcome.NOT_REQUIRED, List.of(), reason, null);
        }
    }

    /** 判定所需的登录上下文，全部来自认证编排已获取的数据，不额外查库。 */
    @Data
    @Builder
    public static class Probe {
        private Long tenantId;
        private Long userId;
        private String username;
        private String subjectType;
        private Long appId;
        private String ip;
        private String userAgent;
        private String deviceFingerprint;
        private int riskScore;
        private String riskLevel;
        /** 设备合规状态；未知时传 null，策略按「属性缺失即条件为假」处理 */
        private Boolean deviceCompliant;
        private boolean trustedDevice;
        /** 本次已呈现的一段因子，用于判断强度是否更高 */
        private String firstFactor;
        /** 用户已注册且门户可用的二段因子 */
        private List<String> enrolledFactors;
    }

    public Verdict advise(Probe probe) {
        if (probe == null) {
            return Verdict.notRequired("缺少登录上下文");
        }
        if (!properties.isLoginStepUpEnabled()) {
            return Verdict.notRequired("login-step-up-enabled=false，跳过策略判定");
        }
        // 短路：租户没有能产出 STEP_UP 的策略时不进入求值，避免为每次登录增加延迟
        if (!policyEngine.mayProduceStepUp(probe.getTenantId())) {
            return Verdict.notRequired("租户没有可产出 STEP_UP 的策略，跳过求值");
        }

        AuthzRequest request = toRequest(probe);
        PolicyDecisionResult result;
        try {
            // persist=false：仅在确实要求升级时补写决策日志，不为每次登录追加一次写库
            result = policyEngine.decide(request, false);
        } catch (Exception e) {
            log.warn("登录升级认证判定异常，按 {} 处理: tenantId={}, userId={}, err={}",
                    properties.isLoginStepUpFailClosed() ? "fail-closed" : "fail-open",
                    probe.getTenantId(), probe.getUserId(), e.getMessage());
            return onEngineFailure("策略引擎求值异常：" + e.getMessage(), null);
        }

        AuthzDecision decision = result == null ? null : result.decision();
        if (decision == null || decision.getEffect() == null) {
            return onEngineFailure("策略引擎未给出结论", null);
        }
        if (decision.getEffect() == AuthzDecision.Effect.INDETERMINATE) {
            log.warn("登录升级认证判定不可决，按 {} 处理: tenantId={}, userId={}, reason={}",
                    properties.isLoginStepUpFailClosed() ? "fail-closed" : "fail-open",
                    probe.getTenantId(), probe.getUserId(), decision.getReason());
            return onEngineFailure(decision.getReason(), decision.getMatchedPolicyCode());
        }
        if (decision.getEffect() != AuthzDecision.Effect.STEP_UP) {
            /*
             * 显式命中 DENY 的策略必须阻止登录。管理员配置 resource="auth:login" effect=DENY
             * 即表示封禁该登录路径，放行会使策略在登录链路中不生效。风险分超过策略阈值被降级成 DENY 的
             * 情形同理：那是策略自身计算出的结论，不是兜底。
             *
             * 「没有任何策略命中、按引擎默认效果 DENY 处理」不在此列：那会使所有未配策略的租户
             * 被锁定。两种 DENY 在结论中形态相同，靠 matchedPolicyCode 区分。
             */
            if (decision.getEffect() == AuthzDecision.Effect.DENY
                    && decision.getMatchedPolicyCode() != null) {
                return new Verdict(Outcome.BLOCKED, List.of(),
                        decision.getReason(), decision.getMatchedPolicyCode());
            }
            return Verdict.notRequired(decision.getReason());
        }

        List<String> factors = resolveFactors(decision.getStepUpFactors(), probe);
        if (factors.isEmpty()) {
            return new Verdict(Outcome.UNENFORCEABLE, List.of(),
                    decision.getReason(), decision.getMatchedPolicyCode());
        }
        decisionLogService.recordAsync(request, result);
        return new Verdict(Outcome.REQUIRED, factors,
                decision.getReason(), decision.getMatchedPolicyCode());
    }

    /**
     * 二段校验时判定用户提交的因子是否满足升级要求。
     *
     * <p>门户只渲染 {@link Verdict#factors()} 里的因子，但 /mfa/verify 的 factor 由客户端
     * 自填，服务端不复核即会出现「策略要求 PASSKEY、实际用短信验证码也能通过」。</p>
     */
    public static boolean accepts(List<String> demanded, String factor) {
        if (demanded == null || demanded.isEmpty()) {
            return true;
        }
        String candidate = normalize(factor);
        if (candidate == null) {
            return false;
        }
        for (String item : demanded) {
            String normalized = normalize(item);
            if (normalized == null) {
                continue;
            }
            if (GENERIC_DEMANDS.contains(normalized) || sameFactor(normalized, candidate)) {
                return true;
            }
        }
        return false;
    }

    // ============================== 内部方法 ==============================

    private Verdict onEngineFailure(String reason, String policyCode) {
        return properties.isLoginStepUpFailClosed()
                ? new Verdict(Outcome.BLOCKED, List.of(), reason, policyCode)
                : new Verdict(Outcome.UNAVAILABLE_OPEN, List.of(), reason, policyCode);
    }

    private AuthzRequest toRequest(Probe probe) {
        AuthzRequest request = AuthzRequest.builder()
                .tenantId(probe.getTenantId())
                .subjectType(probe.getSubjectType() == null ? "USER" : probe.getSubjectType())
                .subjectId(probe.getUserId() == null ? null : String.valueOf(probe.getUserId()))
                .subjectName(probe.getUsername())
                .resource(RESOURCE_LOGIN)
                .action(ACTION_LOGIN)
                .riskScore(probe.getRiskScore())
                .riskLevel(probe.getRiskLevel())
                .pepSource(PEP_SOURCE)
                .traceId(TraceContext.currentTraceId())
                .build();
        request.resourceAttr("type", RESOURCE_TYPE_LOGIN);
        request.resourceAttr("appId", probe.getAppId());
        request.env("ip", probe.getIp());
        request.env("userAgent", probe.getUserAgent());
        request.env("deviceFingerprint", probe.getDeviceFingerprint());
        request.env("authType", probe.getFirstFactor());
        request.env("trustedDevice", probe.isTrustedDevice());
        request.env("deviceCompliant", probe.getDeviceCompliant());
        // 判定发生在二段认证之前，此刻确实还没有使用过任何补充因子
        request.env("mfaUsed", Boolean.FALSE);
        return request;
    }

    /** 把策略要求的因子收敛成「该用户当前可用且强度更高」的具体因子列表。 */
    private List<String> resolveFactors(List<String> demanded, Probe probe) {
        List<String> asked = demanded == null || demanded.isEmpty()
                ? properties.stepUpFactors() : demanded;
        boolean anyStronger = asked.stream()
                .map(LoginStepUpAdvisor::normalize)
                .filter(Objects::nonNull)
                .anyMatch(GENERIC_DEMANDS::contains);
        int presented = rankOf(probe.getFirstFactor());
        Set<String> resolved = new LinkedHashSet<>();
        List<String> enrolled = probe.getEnrolledFactors() == null
                ? List.of() : probe.getEnrolledFactors();
        for (String factor : enrolled) {
            String normalized = normalize(factor);
            if (normalized == null || !SERVED_SECOND_FACTORS.contains(normalized)) {
                continue;
            }
            if (rankOf(normalized) <= presented) {
                continue;
            }
            boolean askedFor = anyStronger || asked.stream()
                    .map(LoginStepUpAdvisor::normalize)
                    .anyMatch(item -> item != null && sameFactor(item, normalized));
            if (askedFor) {
                resolved.add(canonical(normalized));
            }
        }
        return new ArrayList<>(resolved);
    }

    private static int rankOf(String factor) {
        String normalized = normalize(factor);
        return normalized == null ? -1 : STRENGTH_ORDER.indexOf(normalized);
    }

    /** WEBAUTHN 与 PASSKEY 在后端是同一套凭证，门户也合并成一个入口。 */
    private static boolean sameFactor(String left, String right) {
        return Objects.equals(canonical(left), canonical(right));
    }

    private static String canonical(String factor) {
        String normalized = normalize(factor);
        return "WEBAUTHN".equals(normalized) ? "PASSKEY" : normalized;
    }

    private static String normalize(String factor) {
        if (factor == null) {
            return null;
        }
        String value = factor.trim().toUpperCase(java.util.Locale.ROOT);
        return value.isEmpty() ? null : value;
    }
}
