package com.nexusiam.authz.spi;

import lombok.Builder;
import lombok.Data;

import java.util.ArrayList;
import java.util.List;

/**
 * 授权决策结果（PDP 出参）。
 *
 * <p>除传统 ALLOW/DENY 外，NexusIAM 支持 {@code STEP_UP}——
 * 权限本身满足但当前风险不可接受时，要求调用方升级认证强度后重试。</p>
 */
@Data
@Builder
public class AuthzDecision {

    public enum Effect {
        ALLOW, DENY, STEP_UP, INDETERMINATE
    }

    private Effect effect;

    /** STEP_UP 时要求补充的认证因子 */
    @Builder.Default
    private List<String> stepUpFactors = new ArrayList<>();

    private Long matchedPolicyId;
    private String matchedPolicyCode;
    private Integer matchedPolicyVersion;
    private String reason;

    /** 规则命中链，用于"为什么被拒绝/放行"的可解释性展示 */
    @Builder.Default
    private List<String> evaluationPath = new ArrayList<>();

    private Integer riskScore;
    private long durationMs;

    public boolean isAllowed() {
        return effect == Effect.ALLOW;
    }

    public boolean isDenied() {
        return effect == Effect.DENY;
    }

    public boolean isStepUp() {
        return effect == Effect.STEP_UP;
    }

    public static AuthzDecision allow(String reason) {
        return AuthzDecision.builder().effect(Effect.ALLOW).reason(reason).build();
    }

    public static AuthzDecision deny(String reason) {
        return AuthzDecision.builder().effect(Effect.DENY).reason(reason).build();
    }

    public static AuthzDecision stepUp(String reason, List<String> factors) {
        return AuthzDecision.builder()
                .effect(Effect.STEP_UP)
                .reason(reason)
                .stepUpFactors(factors == null ? new ArrayList<>() : factors)
                .build();
    }

    public static AuthzDecision indeterminate(String reason) {
        return AuthzDecision.builder().effect(Effect.INDETERMINATE).reason(reason).build();
    }
}
