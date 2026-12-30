package com.nexusiam.policy.dto;

import com.nexusiam.authz.spi.AuthzDecision;
import com.nexusiam.policy.engine.EvaluationTrace;
import com.nexusiam.policy.engine.PolicyDecisionResult;
import io.swagger.v3.oas.annotations.media.Schema;
import lombok.Data;

import java.io.Serializable;
import java.util.ArrayList;
import java.util.List;

@Data
@Schema(description = "授权决策响应")
public class AuthzDecisionVO implements Serializable {

    @Schema(description = "决策效果", allowableValues = {"ALLOW", "DENY", "STEP_UP", "INDETERMINATE"})
    private String effect;

    @Schema(description = "是否放行")
    private boolean allowed;

    @Schema(description = "STEP_UP 时要求补充的认证因子")
    private List<String> stepUpFactors = new ArrayList<>();

    @Schema(description = "命中策略 ID")
    private Long matchedPolicyId;

    @Schema(description = "命中策略编码")
    private String matchedPolicyCode;

    @Schema(description = "命中策略版本")
    private Integer matchedPolicyVersion;

    @Schema(description = "决策理由")
    private String reason;

    @Schema(description = "命中链文本")
    private List<String> evaluationPath = new ArrayList<>();

    @Schema(description = "结构化命中链，verbose=true 时返回")
    private List<EvaluationTrace> traces;

    @Schema(description = "风险分")
    private Integer riskScore;

    @Schema(description = "决策耗时(毫秒)")
    private long durationMs;

    @Schema(description = "链路追踪 ID")
    private String traceId;

    @Schema(description = "回显的资源与动作，便于批量结果对齐")
    private String resource;

    @Schema(description = "回显的主体 ID")
    private String subjectId;

    public static AuthzDecisionVO of(PolicyDecisionResult result, boolean verbose) {
        AuthzDecision decision = result.decision();
        AuthzDecisionVO vo = new AuthzDecisionVO();
        vo.setEffect(decision.getEffect() == null ? "INDETERMINATE" : decision.getEffect().name());
        vo.setAllowed(decision.isAllowed());
        vo.setStepUpFactors(decision.getStepUpFactors() == null ? new ArrayList<>() : decision.getStepUpFactors());
        vo.setMatchedPolicyId(decision.getMatchedPolicyId());
        vo.setMatchedPolicyCode(decision.getMatchedPolicyCode());
        vo.setMatchedPolicyVersion(decision.getMatchedPolicyVersion());
        vo.setReason(decision.getReason());
        vo.setEvaluationPath(decision.getEvaluationPath() == null ? new ArrayList<>() : decision.getEvaluationPath());
        vo.setTraces(verbose ? result.traces() : null);
        vo.setRiskScore(decision.getRiskScore());
        vo.setDurationMs(decision.getDurationMs());
        if (result.request() != null) {
            vo.setTraceId(result.request().getTraceId());
            vo.setResource(result.request().getResource());
            vo.setSubjectId(result.request().getSubjectId());
        }
        return vo;
    }
}
