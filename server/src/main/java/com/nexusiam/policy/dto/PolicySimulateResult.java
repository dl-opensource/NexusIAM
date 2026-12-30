package com.nexusiam.policy.dto;

import com.nexusiam.policy.engine.EvaluationTrace;
import io.swagger.v3.oas.annotations.media.Schema;
import lombok.Data;

import java.io.Serializable;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;

@Data
@Schema(description = "策略试跑结果")
public class PolicySimulateResult implements Serializable {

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

    @Schema(description = "命中链文本，前端直接展示「为什么被拒绝」")
    private List<String> evaluationPath = new ArrayList<>();

    @Schema(description = "结构化命中链")
    private List<EvaluationTrace> traces = new ArrayList<>();

    @Schema(description = "参与求值的候选策略数")
    private int candidateCount;

    @Schema(description = "命中（含影子）策略数")
    private int matchedCount;

    @Schema(description = "风险分")
    private Integer riskScore;

    @Schema(description = "耗时(毫秒)")
    private long durationMs;

    @Schema(description = "求值时的完整变量快照，仅 includeVariables=true 时返回")
    private Map<String, Object> variables;
}
