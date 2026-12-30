package com.nexusiam.policy.engine;

import io.swagger.v3.oas.annotations.media.Schema;

/**
 * 单条策略的求值轨迹。这是拒绝/放行原因可解释性的最小单元，
 * 会被序列化成 evaluationPath 字符串数组，也原样返回给前端做命中链展示。
 */
@Schema(description = "单条策略的求值轨迹")
public record EvaluationTrace(
        @Schema(description = "策略 ID") Long policyId,
        @Schema(description = "策略编码") String policyCode,
        @Schema(description = "策略名称") String policyName,
        @Schema(description = "策略版本") Integer version,
        @Schema(description = "优先级") Integer priority,
        @Schema(description = "命中后的效果") String effect,
        @Schema(description = "授权模型") String model,
        @Schema(description = "是否影子模式") boolean dryRun,
        @Schema(description = "求值结果",
                allowableValues = {"APPLIED", "SCOPE_MISMATCH", "CONDITION_MISMATCH",
                        "SHADOW_ONLY", "OVERRIDDEN", "COMPILE_ERROR", "EVAL_ERROR", "STEP_LIMIT"})
        String outcome,
        @Schema(description = "人类可读的说明") String detail,
        @Schema(description = "该策略消耗的求值步数") Integer steps,
        @Schema(description = "该策略求值耗时(微秒)") Long micros) {

    public static final String APPLIED = "APPLIED";
    public static final String SCOPE_MISMATCH = "SCOPE_MISMATCH";
    public static final String CONDITION_MISMATCH = "CONDITION_MISMATCH";
    public static final String SHADOW_ONLY = "SHADOW_ONLY";
    public static final String OVERRIDDEN = "OVERRIDDEN";
    public static final String COMPILE_ERROR = "COMPILE_ERROR";
    public static final String EVAL_ERROR = "EVAL_ERROR";
    public static final String STEP_LIMIT = "STEP_LIMIT";

    /** 转成 evaluationPath 里的一行文本。 */
    public String toPathText() {
        StringBuilder sb = new StringBuilder();
        sb.append('[').append(priority == null ? "-" : priority).append("] ")
                .append(policyCode == null ? "?" : policyCode)
                .append("(v").append(version == null ? 0 : version).append(") ")
                .append(effect == null ? "-" : effect)
                .append(" -> ").append(outcome);
        if (detail != null && !detail.isBlank()) {
            sb.append(" : ").append(detail);
        }
        if (dryRun && !SHADOW_ONLY.equals(outcome)) {
            sb.append(" (影子模式)");
        }
        return sb.toString();
    }
}
