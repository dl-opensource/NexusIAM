package com.nexusiam.policy.engine;

import com.nexusiam.authz.spi.AuthzDecision;
import com.nexusiam.authz.spi.AuthzRequest;
import io.swagger.v3.oas.annotations.media.Schema;

import java.util.List;
import java.util.Map;

/**
 * 引擎内部的完整决策结果：对外 SPI 出参 + 结构化命中链 + 变量快照。
 */
@Schema(description = "策略引擎完整决策结果")
public record PolicyDecisionResult(
        @Schema(description = "SPI 决策结果") AuthzDecision decision,
        @Schema(description = "结构化求值轨迹") List<EvaluationTrace> traces,
        @Schema(description = "原始请求") AuthzRequest request,
        @Schema(description = "参与求值的变量快照，仅试跑时返回") Map<String, Object> variables,
        @Schema(description = "参与求值的策略总数") int candidateCount,
        @Schema(description = "命中（含影子）的策略数") int matchedCount) {

    public AuthzDecision.Effect effect() {
        return decision == null ? AuthzDecision.Effect.INDETERMINATE : decision.getEffect();
    }
}
