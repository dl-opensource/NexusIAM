package com.nexusiam.policy.dto;

import com.nexusiam.common.api.PageQuery;
import io.swagger.v3.oas.annotations.media.Schema;
import lombok.Data;
import lombok.EqualsAndHashCode;

import java.time.LocalDateTime;

@Data
@EqualsAndHashCode(callSuper = true)
@Schema(description = "决策日志检索条件")
public class DecisionLogQuery extends PageQuery {

    @Schema(description = "主体类型")
    private String subjectType;

    @Schema(description = "主体 ID，精确匹配")
    private String subjectId;

    @Schema(description = "主体名称，模糊匹配")
    private String subjectName;

    @Schema(description = "资源，模糊匹配")
    private String resource;

    @Schema(description = "动作，精确匹配")
    private String action;

    @Schema(description = "决策结果", allowableValues = {"ALLOW", "DENY", "STEP_UP", "INDETERMINATE"})
    private String decision;

    @Schema(description = "命中策略编码")
    private String matchedPolicyCode;

    @Schema(description = "命中策略 ID")
    private Long matchedPolicyId;

    @Schema(description = "PEP 来源")
    private String pepSource;

    @Schema(description = "风险分下限")
    private Integer minRiskScore;

    @Schema(description = "起始时间")
    private LocalDateTime from;

    @Schema(description = "截止时间")
    private LocalDateTime to;
}
