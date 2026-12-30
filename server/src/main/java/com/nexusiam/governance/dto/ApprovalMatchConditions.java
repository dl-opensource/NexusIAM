package com.nexusiam.governance.dto;

import io.swagger.v3.oas.annotations.media.Schema;
import lombok.Data;

import java.io.Serializable;
import java.util.List;

/**
 * 审批流命中条件，序列化后落在 {@code nxi_approval_flow.match_conditions}。
 *
 * <p>所有字段都是"留空即不限制"的语义，多个字段之间是 AND；这样一条空条件的审批流
 * 就能充当某业务类型的兜底流程。</p>
 */
@Data
@Schema(description = "审批流命中条件（留空表示不限制，字段之间为 AND）")
public class ApprovalMatchConditions implements Serializable {

    @Schema(description = "命中的风险等级：LOW/MEDIUM/HIGH/CRITICAL")
    private List<String> riskLevels;

    @Schema(description = "命中的授权类型：ROLE/PERMISSION/RESOURCE")
    private List<String> grantTypes;

    @Schema(description = "命中的主体类型：USER/GROUP/ORG/SERVICE_ACCOUNT/AGENT")
    private List<String> subjectTypes;

    @Schema(description = "命中的角色 ID（grant_type=ROLE 时比较）")
    private List<Long> roleIds;

    @Schema(description = "申请时长下限（分钟，含）")
    private Integer minDurationMinutes;

    @Schema(description = "申请时长上限（分钟，含）")
    private Integer maxDurationMinutes;

    @Schema(description = "资源前缀，支持尾部 * 通配，如 db:prod:*")
    private List<String> resourcePatterns;
}
