package com.nexusiam.nhi.dto;

import com.nexusiam.common.api.PageQuery;
import io.swagger.v3.oas.annotations.media.Schema;
import lombok.Data;
import lombok.EqualsAndHashCode;

@Data
@EqualsAndHashCode(callSuper = true)
@Schema(description = "AI Agent 分页检索条件")
public class AgentQuery extends PageQuery {

    @Schema(description = "GENERIC/CHATBOT/AUTOMATION/COPILOT")
    private String kind;

    @Schema(description = "SANDBOX/STANDARD/TRUSTED")
    private String trustLevel;

    @Schema(description = "DRAFT/REVIEW/ACTIVE/SUSPENDED/DECOMMISSIONED")
    private String lifecycleStage;

    @Schema(description = "ACTIVE/DISABLED/REVOKED")
    private String status;

    private String vendor;

    @Schema(description = "底层模型标识")
    private String model;

    @Schema(description = "按责任人过滤")
    private Long ownerUserId;

    @Schema(description = "按复用的服务账号过滤")
    private Long serviceAccountId;

    @Schema(description = "精确匹配 Agent 对外标识")
    private String agentId;

    @Schema(description = "只看允许委派的 Agent")
    private Boolean delegationEnabled;

    @Schema(description = "只看已逾期未审查的 Agent")
    private Boolean reviewOverdue;

    @Schema(description = "只看 N 天内无任何活动的 Agent，用于识别僵尸 Agent")
    private Integer inactiveWithinDays;
}
