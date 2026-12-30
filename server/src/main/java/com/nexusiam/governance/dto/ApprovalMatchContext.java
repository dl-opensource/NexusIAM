package com.nexusiam.governance.dto;

import io.swagger.v3.oas.annotations.media.Schema;
import lombok.Builder;
import lombok.Data;

import java.io.Serializable;

/**
 * 审批流命中判定的上下文。
 *
 * <p>发起审批的业务方（临时权限、访问审查、角色变更）把自己能提供的字段填进来，
 * 由 {@code ApprovalFlowService} 逐条比对 {@code nxi_approval_flow.match_conditions}。
 * 上下文里为 null 的字段视为"不参与比较"，对应条件即不限制。</p>
 */
@Data
@Builder
@Schema(description = "审批流命中上下文")
public class ApprovalMatchContext implements Serializable {

    @Schema(description = "LOW/MEDIUM/HIGH/CRITICAL")
    private String riskLevel;

    @Schema(description = "ROLE/PERMISSION/RESOURCE")
    private String grantType;

    @Schema(description = "USER/GROUP/ORG/SERVICE_ACCOUNT/AGENT")
    private String subjectType;

    private Long roleId;

    @Schema(description = "申请时长（分钟）")
    private Integer durationMinutes;

    @Schema(description = "资源标识，与 resourcePatterns 做前缀/通配比较")
    private String resource;

    @Schema(description = "申请人 ID，自动通过规则的「必须代申请」判定用")
    private Long applicantId;

    @Schema(description = "被授权主体 ID")
    private Long subjectId;
}
