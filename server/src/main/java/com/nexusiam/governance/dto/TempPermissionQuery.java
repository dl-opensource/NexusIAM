package com.nexusiam.governance.dto;

import com.nexusiam.common.api.PageQuery;
import io.swagger.v3.oas.annotations.media.Schema;
import lombok.Data;
import lombok.EqualsAndHashCode;

import java.time.LocalDateTime;

/**
 * 临时权限工单检索条件。
 */
@Data
@EqualsAndHashCode(callSuper = true)
@Schema(description = "临时权限检索条件")
public class TempPermissionQuery extends PageQuery {

    @Schema(description = "PENDING/APPROVED/REJECTED/ACTIVE/EXPIRED/REVOKED/CANCELLED")
    private String status;

    @Schema(description = "ROLE/PERMISSION/RESOURCE")
    private String grantType;

    @Schema(description = "被授权主体类型")
    private String subjectType;

    private Long subjectId;

    @Schema(description = "发起人 ID；配合 onlyMine 使用")
    private Long applicantId;

    private Long roleId;

    private Long approvalFlowId;

    @Schema(description = "LOW/MEDIUM/HIGH/CRITICAL")
    private String riskLevel;

    @Schema(description = "只看到期时间早于该时刻的工单")
    private LocalDateTime expireBefore;

    @Schema(description = "只看该时刻之后到期的工单")
    private LocalDateTime expireAfter;

    @Schema(description = "只看自动通过的工单")
    private Boolean autoApproved;
}
