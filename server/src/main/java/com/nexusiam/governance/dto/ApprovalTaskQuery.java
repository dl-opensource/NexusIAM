package com.nexusiam.governance.dto;

import com.nexusiam.common.api.PageQuery;
import io.swagger.v3.oas.annotations.media.Schema;
import lombok.Data;
import lombok.EqualsAndHashCode;

/**
 * 审批实例检索条件。
 */
@Data
@EqualsAndHashCode(callSuper = true)
@Schema(description = "审批实例检索条件")
public class ApprovalTaskQuery extends PageQuery {

    @Schema(description = "PENDING/APPROVED/REJECTED/TIMEOUT/CANCELLED")
    private String status;

    @Schema(description = "TEMP_PERMISSION/ACCESS_REVIEW/ROLE_CHANGE")
    private String businessType;

    private Long businessId;

    private Long flowId;

    @Schema(description = "发起人 ID")
    private Long applicantId;

    @Schema(description = "只看待办的审批人 ID；配合 status=PENDING 即为「待我审批」")
    private Long approverId;

    @Schema(description = "只看已超时的实例")
    private Boolean overdue;
}
