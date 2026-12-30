package com.nexusiam.governance.dto;

import com.nexusiam.common.api.PageQuery;
import io.swagger.v3.oas.annotations.media.Schema;
import lombok.Data;
import lombok.EqualsAndHashCode;

/**
 * 审批流定义检索条件。
 */
@Data
@EqualsAndHashCode(callSuper = true)
@Schema(description = "审批流检索条件")
public class ApprovalFlowQuery extends PageQuery {

    @Schema(description = "TEMP_PERMISSION/ACCESS_REVIEW/ROLE_CHANGE")
    private String businessType;

    @Schema(description = "ACTIVE/DISABLED")
    private String status;

    @Schema(description = "REJECT/ESCALATE/AUTO_APPROVE")
    private String timeoutAction;

    @Schema(description = "是否包含平台级（tenant_id = 0）下发的审批流，默认 true")
    private Boolean includePlatform = true;
}
