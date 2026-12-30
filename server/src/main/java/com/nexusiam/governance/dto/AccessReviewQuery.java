package com.nexusiam.governance.dto;

import com.nexusiam.common.api.PageQuery;
import io.swagger.v3.oas.annotations.media.Schema;
import lombok.Data;
import lombok.EqualsAndHashCode;

/**
 * 访问审查活动检索条件。
 */
@Data
@EqualsAndHashCode(callSuper = true)
@Schema(description = "访问审查检索条件")
public class AccessReviewQuery extends PageQuery {

    @Schema(description = "DRAFT/IN_PROGRESS/COMPLETED/CANCELLED")
    private String status;

    @Schema(description = "ORG/ROLE/APP/TENANT")
    private String scopeType;

    @Schema(description = "ORG_LEADER/ROLE_OWNER/FIXED_USER/APP_OWNER")
    private String reviewerStrategy;

    @Schema(description = "只看已超出审查窗口仍未收尾的活动")
    private Boolean overdue;

    @Schema(description = "只看完成度低于该百分比（0-100）的活动")
    private Integer completionBelow;
}
