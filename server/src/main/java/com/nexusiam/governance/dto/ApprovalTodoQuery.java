package com.nexusiam.governance.dto;

import com.nexusiam.common.api.PageQuery;
import io.swagger.v3.oas.annotations.media.Schema;
import lombok.Data;
import lombok.EqualsAndHashCode;

/**
 * 我的审批待办检索条件。审批人恒为当前登录人，不接受外部指定，避免越权翻看他人待办。
 */
@Data
@EqualsAndHashCode(callSuper = true)
@Schema(description = "审批待办检索条件")
public class ApprovalTodoQuery extends PageQuery {

    @Schema(description = "PENDING/DONE/EXPIRED，缺省 PENDING")
    private String status;

    @Schema(description = "TEMP_PERMISSION/ACCESS_REVIEW/ROLE_CHANGE")
    private String businessType;

    @Schema(description = "只看已过截止时间仍未处理的待办")
    private Boolean overdue;
}
