package com.nexusiam.governance.vo;

import com.nexusiam.governance.entity.GovApprovalTodoEntity;
import io.swagger.v3.oas.annotations.media.Schema;
import lombok.Data;

import java.time.LocalDateTime;

/**
 * 审批待办视图：审批人门户「待我审批」列表的行。
 *
 * <p>业务信息（单号、申请人、事由）由服务层从关联的审批实例回填，前端一次请求就能渲染整个待办卡片，
 * 不必再按 taskId 逐条回查详情。</p>
 */
@Data
@Schema(description = "审批待办")
public class ApprovalTodoVO {

    private Long id;
    private Long tenantId;
    private Long taskId;
    private Integer step;

    @Schema(description = "节点名称")
    private String stepName;

    private Long approverId;

    @Schema(description = "ANY=或签（同节点任一人处理即可），ALL=会签（需全部处理）")
    private String approveMode;

    @Schema(description = "PENDING/DONE/EXPIRED")
    private String status;

    private LocalDateTime dueAt;

    @Schema(description = "是否已超时")
    private boolean overdue;

    private LocalDateTime createdAt;
    private LocalDateTime actedAt;

    // ==================== 关联业务信息 ====================

    @Schema(description = "TEMP_PERMISSION/ACCESS_REVIEW/ROLE_CHANGE")
    private String businessType;

    private Long businessId;
    private String businessNo;

    @Schema(description = "待办卡片标题，如「临时权限申请 TP-20260101-0001」")
    private String title;

    @Schema(description = "申请人事由摘要")
    private String summary;

    private Long applicantId;
    private String applicantName;

    @Schema(description = "实例状态：PENDING/APPROVED/REJECTED/TIMEOUT/CANCELLED")
    private String taskStatus;

    @Schema(description = "控制台跳转链接（相对路径）")
    private String linkUrl;

    public static ApprovalTodoVO from(GovApprovalTodoEntity e) {
        if (e == null) {
            return null;
        }
        LocalDateTime now = LocalDateTime.now();
        ApprovalTodoVO vo = new ApprovalTodoVO();
        vo.setId(e.getId());
        vo.setTenantId(e.getTenantId());
        vo.setTaskId(e.getTaskId());
        vo.setStep(e.getStep());
        vo.setApproverId(e.getApproverId());
        vo.setApproveMode(e.getApproveMode());
        vo.setStatus(e.getStatus());
        vo.setDueAt(e.getDueAt());
        vo.setOverdue("PENDING".equals(e.getStatus()) && e.getDueAt() != null && !e.getDueAt().isAfter(now));
        vo.setCreatedAt(e.getCreatedAt());
        vo.setActedAt(e.getActedAt());
        return vo;
    }
}
