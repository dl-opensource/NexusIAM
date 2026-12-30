package com.nexusiam.governance.vo;

import com.nexusiam.governance.entity.GovApprovalTaskEntity;
import io.swagger.v3.oas.annotations.media.Schema;
import lombok.Data;

import java.time.LocalDateTime;
import java.util.List;

/**
 * 审批实例视图。{@code records} 与 {@code nodes} 只在详情接口回填，列表接口为 null，
 * 避免分页查询把审批轨迹一并拉回来。
 */
@Data
@Schema(description = "审批实例")
public class ApprovalTaskVO {

    private Long id;
    private Long tenantId;

    private Long flowId;
    private String flowName;

    @Schema(description = "TEMP_PERMISSION/ACCESS_REVIEW/ROLE_CHANGE")
    private String businessType;

    private Long businessId;
    private String businessNo;

    private Long applicantId;
    private String applicantName;

    private Integer currentStep;
    private Integer totalSteps;

    @Schema(description = "当前节点名称")
    private String currentStepName;

    @Schema(description = "当前节点仍需处理的审批人 ID")
    private List<Long> pendingApproverIds;

    @Schema(description = "当前节点仍需处理的审批人展示名")
    private List<String> pendingApproverNames;

    @Schema(description = "ANY=或签，ALL=会签；无待办时为 null")
    private String approveMode;

    @Schema(description = "各节点审批人快照（发起时刻的事实）")
    private List<ApprovalNodeSnapshot> nodes;

    @Schema(description = "PENDING/APPROVED/REJECTED/TIMEOUT/CANCELLED")
    private String status;

    private LocalDateTime dueAt;

    @Schema(description = "是否已超当前节点截止时间仍未结单")
    private boolean overdue;

    private LocalDateTime finishedAt;
    private LocalDateTime createdAt;
    private LocalDateTime updatedAt;

    @Schema(description = "审批轨迹，仅详情接口回填")
    private List<ApprovalRecordVO> records;

    public static ApprovalTaskVO from(GovApprovalTaskEntity e) {
        if (e == null) {
            return null;
        }
        LocalDateTime now = LocalDateTime.now();
        ApprovalTaskVO vo = new ApprovalTaskVO();
        vo.setId(e.getId());
        vo.setTenantId(e.getTenantId());
        vo.setFlowId(e.getFlowId());
        vo.setBusinessType(e.getBusinessType());
        vo.setBusinessId(e.getBusinessId());
        vo.setBusinessNo(e.getBusinessNo());
        vo.setApplicantId(e.getApplicantId());
        vo.setCurrentStep(e.getCurrentStep());
        vo.setTotalSteps(e.getTotalSteps());
        vo.setStatus(e.getStatus());
        vo.setDueAt(e.getDueAt());
        vo.setOverdue("PENDING".equals(e.getStatus()) && e.getDueAt() != null && !e.getDueAt().isAfter(now));
        vo.setFinishedAt(e.getFinishedAt());
        vo.setCreatedAt(e.getCreatedAt());
        vo.setUpdatedAt(e.getUpdatedAt());
        return vo;
    }
}
