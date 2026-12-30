package com.nexusiam.governance.vo;

import com.nexusiam.governance.entity.GovApprovalRecordEntity;
import io.swagger.v3.oas.annotations.media.Schema;
import lombok.Data;

import java.time.LocalDateTime;

/**
 * 审批记录视图。记录不可变，因此视图也不带任何可写字段。
 */
@Data
@Schema(description = "审批记录")
public class ApprovalRecordVO {

    private Long id;
    private Long tenantId;
    private Long taskId;

    @Schema(description = "节点序号，从 1 开始")
    private Integer step;

    @Schema(description = "节点名称，由实例的节点快照回填")
    private String stepName;

    @Schema(description = "系统动作（TIMEOUT/AUTO）时为 null")
    private Long approverId;

    private String approverName;

    @Schema(description = "APPROVE/REJECT/TRANSFER/COMMENT/TIMEOUT/AUTO")
    private String action;

    @Schema(description = "动作的中文标签，前端直接展示")
    private String actionLabel;

    private String comment;
    private LocalDateTime actedAt;

    public static ApprovalRecordVO from(GovApprovalRecordEntity e) {
        if (e == null) {
            return null;
        }
        ApprovalRecordVO vo = new ApprovalRecordVO();
        vo.setId(e.getId());
        vo.setTenantId(e.getTenantId());
        vo.setTaskId(e.getTaskId());
        vo.setStep(e.getStep());
        vo.setApproverId(e.getApproverId());
        vo.setApproverName(e.getApproverName());
        vo.setAction(e.getAction());
        vo.setActionLabel(labelOf(e.getAction()));
        vo.setComment(e.getComment());
        vo.setActedAt(e.getActedAt());
        return vo;
    }

    private static String labelOf(String action) {
        if (action == null) {
            return null;
        }
        return switch (action) {
            case "APPROVE" -> "通过";
            case "REJECT" -> "驳回";
            case "TRANSFER" -> "转办/加签";
            case "COMMENT" -> "备注";
            case "TIMEOUT" -> "超时";
            case "AUTO" -> "系统自动";
            default -> action;
        };
    }
}
