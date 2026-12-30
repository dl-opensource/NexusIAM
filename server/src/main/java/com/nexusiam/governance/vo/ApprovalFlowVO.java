package com.nexusiam.governance.vo;

import com.nexusiam.governance.dto.ApprovalMatchConditions;
import com.nexusiam.governance.dto.ApprovalStep;
import com.nexusiam.governance.dto.AutoApproveRule;
import com.nexusiam.governance.entity.GovApprovalFlowEntity;
import io.swagger.v3.oas.annotations.media.Schema;
import lombok.Data;

import java.time.LocalDateTime;
import java.util.List;

/**
 * 审批流定义视图：把落库的 JSON 字符串还原成结构化对象，前端不必自己解析。
 */
@Data
@Schema(description = "审批流定义")
public class ApprovalFlowVO {

    private Long id;
    private Long tenantId;
    private String code;
    private String name;

    @Schema(description = "TEMP_PERMISSION/ACCESS_REVIEW/ROLE_CHANGE")
    private String businessType;

    private ApprovalMatchConditions matchConditions;
    private List<ApprovalStep> steps;
    private List<AutoApproveRule> autoApproveRules;

    private Integer timeoutMinutes;

    @Schema(description = "REJECT/ESCALATE/AUTO_APPROVE")
    private String timeoutAction;

    @Schema(description = "逗号分隔的通知渠道")
    private String notifyChannels;

    private Integer priority;
    private String status;

    @Schema(description = "节点数，等于 steps 的长度")
    private int stepCount;

    @Schema(description = "是否平台级（tenant_id = 0）下发的流程，租户不可修改")
    private boolean platform;

    @Schema(description = "仍在运行的实例数，删除/停用前的引用提示")
    private Long runningTasks;

    private LocalDateTime createdAt;
    private LocalDateTime updatedAt;

    public static ApprovalFlowVO from(GovApprovalFlowEntity e,
                                      ApprovalMatchConditions conditions,
                                      List<ApprovalStep> steps,
                                      List<AutoApproveRule> rules) {
        if (e == null) {
            return null;
        }
        ApprovalFlowVO vo = new ApprovalFlowVO();
        vo.setId(e.getId());
        vo.setTenantId(e.getTenantId());
        vo.setCode(e.getCode());
        vo.setName(e.getName());
        vo.setBusinessType(e.getBusinessType());
        vo.setMatchConditions(conditions);
        vo.setSteps(steps);
        vo.setAutoApproveRules(rules);
        vo.setTimeoutMinutes(e.getTimeoutMinutes());
        vo.setTimeoutAction(e.getTimeoutAction());
        vo.setNotifyChannels(e.getNotifyChannels());
        vo.setPriority(e.getPriority());
        vo.setStatus(e.getStatus());
        vo.setStepCount(steps == null ? 0 : steps.size());
        vo.setPlatform(e.getTenantId() != null && e.getTenantId() == 0L);
        vo.setCreatedAt(e.getCreatedAt());
        vo.setUpdatedAt(e.getUpdatedAt());
        return vo;
    }
}
