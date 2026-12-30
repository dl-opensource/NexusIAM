package com.nexusiam.nhi.vo;

import com.nexusiam.nhi.entity.NhiAgentLifecycleEventEntity;
import io.swagger.v3.oas.annotations.media.Schema;
import lombok.Data;

import java.time.LocalDateTime;

/**
 * Agent 生命周期事件视图。
 */
@Data
@Schema(description = "Agent 生命周期事件")
public class AgentLifecycleEventVO {

    private Long id;
    private Long tenantId;

    @Schema(description = "nxi_agent 主键")
    private Long agentId;

    @Schema(description = "Agent 对外标识，由服务层回填")
    private String agentRef;

    @Schema(description = "变更前阶段")
    private String fromStage;

    @Schema(description = "变更后阶段")
    private String toStage;

    @Schema(description = "CREATE/REVIEW/APPROVE/SUSPEND/RESUME/DECOMMISSION/ROTATE/SCOPE_CHANGE")
    private String eventType;

    private String reason;
    private String operator;
    private LocalDateTime createdAt;

    public static AgentLifecycleEventVO from(NhiAgentLifecycleEventEntity e) {
        if (e == null) {
            return null;
        }
        AgentLifecycleEventVO vo = new AgentLifecycleEventVO();
        vo.setId(e.getId());
        vo.setTenantId(e.getTenantId());
        vo.setAgentId(e.getAgentId());
        vo.setFromStage(e.getFromStage());
        vo.setToStage(e.getToStage());
        vo.setEventType(e.getEventType());
        vo.setReason(e.getReason());
        vo.setOperator(e.getOperator());
        vo.setCreatedAt(e.getCreatedAt());
        return vo;
    }
}
