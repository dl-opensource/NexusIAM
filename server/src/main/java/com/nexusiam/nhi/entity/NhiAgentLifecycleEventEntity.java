package com.nexusiam.nhi.entity;

import com.baomidou.mybatisplus.annotation.FieldFill;
import com.baomidou.mybatisplus.annotation.IdType;
import com.baomidou.mybatisplus.annotation.TableField;
import com.baomidou.mybatisplus.annotation.TableId;
import com.baomidou.mybatisplus.annotation.TableName;
import lombok.AllArgsConstructor;
import lombok.Builder;
import lombok.Data;
import lombok.NoArgsConstructor;

import java.time.LocalDateTime;

/**
 * Agent 生命周期事件 nxi_agent_lifecycle_event：注册、评审、激活、暂停、恢复、退役、凭证轮换等
 * 状态跃迁的 append-only 轨迹。治理审查时靠它还原"这个 Agent 是谁在什么时候放行的"。
 */
@Data
@Builder
@NoArgsConstructor
@AllArgsConstructor
@TableName("nxi_agent_lifecycle_event")
public class NhiAgentLifecycleEventEntity {

    @TableId(value = "id", type = IdType.AUTO)
    private Long id;

    private Long tenantId;

    /** nxi_agent.id（不是对外的 agent_id 字符串） */
    private Long agentId;

    private String fromStage;

    /** DRAFT/REVIEW/ACTIVE/SUSPENDED/DECOMMISSIONED */
    private String toStage;

    /** CREATE/REVIEW/APPROVE/SUSPEND/RESUME/DECOMMISSION/ROTATE/SCOPE_CHANGE */
    private String eventType;

    private String reason;
    private String operator;

    @TableField(fill = FieldFill.INSERT)
    private LocalDateTime createdAt;
}
