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
 * Agent 调用审计 nxi_agent_call_log：哪个 Agent、在谁的上下文里、调用了什么工具、
 * 策略如何裁决、结果如何。
 *
 * <p>{@link #argumentsDigest} / {@link #resultDigest} 只存脱敏后的摘要 —— 工具入参与返回值
 * 常含个人信息或密钥，全量落库会把审计表变成新的数据泄露面。上下文摘要走 {@link #context}
 * JSON 列，由调用方自行裁剪。</p>
 */
@Data
@Builder
@NoArgsConstructor
@AllArgsConstructor
@TableName("nxi_agent_call_log")
public class NhiAgentCallLogEntity {

    @TableId(value = "id", type = IdType.AUTO)
    private Long id;

    private Long tenantId;
    private String traceId;

    /** nxi_agent.id */
    private Long agentId;

    /** 冗余 Agent 名称，避免 Agent 退役后审计记录失去可读性 */
    private String agentName;

    /** API/DELEGATED_ACTION/TOOL */
    private String callType;

    private String toolName;

    /** 代表哪个用户行动 */
    private Long onBehalfOfUserId;

    private String delegationId;
    private String sessionId;

    /** 调用上下文（会话、任务、提示摘要），JSON 原文 */
    private String context;

    /** 参数摘要（脱敏后哈希） */
    private String argumentsDigest;
    private Integer argumentsSize;

    /** ALLOW/DENY/STEP_UP/APPROVAL_REQUIRED */
    private String decision;

    private String matchedPolicyCode;
    private String denyReason;

    /** SUCCESS/ERROR/TIMEOUT */
    private String resultStatus;

    private String resultDigest;
    private Integer resultSize;
    private String errorMessage;
    private Integer durationMs;
    private String ip;

    @TableField(fill = FieldFill.INSERT)
    private LocalDateTime createdAt;
}
