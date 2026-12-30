package com.nexusiam.nhi.entity;

import com.baomidou.mybatisplus.annotation.FieldFill;
import com.baomidou.mybatisplus.annotation.IdType;
import com.baomidou.mybatisplus.annotation.TableField;
import com.baomidou.mybatisplus.annotation.TableId;
import com.baomidou.mybatisplus.annotation.TableLogic;
import com.baomidou.mybatisplus.annotation.TableName;
import lombok.AllArgsConstructor;
import lombok.Builder;
import lombok.Data;
import lombok.NoArgsConstructor;

import java.time.LocalDateTime;

/**
 * AI Agent 身份 nxi_agent。
 *
 * <p>Agent 与服务账号是两类不同的主体：服务账号是"某段代码在跑"，Agent 是"某个自主决策体
 * 在代表人或另一个 Agent 行动"，因此它额外携带信任级别、沙箱、工具白名单与
 * 委派深度等治理属性。{@link #dataScope} 是 JSON 原文，结构由策略引擎解释。</p>
 */
@Data
@Builder
@NoArgsConstructor
@AllArgsConstructor
@TableName("nxi_agent")
public class NhiAgentEntity {

    @TableId(value = "id", type = IdType.AUTO)
    private Long id;

    private Long tenantId;

    /** Agent 全局唯一标识（租户内唯一） */
    private String agentId;

    private String name;
    private String description;

    /** GENERIC/CHATBOT/AUTOMATION/COPILOT */
    private String kind;

    private String vendor;

    /** 底层模型标识，如 gpt-4o / qwen-max */
    private String model;

    private String version;

    private Long ownerUserId;
    private Long ownerOrgId;

    /** Agent 复用的服务账号，credential_type = CLIENT_SECRET 时必填 */
    private Long serviceAccountId;

    /** CLIENT_SECRET/JWT_BEARER/MTLS/API_KEY */
    private String credentialType;

    /** JWT_BEARER / MTLS 的验签公钥（X.509 SubjectPublicKeyInfo PEM） */
    private String publicKeyPem;

    private Integer mtlsEnabled;

    /** SANDBOX/STANDARD/TRUSTED */
    private String trustLevel;

    /** 是否强制人工确认高危操作 */
    private Integer sandboxMode;

    private Integer maxConcurrency;
    private Integer rateLimitPerMinute;

    /**
     * 每日 Token 预算，0 表示不限。
     *
     * <p><b>只登记、不拦截</b>：平台没有接 LLM 网关，调用上报里只有参数/返回值长度与耗时，
     * 没有任何一条路径能拿到模型 Token 用量。用字符数折算 Token 等于编数据，
     * 因此这一列只作为治理登记值参与审计留痕，运行时不读它 —— 界面上也照实说明。</p>
     */
    private Long dailyTokenBudget;

    /** 可访问的数据范围（组织/标签/行级），JSON 原文 */
    private String dataScope;

    /** 可调用工具白名单，支持通配（如 crm:*） */
    private String allowedToolPatterns;

    private String deniedToolPatterns;

    /** 是否允许代表用户行动 */
    private Integer delegationEnabled;

    /** 委派链最大深度 */
    private Integer delegationMaxLevel;

    /** 需人工确认的工具/动作，逗号分隔 */
    private String requireHumanApprovalFor;

    /** DRAFT/REVIEW/ACTIVE/SUSPENDED/DECOMMISSIONED */
    private String lifecycleStage;

    private LocalDateTime decommissionAt;
    private Integer reviewIntervalDays;
    private LocalDateTime lastReviewAt;
    private LocalDateTime lastActiveAt;

    /** ACTIVE/DISABLED/REVOKED */
    private String status;

    @TableField(fill = FieldFill.INSERT)
    private LocalDateTime createdAt;

    @TableField(fill = FieldFill.INSERT_UPDATE)
    private LocalDateTime updatedAt;

    @TableField(fill = FieldFill.INSERT)
    private String createdBy;

    @TableLogic
    private Integer deleted;
}
