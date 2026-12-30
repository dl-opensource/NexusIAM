package com.nexusiam.auth.oidc.entity;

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
 * OIDC 授权链路流水 {@code nxi_oidc_token_event}：一跳一行，纯 append-only。
 *
 * <p>与台账分工明确：台账回答「现在是什么状态」，流水回答「怎么走到这一步的、哪一跳失败了」。
 * 失败的那一跳<b>只有流水能记</b>——{@code invalid_grant}、{@code invalid_client} 这类请求
 * 什么都不持久化，装饰器永远看不到它们。</p>
 *
 * <p>刻意不进 {@code nxi_audit_log}：审计是每租户一把 {@code ReentrantLock} 加一次
 * {@code SELECT MAX(seq_no)} 的哈希链，把每次刷新、每次内省、每次 M2M 签发都写入其中，
 * 高频客户端会在锁上排队。治理级事件才进哈希链，其余全部落在这里。</p>
 *
 * <p>表没有 {@code updated_at} 与 {@code deleted}：一行写下就不该再动。</p>
 */
@Data
@Builder
@NoArgsConstructor
@AllArgsConstructor
@TableName("nxi_oidc_token_event")
public class OidcTokenEventEntity {

    @TableId(value = "id", type = IdType.AUTO)
    private Long id;

    private Long tenantId;

    /** 同意类事件没有授权行，故可空。 */
    private String authorizationId;

    private Long appId;
    private String clientId;
    private Long userId;
    private String principalName;

    /** 产生这一跳的协议端点路径，例如 {@code /oauth2/token}。 */
    private String endpoint;

    /** 取值见 {@code OidcTokenPhases}。 */
    private String phase;

    /** SUCCESS / FAILURE / DENIED，与 {@code AuditResult} 同词表。 */
    private String result;

    /** 全链路 join 键：同一次 HTTP 请求内的多跳共用。 */
    private String traceId;

    private String sessionId;
    private String ip;
    private String userAgent;
    private Integer durationMs;

    /**
     * JSON 明细。<b>只放 scope、grant_type、error code 这类协议元数据，
     * 绝不放令牌值、也绝不放声明值</b>——声明里是用户 PII，落进流水就等于把 PII 复制了一份。
     */
    private String detail;

    private String errorCode;
    private String errorMessage;

    @TableField(fill = FieldFill.INSERT)
    private LocalDateTime createdAt;
}
