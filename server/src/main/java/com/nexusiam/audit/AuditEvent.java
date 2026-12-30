package com.nexusiam.audit;

import lombok.Builder;
import lombok.Data;

import java.time.LocalDateTime;
import java.util.HashMap;
import java.util.LinkedHashMap;
import java.util.Map;

/**
 * 审计事件。所有身份相关操作统一通过 {@link AuditService#record(AuditEvent)} 落库，
 * 形成 append-only 且带哈希链的不可篡改记录。
 */
@Data
@Builder
public class AuditEvent {

    private Long tenantId;
    private String traceId;
    private String eventId;

    private AuditCategory category;
    private String eventType;
    private String action;
    private AuditResult result;
    private AuditSeverity severity;

    private String actorType;
    private String actorId;
    private String actorName;
    private String actorIp;
    private String actorGeo;
    private String actorDevice;
    private String actorUserAgent;

    private String targetType;
    private String targetId;
    private String targetName;
    private Long appId;
    private String resource;

    private Map<String, Object> detail;
    private Object beforeValue;
    private Object afterValue;

    private String errorCode;
    private String errorMessage;

    private LocalDateTime occurredAt;

    /**
     * 追加一条明细。
     *
     * <p><b>必须容忍调用方传入的不可变 Map</b>：{@code .detail(Map.of(...))} 是
     * {@code ImmutableCollections.MapN}，直接 {@code put} 抛 {@code UnsupportedOperationException}，
     * 而 {@code AuditService.record} 按设计忽略异常只留一行 error 日志，该条审计会静默丢失。
     * 典型触发点是平台管理员切换租户：{@code AuditService.enrich} 在该路径上必然向 detail 补充
     * {@code actingTenantId} 与 {@code actorHomeTenantId}，因此不可变 detail 与切换租户同时出现会丢失
     * 目标租户中确定操作者与生效租户的唯一证据。
     *
     * <p>判据使用 {@code instanceof HashMap} 而非具体类型名：{@link LinkedHashMap} 是 {@code HashMap}
     * 的子类，拷贝只发生一次，之后每次追加仍是原地 {@code put}。</p>
     */
    public AuditEvent addDetail(String key, Object value) {
        if (key == null || value == null) {
            return this;
        }
        if (this.detail == null) {
            this.detail = new LinkedHashMap<>();
        } else if (!(this.detail instanceof HashMap)) {
            this.detail = new LinkedHashMap<>(this.detail);
        }
        this.detail.put(key, value);
        return this;
    }

    /** 生成用于哈希链计算的规范化载荷，字段清单与顺序由 {@link AuditChainPayload} 统一持有。 */
    public String canonicalPayload() {
        return AuditChainPayload.of(this);
    }
}
