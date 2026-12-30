package com.nexusiam.common.event;

import com.nexusiam.common.api.TraceContext;
import com.nexusiam.common.tenant.TenantContext;
import com.nexusiam.common.util.CodecUtils;
import lombok.Getter;

import java.time.LocalDateTime;
import java.util.LinkedHashMap;
import java.util.Map;

/**
 * 身份事件。既用于进程内解耦（Spring 事件），也作为 Webhook 对外推送的载荷。
 */
@Getter
public class IdentityEvent {

    private final String eventId;
    private final String eventType;
    private final Long tenantId;
    private final String traceId;
    private final LocalDateTime occurredAt;
    private final Map<String, Object> payload;

    private IdentityEvent(String eventType, Long tenantId, Map<String, Object> payload) {
        this.eventId = CodecUtils.uuid();
        this.eventType = eventType;
        this.tenantId = tenantId == null ? TenantContext.effectiveTenantId() : tenantId;
        this.traceId = TraceContext.currentTraceId();
        this.occurredAt = LocalDateTime.now();
        this.payload = payload == null ? new LinkedHashMap<>() : payload;
    }

    public static IdentityEvent of(String eventType) {
        return new IdentityEvent(eventType, null, new LinkedHashMap<>());
    }

    public static IdentityEvent of(String eventType, Long tenantId) {
        return new IdentityEvent(eventType, tenantId, new LinkedHashMap<>());
    }

    public IdentityEvent with(String key, Object value) {
        if (key != null) {
            payload.put(key, value);
        }
        return this;
    }

    public Map<String, Object> toWebhookBody() {
        Map<String, Object> body = new LinkedHashMap<>();
        body.put("eventId", eventId);
        body.put("eventType", eventType);
        body.put("tenantId", tenantId);
        body.put("traceId", traceId);
        body.put("occurredAt", occurredAt.toString());
        body.put("data", payload);
        return body;
    }
}
