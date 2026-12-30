package com.nexusiam.common.api;

import org.slf4j.MDC;

import java.util.UUID;

/**
 * 链路追踪上下文。traceId 贯穿日志、审计与响应体，满足"可观测性内建"要求。
 */
public final class TraceContext {

    public static final String MDC_TRACE_ID = "traceId";
    public static final String MDC_TENANT_ID = "tenantId";
    public static final String MDC_USER_ID = "userId";
    public static final String HEADER_TRACE_ID = "X-Trace-Id";

    private TraceContext() {
    }

    public static String newTraceId() {
        return UUID.randomUUID().toString().replace("-", "");
    }

    public static void put(String traceId) {
        MDC.put(MDC_TRACE_ID, traceId);
    }

    public static String currentTraceId() {
        String traceId = MDC.get(MDC_TRACE_ID);
        return traceId == null ? "" : traceId;
    }

    public static void clear() {
        MDC.remove(MDC_TRACE_ID);
        MDC.remove(MDC_TENANT_ID);
        MDC.remove(MDC_USER_ID);
    }
}
