package com.nexusiam.common.web;

import com.nexusiam.common.api.TraceContext;
import jakarta.servlet.FilterChain;
import jakarta.servlet.ServletException;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import org.slf4j.MDC;
import org.springframework.core.Ordered;
import org.springframework.core.annotation.Order;
import org.springframework.stereotype.Component;
import org.springframework.web.filter.OncePerRequestFilter;

import java.io.IOException;

/**
 * 为每个请求分配 traceId，并写入 MDC、响应头，保证"每条身份事件都有结构化日志和 Trace ID"。
 */
@Component
@Order(Ordered.HIGHEST_PRECEDENCE)
public class TraceFilter extends OncePerRequestFilter {

    @Override
    protected void doFilterInternal(HttpServletRequest request, HttpServletResponse response, FilterChain chain)
            throws ServletException, IOException {
        String traceId = request.getHeader(TraceContext.HEADER_TRACE_ID);
        if (traceId == null || traceId.isBlank() || traceId.length() > 64) {
            traceId = TraceContext.newTraceId();
        }
        try {
            TraceContext.put(traceId);
            response.setHeader(TraceContext.HEADER_TRACE_ID, traceId);
            chain.doFilter(request, response);
        } finally {
            MDC.clear();
            TraceContext.clear();
        }
    }
}
