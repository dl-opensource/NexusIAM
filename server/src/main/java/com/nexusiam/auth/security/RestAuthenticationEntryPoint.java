package com.nexusiam.auth.security;

import com.fasterxml.jackson.databind.ObjectMapper;
import com.nexusiam.common.api.ErrorCode;
import com.nexusiam.common.api.R;
import com.nexusiam.common.api.TraceContext;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import lombok.RequiredArgsConstructor;
import org.springframework.http.MediaType;
import org.springframework.security.core.AuthenticationException;
import org.springframework.security.web.AuthenticationEntryPoint;
import org.springframework.stereotype.Component;

import java.io.IOException;
import java.nio.charset.StandardCharsets;

/** 未认证时返回统一 JSON 结构，而不是重定向到服务端登录页。 */
@Component
@RequiredArgsConstructor
public class RestAuthenticationEntryPoint implements AuthenticationEntryPoint {

    private final ObjectMapper objectMapper;

    @Override
    public void commence(HttpServletRequest request, HttpServletResponse response,
                         AuthenticationException authException) throws IOException {
        if (response.isCommitted()) {
            return;
        }
        response.setStatus(HttpServletResponse.SC_UNAUTHORIZED);
        response.setContentType(MediaType.APPLICATION_JSON_VALUE);
        response.setCharacterEncoding(StandardCharsets.UTF_8.name());
        response.setHeader("X-Trace-Id", TraceContext.currentTraceId());
        R<Void> body = R.fail(ErrorCode.UNAUTHENTICATED, "未认证或会话已失效，请重新登录");
        response.getOutputStream().write(objectMapper.writeValueAsBytes(body));
    }
}
