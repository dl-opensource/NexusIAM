package com.nexusiam.sync.scim;

import com.fasterxml.jackson.databind.ObjectMapper;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.http.HttpStatus;
import org.springframework.security.access.AccessDeniedException;
import org.springframework.security.core.AuthenticationException;
import org.springframework.security.web.AuthenticationEntryPoint;
import org.springframework.security.web.access.AccessDeniedHandler;
import org.springframework.stereotype.Component;

import java.io.IOException;
import java.nio.charset.StandardCharsets;

/**
 * {@code /scim/v2/**} 在<b>过滤链阶段</b>的认证失败与越权响应。
 *
 * <p>这两个分支走不到 {@link ScimRestController} 的 {@code @ExceptionHandler}：机器凭证没验出主体时，
 * 是 {@code ExceptionTranslationFilter} 直接调 EntryPoint 出 401 的，请求根本没进 DispatcherServlet。
 * 默认的 {@code RestAuthenticationEntryPoint} 输出项目的 {@code R<T>} 信封，而 RFC 7644 §3.12 要求
 * SCIM 端点的错误体必须是 SCIM Error 文档。供给端的 provisioning 解析不了时只报
 * "unexpected response"，无法据此定位到凭证配置错误。</p>
 *
 * <p>只挂在 {@code SecurityConfig.machineFilterChain} 上，该链的 securityMatcher 仅
 * {@code /scim/v2/**}，因此不改变其它任何路径的 401/403 形态。</p>
 */
@Slf4j
@Component
@RequiredArgsConstructor
public class ScimSecurityErrorHandler implements AuthenticationEntryPoint, AccessDeniedHandler {

    /** 401 的 detail 直接写清该带什么头：SCIM 客户端把 detail 原样显示给配置的人，省一轮排查。 */
    private static final String UNAUTHENTICATED_DETAIL =
            "A valid machine credential is required: present the API key in the X-Api-Key header "
                    + "or as an Authorization: Bearer token";

    private static final String FORBIDDEN_DETAIL =
            "The presented machine credential is not allowed to perform this SCIM operation";

    private final ObjectMapper objectMapper;

    @Override
    public void commence(HttpServletRequest request, HttpServletResponse response,
                         AuthenticationException authException) throws IOException {
        log.debug("SCIM 认证失败: {} {} reason={}", request.getMethod(), request.getRequestURI(),
                authException == null ? null : authException.getMessage());
        // ServiceProviderConfig 里声明的认证方案就是 oauthbearertoken，
        // RFC 6750 §3 要求 401 带上 WWW-Authenticate，客户端据此决定用哪种凭证重试
        write(response, HttpStatus.UNAUTHORIZED, UNAUTHENTICATED_DETAIL, "Bearer realm=\"nexusiam-scim\"");
    }

    @Override
    public void handle(HttpServletRequest request, HttpServletResponse response,
                       AccessDeniedException accessDeniedException) throws IOException {
        log.debug("SCIM 越权: {} {} reason={}", request.getMethod(), request.getRequestURI(),
                accessDeniedException.getMessage());
        write(response, HttpStatus.FORBIDDEN, FORBIDDEN_DETAIL, null);
    }

    private void write(HttpServletResponse response, HttpStatus status, String detail, String wwwAuthenticate)
            throws IOException {
        if (response.isCommitted()) {
            return;
        }
        // 上游过滤器可能已经写过 R<T> 信封的头，重置后再按 SCIM 形态输出；
        // 挑战头必须在 reset 之后设置，否则会被一并清掉
        response.reset();
        response.setStatus(status.value());
        response.setContentType(ScimConstants.CONTENT_TYPE_SCIM);
        response.setCharacterEncoding(StandardCharsets.UTF_8.name());
        response.setHeader("Cache-Control", "no-store");
        if (wwwAuthenticate != null) {
            response.setHeader("WWW-Authenticate", wwwAuthenticate);
        }
        // scimType 留空：RFC 7644 §3.12 的 scimType 只定义了 400/409/501 的具体类型，401/403 不该编一个
        objectMapper.writeValue(response.getOutputStream(), ScimResponses.error(status.value(), null, detail));
    }
}
