package com.nexusiam.auth.security;

import com.nexusiam.auth.spi.MachineCredentialValidator;
import com.nexusiam.common.tenant.TenantContext;
import com.nexusiam.common.util.IpUtils;
import com.nexusiam.identity.principal.UserPrincipal;
import jakarta.servlet.FilterChain;
import jakarta.servlet.ServletException;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import lombok.extern.slf4j.Slf4j;
import org.springframework.beans.factory.ObjectProvider;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.core.context.SecurityContext;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.stereotype.Component;
import org.springframework.web.filter.OncePerRequestFilter;

import java.io.IOException;
import java.util.Optional;

/**
 * 非人类身份认证过滤器：识别 X-Api-Key 与 Bearer 令牌，
 * 校验通过后以无状态方式写入 SecurityContext，并同步 TenantContext。
 * 无凭证时直接放行，交由后续会话认证处理。
 */
@Slf4j
@Component
public class MachineCredentialFilter extends OncePerRequestFilter {

    private static final String BEARER_PREFIX = "Bearer ";

    private final ObjectProvider<MachineCredentialValidator> validatorProvider;

    @Value("${nexusiam.security.api-key-header:X-Api-Key}")
    private String apiKeyHeader;

    @Value("${nexusiam.security.jwt-header:Authorization}")
    private String bearerHeader;

    public MachineCredentialFilter(ObjectProvider<MachineCredentialValidator> validatorProvider) {
        this.validatorProvider = validatorProvider;
    }

    @Override
    protected boolean shouldNotFilter(HttpServletRequest request) {
        if (SecurityContextHolder.getContext().getAuthentication() != null
                && SecurityContextHolder.getContext().getAuthentication().isAuthenticated()) {
            return true;
        }
        String apiKey = request.getHeader(apiKeyHeader);
        String authorization = request.getHeader(bearerHeader);
        return (apiKey == null || apiKey.isBlank())
                && (authorization == null || !authorization.startsWith(BEARER_PREFIX));
    }

    @Override
    protected void doFilterInternal(HttpServletRequest request, HttpServletResponse response,
                                    FilterChain filterChain) throws ServletException, IOException {
        MachineCredentialValidator validator = validatorProvider.getIfAvailable();
        String apiKey = request.getHeader(apiKeyHeader);
        String authorization = request.getHeader(bearerHeader);
        long started = System.currentTimeMillis();
        String credentialKind = null;
        UserPrincipal principal = null;

        if (validator != null) {
            if (apiKey != null && !apiKey.isBlank()) {
                credentialKind = "API_KEY";
                principal = validator.authenticateByApiKey(apiKey.trim()).orElse(null);
            } else if (authorization != null && authorization.startsWith(BEARER_PREFIX)) {
                credentialKind = "BEARER";
                principal = validator.authenticateByBearerToken(
                        authorization.substring(BEARER_PREFIX.length()).trim()).orElse(null);
            }
        }

        if (principal == null) {
            if (credentialKind != null) {
                log.debug("机器凭证校验未通过: kind={} path={}", credentialKind, request.getRequestURI());
            }
            filterChain.doFilter(request, response);
            return;
        }

        bindTenantContext(principal, request);
        SecurityContext context = SecurityContextHolder.createEmptyContext();
        context.setAuthentication(new UsernamePasswordAuthenticationToken(
                principal, null, principal.getAuthorities()));
        SecurityContextHolder.setContext(context);
        /*
         * 刻意不写 SecurityContextRepository。下游读的是 SecurityContextHolder，上面这行已满足需要；
         * 而 HttpSessionSecurityContextRepository.saveContext 会 request.getSession() 建一个会话、
         * 把机器主体的 SecurityContext 存进去，与「机器凭证不落会话」正好相反，也绕开了
         * machineFilterChain 的 STATELESS。后果是 API Key 使用一次即产生一枚 JSESSIONID：
         * 之后只带这枚 Cookie、不带任何凭证访问主链（IF_REQUIRED + HttpSessionSecurityContextRepository），
         * shouldNotFilter 因无凭证头而放行，SecurityContextHolderFilter 却从会话里读回机器主体，
         * 于是机器身份变成了 Cookie 身份，API Key 吊销之后它仍然有效，直到会话过期。
         */

        try {
            filterChain.doFilter(request, response);
        } finally {
            UserPrincipal authenticated = principal;
            String kind = credentialKind;
            try {
                MachineCredentialValidator v = validatorProvider.getIfAvailable();
                if (v != null) {
                    v.recordUsage(authenticated, request.getRequestURI(), request.getMethod(),
                            response.getStatus(), System.currentTimeMillis() - started);
                }
            } catch (Exception e) {
                log.debug("记录机器凭证用量失败: kind={} {}", kind, e.getMessage());
            }
        }
    }

    private void bindTenantContext(UserPrincipal principal, HttpServletRequest request) {
        TenantContext.Ctx ctx = TenantContext.optional()
                .orElseGet(() -> TenantContext.Ctx.builder().build());
        ctx.setTenantId(principal.getTenantId() == null ? TenantContext.PLATFORM_TENANT_ID : principal.getTenantId());
        ctx.setTenantCode(principal.getTenantCode());
        ctx.setUserId(principal.getId());
        ctx.setUsername(principal.getUsername());
        ctx.setPrincipalType(principal.getPrincipalType());
        ctx.setPlatformAdmin(Boolean.TRUE.equals(principal.getPlatformAdmin()));
        ctx.setClientId(principal.getUsername());
        ctx.setIp(IpUtils.clientIp(request));
        ctx.setUserAgent(request.getHeader("User-Agent"));
        TenantContext.set(ctx);
    }
}
