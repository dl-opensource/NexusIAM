package com.nexusiam.openapi.web;

import com.fasterxml.jackson.databind.ObjectMapper;
import com.nexusiam.common.api.BizException;
import com.nexusiam.common.api.ErrorCode;
import com.nexusiam.common.api.R;
import com.nexusiam.common.api.TraceContext;
import com.nexusiam.common.tenant.TenantContext;
import com.nexusiam.common.tenant.TenantQuotaGuard;
import com.nexusiam.openapi.service.OpenApiTokenService;
import com.nexusiam.openapi.support.OpenApiErrorPolicy;
import com.nexusiam.openapi.support.OpenApiPrincipal;
import jakarta.servlet.FilterChain;
import jakarta.servlet.ServletException;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import lombok.extern.slf4j.Slf4j;
import org.springframework.http.HttpHeaders;
import org.springframework.http.HttpMethod;
import org.springframework.http.MediaType;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.core.authority.AuthorityUtils;
import org.springframework.security.core.context.SecurityContext;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.web.filter.OncePerRequestFilter;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.util.Optional;

/**
 * 开放 API 的认证过滤器：只接受 {@code Authorization: Bearer <access_token>}。
 *
 * <p><b>不</b>复用控制台会话：{@code /open/v1/**} 走独立的无状态链，
 * 浏览器登录态不等价于应用凭据，否则任何登录用户都能冒充应用调用整租户的接口。</p>
 *
 * <p>认证成功后执行四步，顺序不可调换：</p>
 * <ol>
 *   <li>将 {@link TenantContext} 覆盖为应用所属租户（{@code TenantResolveFilter} 在此之前
 *       已按请求头/默认租户填充一次，该值供控制台与门户使用，对开放 API 只是占位）；</li>
 *   <li>写入 SecurityContext，供 {@code authorizeHttpRequests().authenticated()} 放行；</li>
 *   <li>将主体置于请求属性，调度器直接读取，不再解析令牌；</li>
 *   <li>判定租户接口速率配额，必须排在第 1 步之后，原因见 {@link #acquireQuota}。</li>
 * </ol>
 *
 * <p>请求结束后恢复原上下文：本过滤器由 {@code SecurityConfig} 直接 new 创建、
 * 不是 {@code @Component}，因此不会被 Boot 额外注册为对全站生效的 Servlet 过滤器。</p>
 */
@Slf4j
public class OpenApiAuthFilter extends OncePerRequestFilter {

    /** 认证通过后置于请求属性的主体，调度器与审计共用。 */
    public static final String PRINCIPAL_ATTRIBUTE = OpenApiAuthFilter.class.getName() + ".principal";

    private static final String BEARER_PREFIX = "Bearer ";
    private static final String TENANT_HEADER = "X-Tenant-Code";

    private final OpenApiTokenService tokenService;
    private final ObjectMapper objectMapper;
    /** 模块未装配时为空，与 {@code TenantRateLimitFilter} 同样放行：配额是商业约束，不是安全边界。 */
    private final Optional<TenantQuotaGuard> quotaGuard;

    public OpenApiAuthFilter(OpenApiTokenService tokenService, ObjectMapper objectMapper,
                             Optional<TenantQuotaGuard> quotaGuard) {
        this.tokenService = tokenService;
        this.objectMapper = objectMapper;
        this.quotaGuard = quotaGuard;
    }

    @Override
    protected void doFilterInternal(HttpServletRequest request, HttpServletResponse response,
                                    FilterChain filterChain) throws ServletException, IOException {
        if (HttpMethod.OPTIONS.matches(request.getMethod())) {
            // CORS 预检请求不带 Authorization 头，放行交由 CorsFilter 处理
            filterChain.doFilter(request, response);
            return;
        }
        String header = request.getHeader(HttpHeaders.AUTHORIZATION);
        // 前缀大小写不敏感（RFC 6750 的 auth-scheme 不区分大小写），令牌值原样交给校验器
        if (header == null || !header.regionMatches(true, 0, BEARER_PREFIX, 0, BEARER_PREFIX.length())) {
            writeError(response, OpenApiErrorPolicy.STATUS_UNAUTHORIZED, ErrorCode.UNAUTHENTICATED,
                    "缺少访问令牌，请在 Authorization 头中携带 Bearer access_token");
            return;
        }
        OpenApiPrincipal principal;
        try {
            principal = tokenService.authenticate(header.substring(BEARER_PREFIX.length()));
        } catch (BizException e) {
            writeError(response, OpenApiErrorPolicy.statusOf(e.getErrorCode()), e.getErrorCode(), e.getMessage());
            return;
        }
        String declaredTenant = request.getHeader(TENANT_HEADER);
        if (declaredTenant != null && !declaredTenant.isBlank()
                && !declaredTenant.trim().equalsIgnoreCase(principal.tenantCode())) {
            // 请求头仅表示调用方意图；与令牌反查出的租户不一致时直接拒绝，
            // 不以请求头为准，否则形成跨租户越权入口
            writeError(response, OpenApiErrorPolicy.STATUS_FORBIDDEN, ErrorCode.TENANT_FORBIDDEN,
                    "租户编码与令牌所属应用不一致");
            return;
        }

        TenantContext.Ctx previousTenant = TenantContext.get();
        SecurityContext previousSecurity = SecurityContextHolder.getContext();
        SecurityContext context = SecurityContextHolder.createEmptyContext();
        context.setAuthentication(new UsernamePasswordAuthenticationToken(principal, null,
                AuthorityUtils.createAuthorityList("ROLE_OPEN_API")));
        SecurityContextHolder.setContext(context);
        TenantContext.set(TenantContext.Ctx.builder()
                .tenantId(principal.tenantId())
                .tenantCode(principal.tenantCode())
                .username(principal.username())
                .principalType("APP")
                .clientId(principal.clientId())
                .platformAdmin(false)
                .tenantBypass(false)
                .ip(previousTenant == null ? null : previousTenant.getIp())
                .userAgent(previousTenant == null ? null : previousTenant.getUserAgent())
                .build());
        request.setAttribute(PRINCIPAL_ATTRIBUTE, principal);
        try {
            if (!acquireQuota(principal.tenantId(), response)) {
                return;
            }
            filterChain.doFilter(request, response);
        } finally {
            SecurityContextHolder.setContext(previousSecurity);
            if (previousTenant == null) {
                TenantContext.clear();
            } else {
                TenantContext.set(previousTenant);
            }
        }
    }

    /**
     * 认证之后才判定租户配额：此时 {@link TenantContext} 已覆盖为应用真实所属租户。
     *
     * <p><b>不能交由 {@code TenantRateLimitFilter} 处理。</b>其执行在认证之前，解析出的是
     * 默认租户，计数会记到与本次调用无关的租户上：调用方自身额度不减少（实际不受限），
     * 默认租户却被其他调用方的流量占满。两侧同时错误且均不报错。</p>
     *
     * <p>返回 {@code false} 表示已写出 429，调用方直接结束请求。异常一律放行：
     * 守卫内部已处理 Redis 故障，此处兜底其余未预期错误，商业约束不应使请求返回 500。</p>
     */
    private boolean acquireQuota(long tenantId, HttpServletResponse response) throws IOException {
        if (quotaGuard.isEmpty()) {
            return true;
        }
        TenantQuotaGuard.ApiQuota quota;
        try {
            quota = quotaGuard.get().acquireApiRequest(tenantId);
        } catch (RuntimeException e) {
            log.warn("开放 API 租户配额判定异常，本次放行: tenantId={}, error={}", tenantId, e.getMessage());
            return true;
        }
        if (quota.allowed()) {
            if (quota.limit() > 0) {
                response.setHeader("X-RateLimit-Limit", String.valueOf(quota.limit()));
                response.setHeader("X-RateLimit-Remaining",
                        String.valueOf(Math.max(0L, quota.limit() - quota.used())));
            }
            return true;
        }
        long retryAfter = Math.max(1L, quota.retryAfterSeconds());
        response.setHeader(HttpHeaders.RETRY_AFTER, String.valueOf(retryAfter));
        writeError(response, OpenApiErrorPolicy.STATUS_TOO_MANY_REQUESTS, ErrorCode.QUOTA_EXCEEDED,
                "租户接口速率已达配额上限(" + quota.limit() + " 次/分钟)，请在 " + retryAfter + " 秒后重试");
        return false;
    }

    /**
     * 状态码不在本类决定：{@link OpenApiErrorPolicy} 是唯一出处，文档页的错误表读取同一份，
     * 两处分别维护会产生文档声明 401 而实际返回 403 的偏差，且难以定位。
     */
    private void writeError(HttpServletResponse response, int status, ErrorCode code, String message)
            throws IOException {
        if (response.isCommitted()) {
            return;
        }
        response.setStatus(status);
        response.setContentType(MediaType.APPLICATION_JSON_VALUE);
        response.setCharacterEncoding(StandardCharsets.UTF_8.name());
        response.setHeader("X-Trace-Id", TraceContext.currentTraceId());
        R<Void> body = R.fail(code.getCode(), message == null ? code.getMessage() : message);
        response.getOutputStream().write(objectMapper.writeValueAsBytes(body));
    }
}
