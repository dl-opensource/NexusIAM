package com.nexusiam.common.web;

import com.nexusiam.common.api.ErrorCode;
import com.nexusiam.common.api.R;
import com.nexusiam.common.tenant.TenantContext;
import com.nexusiam.common.tenant.TenantQuotaGuard;
import com.nexusiam.common.util.JsonUtils;
import jakarta.servlet.FilterChain;
import jakarta.servlet.ServletException;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.core.Ordered;
import org.springframework.core.annotation.Order;
import org.springframework.http.HttpHeaders;
import org.springframework.http.MediaType;
import org.springframework.stereotype.Component;
import org.springframework.web.filter.OncePerRequestFilter;

import java.io.IOException;
import java.util.List;
import java.util.Optional;

/**
 * 租户接口速率配额（每分钟请求数）。超限直接拒绝，不进入 Spring Security 之后的任何一层。
 *
 * <p>实现为 Servlet 过滤器而非控制器切面：速率配额作用于每个请求而非某个业务动作，
 * 切面会遗漏协议端点与 Forward Auth。本过滤器使 {@code /api/v1/**} 与浏览器可达的协议端点在同一位置
 * 计数；两条机器凭据链（开放 API、SCIM）例外，见 {@link #PROTECTED_PREFIXES}。
 *
 * <p>{@code @Order(HIGHEST_PRECEDENCE + 20)} 排在 {@code TenantResolveFilter}（+10）之后，
 * {@link TenantContext#tenantId()} 已填充。读物理租户而非 {@link TenantContext#effectiveTenantId()}：
 * 本过滤器运行在 {@code ActAsTenantFilter} 之前，此时没有切换态，语义上平台管理员代操作不占目标租户额度。
 *
 * <p>与 {@code AuthRateLimiter} 不同，此处 <b>fail open</b>：{@code TenantQuotaService} 在 Redis
 * 不可用时放行，配额是商业约束而非安全边界，Redis 短暂异常使整站 API 返回 429 的代价更大。
 * 本过滤器只将结果转换为响应，不改变该策略。
 *
 * <p>响应为 HTTP 429 + {@code R} 信封，与 {@code TenantResolveFilter} / {@code ActAsTenantFilter} 一致，
 * 前端 {@code client.ts} 对非 2xx 也读 {@code R.message}，可直接提示上限与重试时间；
 * 同时按 RFC 6585 带 {@code Retry-After} 供脚本与网关退避。</p>
 */
@Slf4j
@Component
@Order(Ordered.HIGHEST_PRECEDENCE + 20)
@RequiredArgsConstructor
public class TenantRateLimitFilter extends OncePerRequestFilter {

    /**
     * 计入配额的前缀：对外提供能力的端点。不含 {@code /actuator}（编排层探针，被限流会让整个平台
     * 被摘流量）与静态资源。以 {@code /} 结尾的前缀不会被 {@code /oauth2} 这种同名前缀误命中，
     * 只有 {@code /userinfo} 是完整路径。
     *
     * <p><b>也不含 {@code /open/v1/} 与 {@code /scim/v2/}</b>：这两条链的调用方用平台域名、不带
     * {@code X-Tenant-Code}，此刻解出的是<b>默认租户</b>，真实归属要等各自认证环节从凭据反查
     * （{@code OpenApiAuthFilter} / {@code MachineCredentialFilter}）。在这里计数会把别人的机器流量
     * <b>计入默认租户</b>，调用方自己的额度反而不动。配额因此挪到认证之后判，与租户到期判定
     * 同一套处置（见 {@code TenantResolveFilter.isExpiryExemptPath}）。代价是认证失败的请求没有
     * 可归属租户、不计数，与下面平台租户不计数同理。</p>
     */
    private static final List<String> PROTECTED_PREFIXES = List.of(
            "/api/",
            "/oauth2/",
            "/connect/",
            "/saml2/",
            "/cas/",
            "/userinfo",
            "/.well-known/");

    /** 模块未装配（例如只跑协议端点且没有身份模块）时为空，全部放行。 */
    private final Optional<TenantQuotaGuard> quotaGuard;

    @Override
    protected void doFilterInternal(HttpServletRequest request, HttpServletResponse response, FilterChain chain)
            throws ServletException, IOException {
        if (quotaGuard.isEmpty() || shouldSkip(request)) {
            chain.doFilter(request, response);
            return;
        }
        // 平台租户（0）不计数：它是平台自己的流量，而且未解析出租户的请求也落在这里
        // （见 TenantResolveFilter 的 else 分支），那些请求没有可归属的额度。
        long tenantId = TenantContext.tenantId();
        if (tenantId <= TenantContext.PLATFORM_TENANT_ID) {
            chain.doFilter(request, response);
            return;
        }

        TenantQuotaGuard.ApiQuota quota;
        try {
            quota = quotaGuard.get().acquireApiRequest(tenantId);
        } catch (RuntimeException e) {
            // 守卫已自行忽略 Redis / 解析器异常并放行，此处处理未预期的错误：
            // 商业约束的实现异常不应使请求返回 500
            log.warn("租户接口速率配额判定异常，本次放行: tenantId={}, error={}", tenantId, e.getMessage());
            chain.doFilter(request, response);
            return;
        }

        if (quota.allowed()) {
            if (quota.limit() > 0) {
                response.setHeader("X-RateLimit-Limit", String.valueOf(quota.limit()));
                response.setHeader("X-RateLimit-Remaining",
                        String.valueOf(Math.max(0L, quota.limit() - quota.used())));
            }
            chain.doFilter(request, response);
            return;
        }

        // 只在越界的那一次记 WARN：耗尽配额的脚本一分钟可产生上万条重复日志，
        // 逐条记录会埋掉真正的信号
        if (quota.used() == quota.limit() + 1L) {
            log.warn("租户接口速率超限，后续请求将被限流: tenantId={}, limit={}/min",
                    tenantId, quota.limit());
        }
        response.setHeader(HttpHeaders.RETRY_AFTER, String.valueOf(Math.max(1L, quota.retryAfterSeconds())));
        writeError(response, ErrorCode.QUOTA_EXCEEDED,
                "租户接口速率已达配额上限(" + quota.limit() + " 次/分钟)，请在 "
                        + Math.max(1L, quota.retryAfterSeconds()) + " 秒后重试");
    }

    /**
     * 不计数只有两种情况：跨域预检（浏览器自动发，不代表业务请求）与不属于对外能力面的路径。
     * 方法名大小写不敏感：HTTP 方法应为全大写，但反代与测试客户端可能送小写。
     */
    private static boolean shouldSkip(HttpServletRequest request) {
        if ("OPTIONS".equalsIgnoreCase(request.getMethod())) {
            return true;
        }
        String uri = request.getRequestURI();
        if (uri == null) {
            return true;
        }
        for (String prefix : PROTECTED_PREFIXES) {
            if (uri.startsWith(prefix)) {
                return false;
            }
        }
        return true;
    }

    /** 与 {@code TenantResolveFilter} 同一套错误信封，前端两种状态都读 {@code R.message}。 */
    private void writeError(HttpServletResponse response, ErrorCode code, String message) throws IOException {
        response.setStatus(429);
        response.setContentType(MediaType.APPLICATION_JSON_VALUE);
        response.setCharacterEncoding("UTF-8");
        response.getWriter().write(JsonUtils.toJson(R.fail(code, message)));
    }
}
