package com.nexusiam.auth.oidc;

import com.nexusiam.common.tenant.TenantQuotaGuard;
import com.nexusiam.common.util.JsonUtils;
import jakarta.servlet.FilterChain;
import jakarta.servlet.ServletException;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.http.HttpHeaders;
import org.springframework.http.MediaType;
import org.springframework.web.filter.OncePerRequestFilter;

import java.io.IOException;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.Optional;

/**
 * 按应用维度的协议端点限流。与 {@code TenantRateLimitFilter} 是两道独立的闸门，同时生效：
 * 租户配额约束「该租户合计可用量」，本层约束「单个接入方可用量」。
 *
 * <h2>为什么租户一道不够</h2>
 * 只有租户配额时，一个失控的定时任务即可耗尽整租户的 API 配额，其余应用一并返回 429，
 * 而该任务自身的额度仍显示为宽裕。加上这一道后，失控的接入方只耗尽自己的份额。
 *
 * <h2>位置：授权服务器链上，{@link OidcEndpointObservationFilter} 之前</h2>
 * 必须在观测层<b>之前</b>短路。观测层把 4xx 一律记为失败，而令牌端点的失败只要客户端认证通过
 * 就进审计哈希链（{@code auditableTokenFailure}），429 也满足该条件。一个被限流的脚本
 * 每分钟产生几千个 429，会向「每租户一把 {@code ReentrantLock}」的哈希链写入几千行，
 * 使限流本身成为针对审计链的放大攻击。排在前面时，被拒的请求不进入观测层。
 *
 * <p>代价是 429 不出现在令牌流水里，与租户配额的 429 现状一致；
 * 信号由越界那一次的 WARN 承担，而不是每个被拒请求都记一行。</p>
 *
 * <h2>响应形态：RFC 6749 §5.2，不是 {@code R} 信封</h2>
 * 这条链上的调用方是 OAuth2 客户端库，不是控制台。它们按 {@code error} / {@code error_description}
 * 解析失败，返回 {@code R} 信封会使它们报「无法解析的响应」。
 * {@code temporarily_unavailable} 是 RFC 6749 里唯一表达「服务器暂时无法处理」的错误码，
 * 语义与限流一致；同时按 RFC 6585 带 {@code Retry-After}，脚本与网关据此退避。
 *
 * <h2>fail open</h2>
 * 判定实现（{@code TenantQuotaService}）在 Redis 不可用或查库失败时放行，理由写在那个类里：
 * 配额是商业约束不是安全边界。本层只把结果翻译成响应，不改变这个策略。
 */
@Slf4j
@RequiredArgsConstructor
public class AppRateLimitFilter extends OncePerRequestFilter {

    /** 模块未装配时为空，全部放行。 */
    private final Optional<TenantQuotaGuard> quotaGuard;

    @Override
    protected boolean shouldNotFilter(HttpServletRequest request) {
        if (quotaGuard.isEmpty() || "OPTIONS".equalsIgnoreCase(request.getMethod())) {
            return true;
        }
        String path = request.getRequestURI();
        return !isRateLimited(path);
    }

    /**
     * 计入应用配额的端点：授权、令牌、内省、吊销、设备码两跳、RP-Initiated Logout。
     *
     * <p><b>不含 {@code /oauth2/consent}</b>：那是浏览器上的同意页，一次授权流程里用户可能
     * 反复刷新它，把它计进接入方的机器额度会让正常用户被自己的同意页限住。</p>
     *
     * <p><b>不含 {@code /userinfo}</b>：这一跳的客户端身份在 Bearer 令牌的 {@code aud} 里，
     * 请求参数与 Basic 头都没有 {@code client_id}，本层解不出来。计它等于给每个应用记一份
     * 「未知客户端」的公共计数，比不计更糟。它仍受租户配额约束。</p>
     */
    private static boolean isRateLimited(String path) {
        return OidcTokenPhaseClassifier.isKnownEndpoint(path)
                && !path.endsWith(OidcTokenPhaseClassifier.ENDPOINT_CONSENT)
                && !OidcTokenPhaseClassifier.isUserinfo(path);
    }

    @Override
    protected void doFilterInternal(HttpServletRequest request, HttpServletResponse response, FilterChain chain)
            throws ServletException, IOException {
        OidcRequestContext context = OidcRequestContext.captureOrReuse(request);
        String clientId = context.clientId();
        if (clientId == null || clientId.isBlank()) {
            // 解不出客户端就无从归属。未注册的 client_id 是正常输入，该由授权服务器回 invalid_client
            chain.doFilter(request, response);
            return;
        }

        TenantQuotaGuard.ApiQuota quota;
        try {
            quota = quotaGuard.get().acquireAppRequest(clientId);
        } catch (RuntimeException e) {
            // 守卫自身已捕获 Redis / 查库异常，此处兜底处理它未覆盖的错误：
            // 一个商业约束的实现出问题不该把令牌签发变成 500
            log.warn("应用接口速率配额判定异常，本次放行: clientId={}, error={}", clientId, e.getMessage());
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

        // 只在越界的那一次记 WARN：耗尽配额的脚本会在一分钟内产生大量重复日志
        if (quota.used() == quota.limit() + 1L) {
            log.warn("应用接口速率超限，后续请求将被限流: clientId={}, limit={}/min", clientId, quota.limit());
        }
        long retryAfter = Math.max(1L, quota.retryAfterSeconds());
        response.setStatus(429);
        response.setHeader(HttpHeaders.RETRY_AFTER, String.valueOf(retryAfter));
        response.setContentType(MediaType.APPLICATION_JSON_VALUE);
        response.setCharacterEncoding("UTF-8");
        Map<String, Object> body = new LinkedHashMap<>();
        body.put("error", "temporarily_unavailable");
        body.put("error_description", "应用接口速率已达配额上限(" + quota.limit() + " 次/分钟)，请在 "
                + retryAfter + " 秒后重试");
        response.getWriter().write(JsonUtils.toJson(body));
    }
}