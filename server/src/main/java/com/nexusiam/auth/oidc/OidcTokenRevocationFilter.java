package com.nexusiam.auth.oidc;

import com.nexusiam.auth.oidc.entity.OidcTokenRecordEntity;
import jakarta.servlet.FilterChain;
import jakarta.servlet.ServletException;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.http.HttpStatus;
import org.springframework.http.MediaType;
import org.springframework.web.filter.OncePerRequestFilter;

import java.io.IOException;
import java.util.LinkedHashMap;
import java.util.Map;

/**
 * 让自家 {@code /userinfo} 也认吊销。
 *
 * <p><b>为什么需要它</b>：SAS 的吊销只是把 {@code oauth2_authorization} 里的
 * {@code metadata.token.invalidated} 置真，而 {@code /userinfo} 走的是
 * {@code SecurityConfig} 里那个基于 JWK 的 JWT decoder——<b>离线验签，从不回查授权服务器</b>。
 * 不补这一层，管理员在控制台点了吊销、introspection 也如实报 {@code active:false}，
 * 而自家端点还在把用户 PII 交给一个已经被吊销的令牌。这比没有吊销按钮更糟。</p>
 *
 * <p><b>为什么是过滤器而不是改 decoder</b>：{@code NimbusJwtDecoder.setJwtValidator} 是<b>替换</b>语义，
 * 会把 SAS 默认校验器（含时间戳校验）一起换掉，配错就是「过期令牌被接受」或者「全部令牌被拒」两个极端。
 * 过滤器方案对现有 decoder 零改动，可观测行为等价。</p>
 *
 * <p><b>挂载位置</b>：{@code addFilterBefore(…, AuthorizationFilter.class)}，即所有认证过滤器之后、
 * 授权判定之前。刻意不按 {@code BearerTokenAuthenticationFilter.class} 定位——Spring Security 6.3
 * 里同名类有两个包（{@code …resource.web} 与 {@code …resource.web.authentication}），
 * 指错一个启动就报「找不到该过滤器」；{@code AuthorizationFilter} 只要用了
 * {@code authorizeHttpRequests} 就一定在链上，没有歧义。</p>
 *
 * <p><b>失败方向：fail closed。</b>查库异常时拒绝而不是放行，因为 {@code /userinfo} 吐的是用户 PII，
 * 「接受一个可能已吊销的令牌」正是本功能要防的那件事。这是本仓少数几处刻意选择可用性让位于安全的地方，
 * 因此配了 {@code nexusiam.oidc.userinfo-revocation-check} 作为运维逃生阀。</p>
 *
 * <p><b>固有边界，必须如实告知</b>：第三方资源服务器如果用 JWK 离线验签 JWT，
 * 吊销对它们只在令牌自然过期后才生效——JWT 的设计使然，授权服务器无法单方面收回。
 * 使用 RFC 7662 内省的资源服务器则立即生效。控制台的吊销弹窗必须原文写明这一点，
 * 否则管理员会以为令牌已经死了。</p>
 */
@Slf4j
@RequiredArgsConstructor
public class OidcTokenRevocationFilter extends OncePerRequestFilter {

    private static final String BEARER_PREFIX = "Bearer ";
    private static final String ERROR = "invalid_token";
    /** 固定文案，不拼接任何请求内容——这是匿名可达端点上的响应体。 */
    private static final String DESCRIPTION = "The access token has been revoked";
    private static final String WWW_AUTHENTICATE =
            "Bearer error=\"invalid_token\", error_description=\"The access token has been revoked\"";

    private final OidcTokenRecordService recorder;
    private final OidcTokenProperties properties;

    @Override
    protected boolean shouldNotFilter(HttpServletRequest request) {
        // 本链还服务 /oauth2/*，那些端点用的是客户端认证而不是 Bearer 令牌，不能误伤
        return !properties.isEnabled()
                || !properties.isUserinfoRevocationCheck()
                || !OidcTokenPhaseClassifier.isUserinfo(request.getRequestURI());
    }

    @Override
    protected void doFilterInternal(HttpServletRequest request, HttpServletResponse response,
                                    FilterChain filterChain) throws ServletException, IOException {
        String token = resolveToken(request);
        if (token == null) {
            // 没有 Bearer 令牌：交给后面的 decoder 去报 401，这里不抢它的活
            filterChain.doFilter(request, response);
            return;
        }
        OidcTokenRecordEntity revoked;
        try {
            revoked = recorder.revokedRecordOf(token);
        } catch (RuntimeException e) {
            // fail closed：/userinfo 返回用户 PII，拒绝请求优于把 PII 交给一个可能已吊销的令牌
            log.warn("查询令牌吊销状态失败，按已吊销处理: {}", e.getMessage());
            deny(request, response, null);
            return;
        }
        if (revoked == null) {
            filterChain.doFilter(request, response);
            return;
        }
        deny(request, response, revoked);
    }

    private void deny(HttpServletRequest request, HttpServletResponse response, OidcTokenRecordEntity record)
            throws IOException {
        if (!response.isCommitted()) {
            response.setStatus(HttpStatus.UNAUTHORIZED.value());
            response.setHeader("WWW-Authenticate", WWW_AUTHENTICATE);
            response.setHeader("Cache-Control", "no-store");
            response.setContentType(MediaType.APPLICATION_JSON_VALUE);
            response.setCharacterEncoding("UTF-8");
            // 响应体是固定字面量，不含任何请求内容，因此不存在反射注入
            response.getWriter().write("{\"error\":\"" + ERROR + "\",\"error_description\":\""
                    + DESCRIPTION + "\"}");
        }
        recordDenial(request, record);
    }

    private void recordDenial(HttpServletRequest request, OidcTokenRecordEntity record) {
        try {
            OidcRequestContext context = OidcRequestContext.capture(request);
            Map<String, Object> detail = new LinkedHashMap<>();
            detail.put("endpoint", context.endpoint());
            if (record != null) {
                detail.put("revokeSource", record.getRevokeSource());
                detail.put("clientId", record.getClientId());
            } else {
                detail.put("revokeSource", "LOOKUP_FAILED");
            }
            recorder.record(new OidcTokenRecordService.EventDraft(OidcTokenPhases.USERINFO_DENIED_REVOKED,
                            "DENIED", record == null ? null : record.getAuthorizationId(), null,
                            record == null ? null : record.getClientId(), null, null,
                            ERROR, record == null ? "查询令牌吊销状态失败" : DESCRIPTION, null,
                            detail, false, null),
                    context);
        } catch (RuntimeException e) {
            log.debug("记录 /userinfo 吊销拒绝失败: {}", e.getMessage());
        }
    }

    /**
     * 取 Bearer 令牌。
     *
     * <p>同时接受 {@code Authorization} 头与 {@code access_token} 查询参数：RFC 6750 §2.3 允许后者，
     * Spring 的 {@code DefaultBearerTokenResolver} 默认也两种都接受，只认头会留下
     * 「用查询参数传递的已吊销令牌仍可取得用户信息」这一缺口。</p>
     */
    static String resolveToken(HttpServletRequest request) {
        String header = request.getHeader("Authorization");
        if (header != null && header.regionMatches(true, 0, BEARER_PREFIX, 0, BEARER_PREFIX.length())) {
            String value = header.substring(BEARER_PREFIX.length()).trim();
            if (!value.isEmpty()) {
                return value;
            }
        }
        String parameter = request.getParameter("access_token");
        return parameter == null || parameter.isBlank() ? null : parameter.trim();
    }
}
