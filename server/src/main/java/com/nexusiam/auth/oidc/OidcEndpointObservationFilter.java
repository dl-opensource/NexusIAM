package com.nexusiam.auth.oidc;

import com.nexusiam.identity.principal.UserPrincipal;
import jakarta.servlet.FilterChain;
import jakarta.servlet.ServletException;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.security.core.Authentication;
import org.springframework.security.oauth2.server.authorization.oidc.authentication.OidcLogoutAuthenticationToken;
import org.springframework.web.filter.OncePerRequestFilter;

import java.io.IOException;
import java.net.URLDecoder;
import java.nio.charset.StandardCharsets;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.regex.Pattern;

/**
 * OIDC 协议端点的观测过滤器，挂在授权服务器那条 {@code @Order(1)} 过滤链的最前面。
 *
 * <p><b>它存在的唯一理由是「装饰器看不到的那部分」。</b>{@link ObservingOAuth2AuthorizationService}
 * 只能看见实际写库的状态变更，而协议链路上最具排障与审计价值的是另外三类：</p>
 * <ol>
 *   <li><b>失败请求。</b>{@code invalid_grant}、{@code invalid_client} 什么都不持久化，装饰器永远看不到；</li>
 *   <li><b>内省。</b>{@code OAuth2TokenIntrospectionAuthenticationProvider} 是纯读的，一次都不写库；</li>
 *   <li><b>吊销落空。</b>RFC 7009 要求「令牌不存在」也回 200，SAS 于是不写库也不留痕，
 *       与真吊销在 HTTP 层完全同形。</li>
 * </ol>
 *
 * <p>反过来，<b>成功的情况一律不在这里记</b>（内省除外）：授权端点成功会被装饰器记成
 * {@code CONSENT_STATE_SAVED} 或 {@code CODE_ISSUED}，令牌端点成功会被记成
 * {@code TOKEN_ISSUED}/{@code TOKEN_REFRESHED}，两边都记会使流水行数翻倍而信息量不变。
 * {@code /oauth2/consent} 整体跳过：它的八种错误页一律返回 HTTP 200 的视图，
 * 无法从响应状态判定结果，只能由 {@code OAuth2ConsentController} 自行记录。
 * {@code /userinfo} 也跳过，交给 {@link OidcTokenRevocationFilter}。</p>
 *
 * <p><b>读请求参数是安全的。</b>SAS 自己走 {@code OAuth2EndpointUtils.getFormParameters}，
 * 底层是 {@code request.getParameterMap()}；Tomcat 对 {@code application/x-www-form-urlencoded}
 * 只解析一次并缓存，先后读到的是同一份，因此这里先读不会破坏 {@code client_secret_post}
 * 的客户端认证。JSON 请求体不触发解析，而本链上没有收 JSON 的协议端点。
 * 因此可以取得失败请求的 {@code client_id} 与 {@code grant_type}，
 * 这两个字段标识请求方与请求意图。</p>
 *
 * <p>内省与 RP-Initiated Logout 是另一类：两个 provider 都<b>从不写库</b>，
 * 所以这两跳连成功也得在这里记，否则「谁校验过这个令牌」「谁从哪个应用登出」永远查不到。</p>
 *
 * <p>{@code finally} 里记录、异常降为 debug，与 {@code MachineCredentialFilter} 一致：
 * 观测不得导致协议失败。</p>
 */
@Slf4j
@RequiredArgsConstructor
public class OidcEndpointObservationFilter extends OncePerRequestFilter {

    /** 授权被拒进审计哈希链。用户自己点「拒绝」（{@code access_denied}）不算，那是正常操作。 */
    public static final String EVENT_AUTHORIZATION_DENIED = "token.authorization_denied";

    /**
     * 吊销被拒进审计哈希链。
     *
     * <p>客户端认证<b>已通过</b>而吊销仍被拒，最常见的原因就是拿 A 应用的凭据去吊销 B 应用的令牌
     * （SAS 在 {@code registeredClient.getId() != authorization.getRegisteredClientId()} 时抛
     * {@code invalid_client}）。这是真实攻击信号。认证本身就失败的情况也落在同一跳——
     * 两者在 HTTP 层不可区分，SAS 对两者都回 {@code invalid_client}，这里如实标注不确定性。</p>
     */
    public static final String EVENT_REVOCATION_DENIED = "token.revocation_denied";

    /** 令牌端点被拒进审计哈希链，但只在客户端认证成功时——见 {@link #auditableTokenFailure}。 */
    public static final String EVENT_TOKEN_DENIED = "token.token_denied";

    /** RFC 6749 的错误码一律是小写下划线；不符合的一律不入库，避免把任意字符串写进错误码列。 */
    private static final Pattern ERROR_CODE = Pattern.compile("^[a-z][a-z0-9_]{0,63}$");

    private static final String ERROR_ACCESS_DENIED = "access_denied";

    /** SAS 把 {@code invalid_client} 映射成 401、其余令牌端点错误映射成 400，见 {@link #auditableTokenFailure}。 */
    private static final int SC_UNAUTHORIZED = 401;

    private final OidcTokenRecordService recorder;
    private final OidcTokenProperties properties;

    @Override
    protected boolean shouldNotFilter(HttpServletRequest request) {
        if (!properties.isEnabled()) {
            return true;
        }
        String path = request.getRequestURI();
        // /oauth2/consent 由控制器自己记（错误页一律 HTTP 200，判不出来）；
        // /userinfo 由 OidcTokenRevocationFilter 记（成功调用量太大，且它不是授权链路上的一跳）
        return !OidcTokenPhaseClassifier.isKnownEndpoint(path)
                || path.endsWith(OidcTokenPhaseClassifier.ENDPOINT_CONSENT)
                || OidcTokenPhaseClassifier.isUserinfo(path);
    }

    @Override
    protected void doFilterInternal(HttpServletRequest request, HttpServletResponse response,
                                    FilterChain filterChain) throws ServletException, IOException {
        // 捕获放在最前面：装饰器随后从 request 属性里复用同一份，两边不必各解一次 Basic 头。
        // 限流过滤器排在本层之前，它已经捕获过就直接复用，不再解第二遍
        OidcRequestContext context = OidcRequestContext.captureOrReuse(request);
        long started = System.currentTimeMillis();
        try {
            filterChain.doFilter(request, response);
        } finally {
            try {
                observe(request, response, context, (int) (System.currentTimeMillis() - started));
            } catch (RuntimeException e) {
                log.debug("记录 OIDC 协议端点调用失败: path={}, err={}",
                        request.getRequestURI(), e.getMessage());
            }
        }
    }

    private void observe(HttpServletRequest request, HttpServletResponse response,
                         OidcRequestContext context, int durationMs) {
        String path = context.endpoint();
        int status = response.getStatus();
        String errorCode = null;
        String errorMessage = null;
        boolean failed = status >= 400;
        if (!failed && status >= 300) {
            // 授权端点对可重定向的错误一律 sendRedirect 回 redirect_uri?error=…，HTTP 状态是 302。
            // 光看状态码会把所有授权失败都记成成功，必须去 Location 里找 error=。
            String location = response.getHeader("Location");
            errorCode = sanitizeErrorCode(queryParam(location, "error"));
            errorMessage = queryParam(location, "error_description");
            failed = errorCode != null;
        }

        if (OidcTokenPhaseClassifier.isRevoke(path)) {
            observeRevocation(request, context, failed, status, errorCode, errorMessage, durationMs);
            return;
        }
        if (OidcTokenPhaseClassifier.isIntrospect(path)) {
            // SAS 内省从不写库，成功也必须在这里记，否则「谁校验过这个令牌」永远查不到
            recorder.record(new OidcTokenRecordService.EventDraft(OidcTokenPhases.INTROSPECTED,
                            failed ? "FAILURE" : "SUCCESS", null, null, context.clientId(), null, null,
                            errorCode, errorMessage, durationMs, detailOf(context, status), false, null),
                    context);
            return;
        }
        if (OidcTokenPhaseClassifier.isLogout(path)) {
            observeLogout(request, context, failed, status, errorCode, errorMessage, durationMs);
            return;
        }
        if (!failed) {
            // 其余端点的成功情况装饰器已经记过了
            return;
        }
        observeFailure(path, context, status, errorCode, errorMessage, durationMs);
    }

    /**
     * RP-Initiated Logout。{@code OidcLogoutAuthenticationProvider} 从不写库，
     * 装饰器看不见它，所以成功也必须在这里记——否则整条登出链路在流水里一行都不剩。
     *
     * <p>失败<b>不进审计哈希链</b>：此时 {@code id_token_hint} 本身就没过校验，
     * 客户端与主体都无从归属，而 {@code AuditService} 是每租户一把 {@code ReentrantLock}
     * 加一次 {@code SELECT MAX(seq_no)}。让一个匿名的、归属不明的请求往那条锁上排队，
     * 与 {@link #auditableTokenFailure} 里把 401 排除掉是同一个理由。</p>
     */
    private void observeLogout(HttpServletRequest request, OidcRequestContext context, boolean failed,
                               int status, String errorCode, String errorMessage, int durationMs) {
        String clientId = context.clientId();
        UserPrincipal principal = null;
        // /connect/logout 的 client_id 参数是可选的，权威归属在已认证的令牌上：
        // aud 一定包含注册客户端的 client_id（provider 逐条比过），principal 就是发起登出的那个人
        if (request.getAttribute(OidcRequestContext.ATTR_LOGOUT_TOKEN)
                instanceof OidcLogoutAuthenticationToken logout) {
            clientId = firstNonBlank(OidcLogoutResponseHandler.clientIdOf(logout), clientId);
            if (logout.getPrincipal() instanceof Authentication authentication
                    && authentication.getPrincipal() instanceof UserPrincipal userPrincipal) {
                principal = userPrincipal;
            }
        }
        if (failed) {
            recorder.record(new OidcTokenRecordService.EventDraft(OidcTokenPhases.REQUEST_FAILED, "FAILURE",
                            null, null, clientId, null, null, errorCode, errorMessage, durationMs,
                            detailOf(context, status), false, null),
                    context);
            return;
        }
        recorder.record(new OidcTokenRecordService.EventDraft(OidcTokenPhases.RP_LOGOUT, "SUCCESS",
                        null, null, clientId, principal == null ? null : principal.getUsername(), principal,
                        null, null, durationMs, detailOf(context, status), false, null),
                context);
    }

    private static String firstNonBlank(String preferred, String fallback) {
        return preferred != null && !preferred.isBlank() ? preferred : fallback;
    }

    private void observeRevocation(HttpServletRequest request, OidcRequestContext context, boolean failed,
                                   int status, String errorCode, String errorMessage, int durationMs) {
        Object hit = request.getAttribute(OidcRequestContext.ATTR_REVOKED_AUTHORIZATION_ID);
        if (hit != null) {
            // 装饰器已经记过 REVOKED 了，这里再记一条就是重复
            return;
        }
        if (failed) {
            recorder.record(new OidcTokenRecordService.EventDraft(
                            OidcTokenPhases.REVOKE_DENIED_CROSS_CLIENT, "DENIED", null, null,
                            context.clientId(), null, null, errorCode, errorMessage, durationMs,
                            detailOf(context, status), false, EVENT_REVOCATION_DENIED),
                    context);
            return;
        }
        // RFC 7009 要求「令牌不存在」也回 200。这一跳与真吊销唯一的区别就是 authorization_id 为空，
        // 仅凭 HTTP 状态码无法区分——所以才需要装饰器把命中与否挂回 request。
        recorder.record(new OidcTokenRecordService.EventDraft(OidcTokenPhases.REVOKE_UNKNOWN_TOKEN,
                        "SUCCESS", null, null, context.clientId(), null, null, null, null, durationMs,
                        detailOf(context, status), false, null),
                context);
    }

    private void observeFailure(String path, OidcRequestContext context, int status,
                                String errorCode, String errorMessage, int durationMs) {
        String phase;
        String auditEventType = null;
        if (OidcTokenPhaseClassifier.isAuthorize(path)) {
            phase = OidcTokenPhases.AUTHORIZE_FAILED;
            // 用户自己点「拒绝」是正常操作，不该占用审计哈希链；其余错误都是配置或攻击信号
            if (!ERROR_ACCESS_DENIED.equals(errorCode)) {
                auditEventType = EVENT_AUTHORIZATION_DENIED;
            }
        } else if (OidcTokenPhaseClassifier.isToken(path)) {
            phase = OidcTokenPhases.TOKEN_REQUEST_FAILED;
            if (auditableTokenFailure(context, status)) {
                auditEventType = EVENT_TOKEN_DENIED;
            }
        } else {
            phase = OidcTokenPhases.REQUEST_FAILED;
        }
        String result = ERROR_ACCESS_DENIED.equals(errorCode) ? "DENIED" : "FAILURE";
        recorder.record(new OidcTokenRecordService.EventDraft(phase, result, null, null,
                        context.clientId(), null, null, errorCode, errorMessage, durationMs,
                        detailOf(context, status), false, auditEventType),
                context);
    }

    /**
     * 令牌端点的失败要不要进审计哈希链。
     *
     * <p><b>401 不进，其余进。</b>SAS 的 {@code OAuth2TokenEndpointFilter} 把 {@code invalid_client}
     * 映射成 401、其余错误（{@code invalid_grant}、{@code invalid_scope} 等）映射成 400，
     * 正好把两种情况分开：401 意味着<b>客户端认证本身没过</b>——拿错密钥重试、或者有人在爆破
     * client_secret，这种时候每一次尝试都写一行审计，等于给了对方一个往
     * 「每租户一把 {@code ReentrantLock}」的哈希链上灌数据的把手；
     * 400 则是认证已过而授权失败，那才是真正值得上链的信号：授权码重放、刷新令牌已失效仍在用。</p>
     *
     * <p>刻意不去读响应体里的 {@code error} 字段：那需要包装 {@code HttpServletResponse}，
     * 在协议链路上动响应流的风险远大于「把 401 与 400 分开」这点精度。</p>
     */
    private boolean auditableTokenFailure(OidcRequestContext context, int status) {
        return status != SC_UNAUTHORIZED && context.clientId() != null;
    }

    /** 明细里只放协议元数据，绝不放令牌值与声明值。 */
    private Map<String, Object> detailOf(OidcRequestContext context, int status) {
        Map<String, Object> detail = new LinkedHashMap<>();
        detail.put("endpoint", context.endpoint());
        detail.put("status", status);
        if (context.grantType() != null) {
            detail.put("grantType", context.grantType());
        }
        if (context.scope() != null) {
            detail.put("scope", context.scope());
        }
        return detail;
    }

    private static String sanitizeErrorCode(String value) {
        return value != null && ERROR_CODE.matcher(value).matches() ? value : null;
    }

    /** 从一个 URL 的查询串里取一个参数；取不到或解不出来一律返回 null，不抛。 */
    static String queryParam(String url, String name) {
        if (url == null || name == null) {
            return null;
        }
        int question = url.indexOf('?');
        if (question < 0 || question == url.length() - 1) {
            return null;
        }
        for (String pair : url.substring(question + 1).split("&")) {
            int eq = pair.indexOf('=');
            if (eq <= 0 || !pair.substring(0, eq).equals(name)) {
                continue;
            }
            try {
                String raw = URLDecoder.decode(pair.substring(eq + 1), StandardCharsets.UTF_8);
                return raw.isBlank() ? null : raw;
            } catch (IllegalArgumentException e) {
                return null;
            }
        }
        return null;
    }
}
