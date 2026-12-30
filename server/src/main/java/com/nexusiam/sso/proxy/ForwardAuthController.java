package com.nexusiam.sso.proxy;

import com.nexusiam.audit.AuditCategory;
import com.nexusiam.audit.AuditEvent;
import com.nexusiam.audit.AuditResult;
import com.nexusiam.audit.AuditService;
import com.nexusiam.audit.AuditSeverity;
import com.nexusiam.common.api.R;
import com.nexusiam.common.security.SecurityUtils;
import com.nexusiam.common.util.IpUtils;
import com.nexusiam.identity.principal.UserPrincipal;
import com.nexusiam.sso.proxy.ForwardAuthStatsStore.ForwardAuthStatsVO;
import io.swagger.v3.oas.annotations.Operation;
import io.swagger.v3.oas.annotations.tags.Tag;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.http.HttpHeaders;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseCookie;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RequestMethod;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;

import java.net.URI;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;

/**
 * Forward Auth 协议端点（Nginx {@code auth_request} / Traefik {@code forwardAuth} /
 * Envoy {@code ext_authz}）以及 oauth2-proxy 兼容端点。
 *
 * <h2>本控制器<b>不做</b>反向代理转发</h2>
 * <p>NexusIAM 只在网关的鉴权子请求里回答「该请求是否放行、上游应看到哪些身份头」。
 * 真正把流量转发到业务后端的是网关自己；路由表里的 {@code upstream_url} / {@code strip_path}
 * 是给网关配置生成器（{@code GET /forward-auth/deploy-hints}）用的<b>描述性元数据</b>，
 * NexusIAM 从不读取业务后端的响应，也从不代理任何字节。
 * 因此这里不存在 SSRF 面：没有任何一条代码路径会用 {@code upstream_url} 发起出站连接。</p>
 *
 * <h2>状态码契约（网关侧硬性要求）</h2>
 * <ul>
 *   <li>{@code 200} + 身份断言头：放行（{@code /verify}）。Nginx {@code auth_request} 只接受
 *       2xx / 401 / 403，其它状态码一律变成 500。</li>
 *   <li>{@code 202} + 身份断言头：放行（{@code /oauth2/auth}，oauth2-proxy 的约定状态码）。</li>
 *   <li>{@code 401}：未认证。附 {@code X-Auth-Request-Redirect} 与
 *       {@code X-Auth-Denied-Reason}；网关据此把浏览器送去登录页。</li>
 *   <li>{@code 403}：已认证但不允许（无路由命中 / 角色或 scope 不足 / 主体被停用 /
 *       跨租户路由并列无法判定）。fail-closed。</li>
 *   <li>{@code 302}：<b>仅在确认对端是浏览器（而不是网关子请求）时</b>才返回，见
 *       {@link ForwardAuthRequestInfo#isSubrequest()}。Nginx 子请求收到 302 会直接 500，
 *       所以子请求路径下永远不会出现 3xx。</li>
 * </ul>
 *
 * <h2>安全边界</h2>
 * <p>身份断言头只在放行（200 / 202）时注入；任何非 2xx 响应<b>绝不</b>携带
 * {@code X-Auth-Request-User} 之类的头。同时部署方<b>必须</b>在网关侧剥离客户端伪造的同名入站头，
 * 否则浏览器可以自行带上 {@code X-Auth-Request-User: admin} 伪造任意身份。
 * {@code GET /forward-auth/deploy-hints?mode=nginx|traefik|envoy} 返回可直接粘贴的完整网关配置，
 * 里面已经包含剥离逻辑。</p>
 *
 * <h2>审计与计数的取舍</h2>
 * <p>拒绝（401 / 403）逐条写审计：这类事件是安全事件，必须可追溯。
 * 放行<b>不</b>逐条写审计，只在 Redis 里按「用户 × 路由 × 小时」计数，
 * 由 {@code GET /forward-auth/stats} 汇总——一次页面加载会触发几十个静态资源子请求，
 * 逐条落库会迅速填满审计表，并且审计表是串行哈希链，写入会成为整个网关的瓶颈。
 * 详见 {@link ForwardAuthStatsStore} 的类注释。</p>
 */
@Slf4j
@Tag(name = "Forward Auth 协议端点",
        description = "Nginx / Traefik / Envoy 鉴权子请求端点，以及 oauth2-proxy 兼容端点。本服务不做反向代理转发。")
@RestController
@RequestMapping("/forward-auth")
@RequiredArgsConstructor
public class ForwardAuthController {

    /** 拒绝事件的审计 eventType。 */
    static final String EVENT_DENIED = "forward_auth.denied";
    /** 审计 targetType。 */
    static final String TARGET_TYPE = "PROXY_ROUTE";
    /** 租户无法确定时用于计数的占位租户（审计里落库为 0，与 TenantContext.PLATFORM_TENANT_ID 一致）。 */
    private static final long UNKNOWN_TENANT = 0L;
    /** 未认证调用者在审计里的 actor_type，DDL 注释明确允许 ANONYMOUS。 */
    private static final String ACTOR_ANONYMOUS = "ANONYMOUS";
    private static final String ACTOR_USER = "USER";
    /** 提示网关「本响应含身份断言，不可缓存」的头，避免中间缓存把 A 的身份头喂给 B。 */
    private static final String H_WARNING = "X-Auth-Warning";

    private final ForwardAuthEvaluator evaluator;
    private final ProxyRouteService proxyRouteService;
    private final ForwardAuthStatsStore statsStore;
    private final ForwardAuthRedirectGuard redirectGuard;
    private final ForwardAuthDeployHints hintProvider;
    private final AuditService auditService;

    // ============================== 网关鉴权端点 ==============================

    /**
     * 网关鉴权子请求端点。Nginx 配置 {@code auth_request /_nexusiam_auth;} 并让那个
     * internal location 反代到本端点；Traefik 配置 {@code forwardAuth.address}；
     * Envoy 配置 {@code ext_authz.http_service.path_prefix: "/forward-auth/verify"}。
     *
     * <p>同时映射 {@code /verify/**}：Envoy 的 {@code path_prefix} 会把被代理请求的原始
     * {@code :path} 直接拼在后面（例如 {@code /forward-auth/verify/admin/users}），
     * 不接受通配就会 404。被代理请求的真实 URL 一律以
     * {@code X-Original-URI} / {@code X-Forwarded-Uri} / {@code X-Envoy-Original-Path}
     * / {@code X-Original-URL} 为准（见 {@link ForwardAuthRequestParser#PATH_HEADERS} 的优先级），
     * 本端点自己的路径不参与匹配。</p>
     *
     * <p>支持 HEAD：部分网关（含 Traefik 的 forwardAuth）会用 HEAD 探活，
     * 且被代理请求本身可能是 HEAD；Tomcat 会自动丢弃 HEAD 的响应体，语义与 GET 一致。</p>
     */
    @Operation(summary = "网关鉴权子请求：200 放行并注入身份头，401 未认证，403 已认证但不允许。"
            + "永不返回 3xx 给子请求（Nginx 会把子请求的 302 当成 500）。本端点不转发任何流量。")
    @RequestMapping(value = {"/verify", "/verify/**"}, method = {RequestMethod.GET, RequestMethod.HEAD})
    public ResponseEntity<Map<String, Object>> verify(HttpServletRequest request) {
        return decide(request, ForwardAuthEvaluator.Mode.STRICT);
    }

    /**
     * oauth2-proxy 兼容的 AJAX 会话探测端点。前端在跨域调用受保护接口前先打这个端点：
     * 已登录 → {@code 202} + {@code X-Auth-Request-*}；未登录 → {@code 401} +
     * {@code X-Auth-Request-Redirect}，前端拿到后自己跳登录页。
     *
     * <p>采用 {@link ForwardAuthEvaluator.Mode#SESSION_PROBE} 语义：
     * <b>未匹配到路由时只要已登录就 202</b>（oauth2-proxy 的 {@code /oauth2/auth} 就是纯会话断言，
     * 它并不知道路由表的存在）；一旦网关带了原始 URL 头、并且该 URL 命中了某条路由，
     * 就会照常施加该路由的角色 / scope 白名单。判定代码与 {@code /verify} 完全是同一份
     * （{@link ForwardAuthEvaluator#evaluate}），不存在第二套逻辑。</p>
     */
    @Operation(summary = "oauth2-proxy 兼容：已认证返回 202 + 身份头，未认证返回 401。"
            + "未命中路由时按会话探测语义放行；命中路由时同样施加角色/scope 白名单。")
    @RequestMapping(value = {"/oauth2/auth", "/oauth2/auth/**"},
            method = {RequestMethod.GET, RequestMethod.HEAD})
    public ResponseEntity<Map<String, Object>> oauth2Auth(HttpServletRequest request) {
        return decide(request, ForwardAuthEvaluator.Mode.SESSION_PROBE);
    }

    /**
     * 唯一的判定 → 响应出口。解析请求、取会话主体、调 {@link ForwardAuthEvaluator#evaluate}、
     * 计数、拒绝时写审计，然后按契约组织响应。
     */
    private ResponseEntity<Map<String, Object>> decide(HttpServletRequest request,
                                                       ForwardAuthEvaluator.Mode mode) {
        try {
            ForwardAuthRequestInfo info = ForwardAuthRequestParser.parse(request);
            UserPrincipal principal = SecurityUtils.currentPrincipal().orElse(null);
            ForwardAuthDecision decision = evaluator.evaluate(info, principal, mode);

            long tenantId = resolveTenantId(decision, principal);
            Long routeId = decision.getRoute() == null ? null : decision.getRoute().getId();

            if (decision.isAllowed()) {
                // 放行只计数不写审计，理由见类注释与 ForwardAuthStatsStore 的类注释
                statsStore.recordAllow(tenantId, routeId, principal == null ? null : principal.getId());
                return allowResponse(decision);
            }

            statsStore.recordDeny(tenantId, routeId, decision.getReasonCode());
            auditDenial(request, tenantId, principal, info, decision);
            return denyResponse(decision, info, principal);
        } catch (Exception e) {
            // 失败关闭。这里是网关唯一询问「准不准过去」的地方，异常绝不能冒到
            // GlobalExceptionHandler —— 它会按项目约定输出 R<T> 信封 + HTTP 200，
            // 而 Nginx auth_request 把任何 2xx 都当放行：IAM 一出错就等于鉴权被绕过。
            // 503 会被 Nginx 转成 500，既不放行，也让运维看出是服务端故障而不是策略拒绝。
            log.error("Forward Auth 判定异常，失败关闭: {} {}", request.getMethod(), request.getRequestURI(), e);
            return unavailableResponse();
        }
    }

    /** 判定自身出错时的响应。绝不携带身份断言头，绝不含异常细节（避免向匿名调用者泄漏内部结构）。 */
    private ResponseEntity<Map<String, Object>> unavailableResponse() {
        Map<String, Object> body = new LinkedHashMap<>();
        body.put("status", HttpStatus.SERVICE_UNAVAILABLE.value());
        body.put("allowed", false);
        body.put("reason", "INTERNAL_ERROR");
        body.put("message", "身份判定不可用，已失败关闭；请检查 NexusIAM 服务端日志");
        ResponseEntity.BodyBuilder builder = ResponseEntity.status(HttpStatus.SERVICE_UNAVAILABLE);
        noStore(builder);
        builder.header(ForwardAuthRequestParser.H_DENY_REASON, "INTERNAL_ERROR");
        return builder.body(body);
    }

    /**
     * 放行响应：<b>空响应体</b> + 身份断言头。
     *
     * <p>刻意不返回 JSON：网关只关心状态码和白名单里的响应头，
     * 响应体会被原样丢弃（Nginx 的 {@code auth_request} 甚至强制丢弃子请求体），
     * 返回体只增加每个静态资源请求的开销。</p>
     */
    private ResponseEntity<Map<String, Object>> allowResponse(ForwardAuthDecision decision) {
        ResponseEntity.BodyBuilder builder = ResponseEntity.status(decision.getHttpStatus());
        noStore(builder);
        // buildHeaders 内部已对每个值做 sanitizeHeaderValue（去控制字符 + 非 ASCII 百分号编码），
        // 且只对非空白值写入，所以这里可以直接落头
        decision.getHeaders().forEach((name, value) -> builder.header(name, value));
        ProxyRouteEntity route = decision.getRoute();
        if (route != null && route.getName() != null) {
            builder.header(ForwardAuthRequestParser.H_ROUTE_NAME,
                    ForwardAuthEvaluator.sanitizeHeaderValue(route.getName()));
        }
        return builder.build();
    }

    /**
     * 拒绝响应。
     *
     * <p>三件事必须同时成立：</p>
     * <ol>
     *   <li><b>绝不注入任何身份断言头</b>——{@code decision.getHeaders()} 在拒绝路径上恒为空，
     *       这里也不去读它，双保险。</li>
     *   <li>401 一定带 {@code X-Auth-Request-Redirect}（oauth2-proxy 与 Nginx
     *       {@code auth_request_set $redirect $upstream_http_x_auth_request_redirect;} 的约定），
     *       网关据此把浏览器送去 {@code /login?redirect=<原始 URL>}。</li>
     *   <li>只有 {@code info.isRedirectAllowed()} 为真（确认对端是浏览器，或网关显式声明
     *       {@code X-Auth-Mode: browser} / {@code ?redirect=1}）时才回 302；
     *       子请求下返回 302 会使 Nginx 直接返回 500。</li>
     * </ol>
     */
    private ResponseEntity<Map<String, Object>> denyResponse(ForwardAuthDecision decision,
                                                             ForwardAuthRequestInfo info,
                                                             UserPrincipal principal) {
        String loginUrl = decision.getLoginRedirectUrl();
        String reason = decision.getReasonCode() == null
                ? ForwardAuthDecision.NO_SESSION : decision.getReasonCode();

        if (info.isRedirectAllowed() && loginUrl != null) {
            // 浏览器直连：直接 302 到登录页，登录后由前端跳回原始 URL
            return ResponseEntity.status(HttpStatus.FOUND)
                    .location(URI.create(loginUrl))
                    .header(ForwardAuthRequestParser.H_DENY_REASON, reason)
                    .header(ForwardAuthRequestParser.H_REQ_REDIRECT,
                            ForwardAuthEvaluator.sanitizeHeaderValue(loginUrl))
                    .header(HttpHeaders.CACHE_CONTROL, "no-store")
                    .build();
        }

        ResponseEntity.BodyBuilder builder = ResponseEntity.status(decision.getHttpStatus());
        noStore(builder);
        builder.header(ForwardAuthRequestParser.H_DENY_REASON, reason);
        if (decision.isUnauthenticated() && loginUrl != null) {
            builder.header(ForwardAuthRequestParser.H_REQ_REDIRECT,
                    ForwardAuthEvaluator.sanitizeHeaderValue(loginUrl));
        }
        if (info.getWarning() != null) {
            builder.header(H_WARNING, ForwardAuthEvaluator.sanitizeHeaderValue(info.getWarning()));
        }
        return builder.body(denyBody(decision, info, principal, loginUrl));
    }

    /** 拒绝响应的 JSON 体。网关会丢弃它，但人工排查（curl -v）时这是唯一的解释来源。 */
    private Map<String, Object> denyBody(ForwardAuthDecision decision, ForwardAuthRequestInfo info,
                                         UserPrincipal principal, String loginUrl) {
        Map<String, Object> body = new LinkedHashMap<>();
        body.put("status", decision.getHttpStatus());
        body.put("allowed", false);
        body.put("reason", decision.getReasonCode());
        // 中文可读原因只放在 JSON 体里；响应头一律只用 ASCII 原因码，
        // Tomcat 以 ISO-8859-1 语义写响应头，中文在网关读取前即被错误解码
        body.put("message", decision.getReasonMessage());
        body.put("requestedUrl", info.getOriginalUrl());
        body.put("host", info.getMatchHost());
        body.put("path", info.getPath());
        body.put("pathSourceHeader", info.getPathSourceHeader());
        body.put("subrequest", info.isSubrequest());
        body.put("redirectAllowed", info.isRedirectAllowed());
        body.put("tenantResolution", decision.getTenantResolution());
        if (decision.getRoute() != null) {
            body.put("route", decision.getRoute().getName());
        }
        if (loginUrl != null) {
            body.put("loginUrl", loginUrl);
        }
        if (!decision.getAmbiguousCandidates().isEmpty()) {
            List<Map<String, Object>> candidates = new ArrayList<>();
            for (ProxyRouteEntity candidate : decision.getAmbiguousCandidates()) {
                Map<String, Object> item = new LinkedHashMap<>();
                item.put("routeId", candidate.getId());
                item.put("name", candidate.getName());
                item.put("tenantId", candidate.getTenantId());
                item.put("matchHost", candidate.getMatchHost());
                item.put("matchPathPrefix", candidate.getMatchPathPrefix());
                candidates.add(item);
            }
            body.put("ambiguousRoutes", candidates);
        }
        if (principal != null) {
            // 只有已认证的 403 才回显命中/未命中明细：这是调用者自己的数据，便于自助排查
            body.put("matchedRoles", decision.getMatchedRoles());
            body.put("missingRoles", decision.getMissingRoles());
            body.put("matchedScopes", decision.getMatchedScopes());
            body.put("missingScopes", decision.getMissingScopes());
        }
        if (info.getWarning() != null) {
            body.put("warning", info.getWarning());
        }
        return body;
    }

    private static void noStore(ResponseEntity.BodyBuilder builder) {
        builder.header(HttpHeaders.CACHE_CONTROL, "no-store");
        builder.header(HttpHeaders.PRAGMA, "no-cache");
    }

    /** 计数 / 审计用的租户：判定结果 → 会话主体 → 命中路由 → 0（未知）。 */
    private static long resolveTenantId(ForwardAuthDecision decision, UserPrincipal principal) {
        if (decision.getTenantId() != null) {
            return decision.getTenantId();
        }
        if (principal != null && principal.getTenantId() != null) {
            return principal.getTenantId();
        }
        if (decision.getRoute() != null && decision.getRoute().getTenantId() != null) {
            return decision.getRoute().getTenantId();
        }
        return UNKNOWN_TENANT;
    }

    /**
     * 拒绝事件逐条落审计。
     *
     * <p>{@code actor_type} 取 {@code ANONYMOUS}（401，没有主体）或 {@code USER}（403，主体已知），
     * 两者都是审计表 DDL 注释里列出的合法取值。{@code tenant_id} 无法确定时落 0
     * （与 {@code TenantContext.PLATFORM_TENANT_ID} 一致），绝不猜测租户。</p>
     */
    private void auditDenial(HttpServletRequest request, long tenantId, UserPrincipal principal,
                             ForwardAuthRequestInfo info, ForwardAuthDecision decision) {
        ProxyRouteEntity route = decision.getRoute();
        Map<String, Object> detail = new LinkedHashMap<>();
        detail.put("host", info.getMatchHost());
        detail.put("path", info.getPath());
        detail.put("method", info.getMethod());
        detail.put("originalUrl", info.getOriginalUrl());
        detail.put("routeName", route == null ? null : route.getName());
        detail.put("routeId", route == null ? null : route.getId());
        detail.put("reason", decision.getReasonCode());
        detail.put("message", decision.getReasonMessage());
        detail.put("httpStatus", decision.getHttpStatus());
        detail.put("pathSourceHeader", info.getPathSourceHeader());
        detail.put("subrequest", info.isSubrequest());
        detail.put("tenantResolution", decision.getTenantResolution());
        detail.put("missingRoles", decision.getMissingRoles());
        detail.put("missingScopes", decision.getMissingScopes());
        if (!decision.getAmbiguousCandidates().isEmpty()) {
            List<String> names = new ArrayList<>();
            decision.getAmbiguousCandidates().forEach(candidate -> names.add(candidate.getName()
                    + "(tenantId=" + candidate.getTenantId() + ")"));
            detail.put("ambiguousRoutes", names);
        }
        if (info.getWarning() != null) {
            detail.put("warning", info.getWarning());
        }
        try {
            auditService.record(AuditEvent.builder()
                    .tenantId(tenantId)
                    .category(AuditCategory.AUTHORIZATION)
                    .eventType(EVENT_DENIED)
                    .action("DENY")
                    .result(AuditResult.DENIED)
                    .severity(decision.isUnauthenticated() ? AuditSeverity.INFO : AuditSeverity.WARN)
                    .actorType(principal == null ? ACTOR_ANONYMOUS : ACTOR_USER)
                    .actorId(principal == null || principal.getId() == null
                            ? null : String.valueOf(principal.getId()))
                    .actorName(principal == null ? null : principal.getUsername())
                    .actorIp(IpUtils.clientIp(request))
                    .actorUserAgent(request.getHeader(HttpHeaders.USER_AGENT))
                    .targetType(TARGET_TYPE)
                    .targetId(route == null || route.getId() == null ? null : String.valueOf(route.getId()))
                    .targetName(route == null ? info.getPath() : route.getName())
                    .appId(route == null ? null : route.getAppId())
                    .resource("forward-auth:" + info.getHostHeader() + info.getPath())
                    .detail(detail)
                    .errorCode(decision.getReasonCode())
                    .errorMessage(decision.getReasonMessage())
                    .build());
        } catch (RuntimeException e) {
            // 审计是异步落库（AuditService.record 内部已捕获异常），此处覆盖构造期的意外，
            // 保证审计故障不会把网关的拒绝响应变成 500——网关拿到 500 会 fail-closed 全站不可用
            log.error("forward auth denial audit failed: reason={}, path={}, err={}",
                    decision.getReasonCode(), info.getPath(), e.getMessage());
        }
    }

    // ============================== oauth2-proxy 兼容跳转端点 ==============================

    /**
     * oauth2-proxy 兼容：开始登录流程。网关（尤其是 Traefik，它的 forwardAuth 无法给鉴权请求
     * 追加自定义头）会把 401 的浏览器导到本端点，本端点再 302 到统一登录页。
     *
     * <p>{@code rd} 是登录成功后要跳回的地址，<b>必须</b>通过
     * {@link ForwardAuthRedirectGuard#requireSafeTarget} 的开放重定向校验
     * （站内相对路径，或已在路由 {@code match_host} / {@code upstream_url} /
     * 应用 {@code home_url} 中登记过的主机）。校验不通过直接抛
     * {@link com.nexusiam.common.api.BizException}，绝不静默改写成别的地址。</p>
     *
     * <p>同时把 {@code rd} 写进一个 10 分钟有效、HttpOnly、SameSite=Lax 的短期 Cookie，
     * 这样即使登录页丢失了 query（例如用户在登录页上点了别的链接再回来），
     * {@code /oauth2/callback} 依然能恢复目标地址。</p>
     */
    @Operation(summary = "oauth2-proxy 兼容：302 到 /login?redirect=<rd>。rd 必须是站内相对路径或已登记的主机，"
            + "否则拒绝（防开放重定向）。")
    @GetMapping("/oauth2/start")
    public ResponseEntity<Void> oauth2Start(@RequestParam(name = "rd", required = false) String rd,
                                            HttpServletRequest request,
                                            HttpServletResponse response) {
        String target = redirectGuard.requireSafeTarget(rd, request);
        ForwardAuthRequestInfo info = ForwardAuthRequestParser.parse(request);
        ResponseCookie cookie = redirectGuard.buildRdCookie(target, isSecure(info), null);
        response.addHeader(HttpHeaders.SET_COOKIE, cookie.toString());
        return ResponseEntity.status(HttpStatus.FOUND)
                .location(URI.create(evaluator.loginRedirectUrl(target)))
                .header(HttpHeaders.CACHE_CONTROL, "no-store")
                .build();
    }

    /**
     * oauth2-proxy 兼容：登录完成后的回跳端点。登录页在认证成功后把浏览器送到这里，
     * 这里再 302 回原始地址。
     *
     * <p>{@code rd} 优先级：query 参数 → {@code /oauth2/start} 写入的 Cookie → {@code /}。
     * 无论来源如何都要过一遍同一套白名单校验，Cookie 也不可信（它可以被同域下的其它路径写入）。</p>
     *
     * <p>若此时会话仍然不存在（Cookie 域不对、SameSite 拦截、会话被并发踢下线），
     * 不会把用户扔到 {@code /} 造成「登录了却回到首页」的困惑，而是再送一次登录页并把
     * {@code rd} 继续留在 Cookie 里。</p>
     */
    @Operation(summary = "oauth2-proxy 兼容：登录成功后 302 回 rd（query 优先，其次 start 阶段写入的 Cookie，最后 /）。"
            + "会话仍不存在时重新送登录页而不是丢弃目标地址。")
    @GetMapping("/oauth2/callback")
    public ResponseEntity<Void> oauth2Callback(@RequestParam(name = "rd", required = false) String rd,
                                               HttpServletRequest request,
                                               HttpServletResponse response) {
        String raw = rd != null && !rd.isBlank() ? rd : redirectGuard.readCookieTarget(request);
        if (raw == null || raw.isBlank()) {
            raw = "/";
        }
        String target = redirectGuard.requireSafeTarget(raw, request);
        ForwardAuthRequestInfo info = ForwardAuthRequestParser.parse(request);
        boolean secure = isSecure(info);

        if (!SecurityUtils.isAuthenticated()) {
            response.addHeader(HttpHeaders.SET_COOKIE,
                    redirectGuard.buildRdCookie(target, secure, null).toString());
            return ResponseEntity.status(HttpStatus.FOUND)
                    .location(URI.create(evaluator.loginRedirectUrl(target)))
                    .header(HttpHeaders.CACHE_CONTROL, "no-store")
                    .build();
        }
        // 已登录：消费掉 rd Cookie，避免下一次登录沿用上一次的过期目标
        response.addHeader(HttpHeaders.SET_COOKIE, redirectGuard.clearRdCookie(secure, null).toString());
        return ResponseEntity.status(HttpStatus.FOUND)
                .location(URI.create(target))
                .header(HttpHeaders.CACHE_CONTROL, "no-store")
                .build();
    }

    /** Cookie 的 Secure 位取自被代理请求实际使用的协议（含 X-Forwarded-Proto），而不是容器视角的 isSecure()。 */
    private static boolean isSecure(ForwardAuthRequestInfo info) {
        return "https".equalsIgnoreCase(info.getScheme());
    }

    // ============================== oauth2-proxy 兼容用户信息端点 ==============================

    /**
     * oauth2-proxy 兼容的用户信息端点（oauth2-proxy 自己同时暴露
     * {@code /oauth2/userinfo} 与 {@code /userinfo}，这里两个路径都映射到同一实现）。
     *
     * <p>字段名沿用 oauth2-proxy 的下划线约定，前端 / 上游应用可以无缝替换。
     * 取值一律走 {@link ForwardAuthPrincipalField}，与身份断言头共用同一份字段抽取逻辑，
     * 保证 {@code X-Auth-Request-Groups} 与 JSON 里的 {@code groups} 始终一致。</p>
     *
     * <p>不做路由匹配、不注入断言头：这是一个直接给浏览器 / 上游 AJAX 调用的 JSON 端点，
     * 不是网关子请求。</p>
     */
    @Operation(summary = "oauth2-proxy 兼容的用户信息 JSON：user / email / preferred_username / groups / uid。"
            + "未认证返回 401 JSON（不是 302），便于前端自行处理。")
    @GetMapping({"/userinfo", "/oauth2/userinfo"})
    public ResponseEntity<Map<String, Object>> userinfo() {
        return userInfoResponse();
    }

    /** oauth2-proxy 的 {@code /profile} 别名，响应体与 {@code /userinfo} 完全一致。 */
    @Operation(summary = "oauth2-proxy /profile 别名，响应体与 /userinfo 一致。")
    @GetMapping("/profile")
    public ResponseEntity<Map<String, Object>> profile() {
        return userInfoResponse();
    }

    private ResponseEntity<Map<String, Object>> userInfoResponse() {
        UserPrincipal principal = SecurityUtils.currentPrincipal().orElse(null);
        if (principal == null) {
            Map<String, Object> body = new LinkedHashMap<>();
            body.put("status", HttpStatus.UNAUTHORIZED.value());
            body.put("error", "unauthorized");
            body.put("message", "未认证或会话已失效");
            return ResponseEntity.status(HttpStatus.UNAUTHORIZED)
                    .header(HttpHeaders.CACHE_CONTROL, "no-store")
                    .body(body);
        }
        Map<String, Object> body = new LinkedHashMap<>();
        body.put("user", principal.getUsername());
        body.put("email", principal.getEmail());
        body.put("preferred_username", principal.getUsername());
        body.put("groups", distinct(principal.safeRoleCodes()));
        body.put("group_codes", distinct(principal.safeGroupCodes()));
        body.put("uid", principal.getId() == null ? null : String.valueOf(principal.getId()));
        body.put("sub", principal.getId() == null ? null : String.valueOf(principal.getId()));
        body.put("name", principal.getDisplayName() == null || principal.getDisplayName().isBlank()
                ? principal.getUsername() : principal.getDisplayName());
        body.put("tenant_id", principal.getTenantId());
        body.put("tenant_code", principal.getTenantCode());
        body.put("principal_type", principal.getPrincipalType());
        body.put("scopes", distinct(principal.getScopes()));
        return ResponseEntity.ok()
                .header(HttpHeaders.CACHE_CONTROL, "no-store")
                .body(body);
    }

    private static List<String> distinct(List<String> values) {
        if (values == null || values.isEmpty()) {
            return List.of();
        }
        Set<String> cleaned = new LinkedHashSet<>();
        values.stream().filter(v -> v != null && !v.isBlank()).map(String::trim).forEach(cleaned::add);
        return List.copyOf(cleaned);
    }

    // ============================== 健康检查 ==============================

    /**
     * 存活探针。oauth2-proxy 的 {@code /ping} 约定：无需认证、永远 200、体为
     * {@code {"status":"ok"}}。刻意不查任何依赖——它是「进程还在」的信号，
     * 依赖健康度由 {@code /ready} 负责，两者混在一起会让探针失去意义。
     */
    @Operation(summary = "存活探针：无需认证，恒返回 200 {\"status\":\"ok\"}。不检查任何依赖。")
    @GetMapping("/ping")
    public ResponseEntity<Map<String, Object>> ping() {
        Map<String, Object> body = new LinkedHashMap<>();
        body.put("status", "ok");
        return ResponseEntity.ok(body);
    }

    /**
     * 就绪探针，无需认证（K8s / 负载均衡的探针不带会话）。
     *
     * <p>依赖分级：</p>
     * <ul>
     *   <li><b>MySQL（硬依赖）</b>：路由匹配每次都要查 {@code nxi_proxy_route}，
     *       查不到就无法判定。不可用 → {@code 503}，网关会 fail-closed，必须让流量摘掉。</li>
     *   <li><b>Redis（软依赖）</b>：只影响放行计数与 {@code /stats}。不可用时判定照常工作，
     *       因此仍返回 {@code 200}，但在 {@code warnings} 里如实报告降级。</li>
     * </ul>
     * <p>两个探测都是真实的往返（一次路由表查询、一次 {@code EXISTS}），不是硬编码的 ok。</p>
     */
    @Operation(summary = "就绪探针：MySQL 不可用返回 503；Redis 不可用仍返回 200 但在 warnings 中报告降级。")
    @GetMapping("/ready")
    public ResponseEntity<Map<String, Object>> ready() {
        boolean mysql = proxyRouteService.healthCheck();
        boolean redis = statsStore.healthy();
        Map<String, Object> checks = new LinkedHashMap<>();
        checks.put("mysql", mysql);
        checks.put("redis", redis);

        Map<String, Object> body = new LinkedHashMap<>();
        body.put("checks", checks);
        if (!mysql) {
            body.put("status", "unavailable");
            body.put("message", "路由表不可查询，Forward Auth 无法判定（fail-closed），请摘掉流量");
            return ResponseEntity.status(HttpStatus.SERVICE_UNAVAILABLE).body(body);
        }
        body.put("status", "ok");
        List<String> warnings = new ArrayList<>();
        if (!redis) {
            warnings.add("Redis 不可用：放行计数与 /forward-auth/stats 降级，鉴权判定本身不受影响");
        }
        if (!warnings.isEmpty()) {
            body.put("warnings", warnings);
        }
        return ResponseEntity.ok(body);
    }

    // ============================== 运维 / 排查端点 ==============================

    /**
     * 当前租户启用中的路由摘要，用于排查「这条路径到底归哪条规则管」。
     *
     * <p>{@code /forward-auth/**} 整体在 {@code PUBLIC_PATHS} 里（网关子请求没有控制台会话），
     * 所以本端点的 {@code sso:read} 权限必须在这里手工校验，不能依赖
     * {@code ApiPermissionAuthorizationManager}。摘要刻意<b>不含</b> {@code upstream_url}
     * 与 {@code header_mappings} 的值——完整配置只在 {@code /api/v1/proxy-routes/{id}} 里给。</p>
     */
    @Operation(summary = "当前租户启用中的路由摘要（需要 sso:read，匿名拒绝）")
    @GetMapping("/routes")
    public R<List<ProxyRouteVO.Summary>> routes() {
        SecurityUtils.requirePermission("sso:read");
        return R.ok(proxyRouteService.summaries(SecurityUtils.currentTenantId()));
    }

    /**
     * 最近 N 小时的放行 / 拒绝计数。
     *
     * <p>这是「放行不逐条写审计」这个取舍的另一半：放行事件以
     * 「小时 × 租户 × 路由 × 用户」的粒度在 Redis 里聚合，
     * 本端点把窗口内的桶汇总成可读报表（默认 24 小时，上限 72 小时）。</p>
     *
     * @param hours       统计窗口（小时），&lt;1 视为 24，上限 72
     * @param allTenants  仅平台管理员可用；为 true 时返回跨租户视图
     */
    @Operation(summary = "放行/拒绝计数报表（需要 sso:read）。放行不逐条写审计，只在这里聚合呈现。")
    @GetMapping("/stats")
    public R<ForwardAuthStatsVO> stats(
            @RequestParam(name = "hours", required = false, defaultValue = "24") int hours,
            @RequestParam(name = "allTenants", required = false, defaultValue = "false") boolean allTenants) {
        SecurityUtils.requirePermission("sso:read");
        Long tenantId = allTenants && SecurityUtils.isPlatformAdmin() ? null : SecurityUtils.currentTenantId();
        ForwardAuthStatsVO vo = statsStore.stats(tenantId, hours);
        enrichRouteNames(vo, tenantId);
        return R.ok(vo);
    }

    /** 把 routeId 翻译成可读名称。跨租户视图按租户分组查询，绝不一次跨租户 IN 查询了事。 */
    private void enrichRouteNames(ForwardAuthStatsVO vo, Long tenantId) {
        List<ForwardAuthStatsVO.RouteStat> byRoute = vo.getByRoute();
        if (byRoute == null || byRoute.isEmpty()) {
            return;
        }
        Map<Long, Set<Long>> idsByTenant = new LinkedHashMap<>();
        for (ForwardAuthStatsVO.RouteStat stat : byRoute) {
            if (stat.getRouteId() == null) {
                continue;
            }
            Long owner = tenantId != null ? tenantId : stat.getTenantId();
            if (owner == null) {
                continue;
            }
            idsByTenant.computeIfAbsent(owner, key -> new LinkedHashSet<>()).add(stat.getRouteId());
        }
        Map<Long, String> names = new LinkedHashMap<>();
        idsByTenant.forEach((owner, ids) -> names.putAll(proxyRouteService.namesOf(owner, ids)));
        byRoute.forEach(stat -> {
            if (stat.getRouteId() != null) {
                stat.setRouteName(names.get(stat.getRouteId()));
            }
        });
    }

    /**
     * 可直接粘贴的网关配置片段（Nginx / Traefik / Envoy），基于当前租户启用中的路由生成。
     *
     * <p>这是「部署方必须剥离客户端伪造的入站断言头」这条边界的落地手段：
     * 直接生成包含剥离逻辑的完整配置。片段里还包含 Nginx 的 {@code auth_request_set} 变量透传、
     * Envoy 的 {@code request_headers_to_remove}、Traefik 的中间件顺序。</p>
     *
     * @param mode nginx / traefik / envoy，大小写不敏感；留空返回三种模式的通用说明
     */
    @Operation(summary = "生成可粘贴的 Nginx / Traefik / Envoy 配置片段（需要 sso:read），"
            + "其中已包含剥离客户端伪造身份头的逻辑。")
    @GetMapping("/deploy-hints")
    public R<Map<String, Object>> deployHints(@RequestParam(name = "mode", required = false) String mode,
                                              HttpServletRequest request) {
        SecurityUtils.requirePermission("sso:read");
        List<ProxyRouteEntity> routes = proxyRouteService.activeRoutes(SecurityUtils.currentTenantId());
        return R.ok(hintProvider.hints(mode, request, routes, evaluator.configuredBaseUrl()));
    }

    // ============================== fail-closed 兜底 ==============================

    /**
     * {@code /forward-auth} 下没有匹配到任何端点时的兜底。
     *
     * <p>不加这个的话，打错的路径会落到 {@code GlobalExceptionHandler}，按项目约定输出
     * {@code R<T>} 信封且 HTTP 状态是 <b>200</b>。而 Nginx {@code auth_request} 把任何 2xx
     * 都当成放行 —— 部署方把 {@code auth_request} 指到一个拼错的地址（{@code /forward-auth/verif}）
     * 之后，整个受保护站点会对匿名流量敞开，且日志里看不到任何异常。这类错误必须失败关闭。</p>
     *
     * <p>回 403 而不是 404：404 会被 Nginx 转成 500，虽然同样不放行，但 403 落在
     * {@code auth_request} 明确接受的状态码集合里，Traefik / Envoy 也一律按拒绝处理，
     * 三家网关的行为完全一致。响应体沿用其它拒绝的形态，人工 {@code curl -v} 时能直接看出
     * 是「没有这个端点」而不是「权限不够」。</p>
     *
     * <p>{@code /**} 不会抢掉上面的端点：Spring 的 pattern comparator 按特异性排序，
     * 字面量与 {@code /verify/**} 之类的模板都优先于纯通配。</p>
     */
    @Operation(summary = "兜底：/forward-auth 下未匹配的路径一律 403，绝不回 2xx（fail-closed）。")
    @RequestMapping("/**")
    public ResponseEntity<Map<String, Object>> unmatchedEndpoint(HttpServletRequest request) {
        log.warn("Forward Auth 路径未匹配，按拒绝处理: {} {}", request.getMethod(), request.getRequestURI());
        Map<String, Object> body = new LinkedHashMap<>();
        body.put("status", HttpStatus.FORBIDDEN.value());
        body.put("allowed", false);
        body.put("reason", "NO_ENDPOINT");
        body.put("message", "没有与 " + request.getMethod() + " " + request.getRequestURI()
                + " 匹配的 Forward Auth 端点；鉴权子请求应指向 /forward-auth/verify"
                + "（oauth2-proxy 兼容端点为 /forward-auth/oauth2/auth）");
        ResponseEntity.BodyBuilder builder = ResponseEntity.status(HttpStatus.FORBIDDEN);
        noStore(builder);
        builder.header(ForwardAuthRequestParser.H_DENY_REASON, "NO_ENDPOINT");
        // 刻意不注入任何身份断言头：拒绝路径上一个字段都不能泄漏
        return builder.body(body);
    }
}
