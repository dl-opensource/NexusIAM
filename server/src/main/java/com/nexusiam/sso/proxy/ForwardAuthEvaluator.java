package com.nexusiam.sso.proxy;

import com.nexusiam.app.entity.AppEntity;
import com.nexusiam.app.service.AppService;
import com.nexusiam.authz.support.AppAccessGuard;
import com.nexusiam.identity.principal.UserPrincipal;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Component;

import java.net.URI;
import java.net.URISyntaxException;
import java.net.URLEncoder;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Objects;
import java.util.Set;

/**
 * Forward Auth 判定核心。<b>这是本模块唯一的判定实现</b>：
 * 真实网关子请求（{@code /forward-auth/verify}、{@code /forward-auth/oauth2/auth}）与
 * 离线试算（{@code POST /api/v1/proxy-routes/{id}/simulate}）都走这里的同一个
 * {@link #evaluate(ForwardAuthRequestInfo, UserPrincipal, Mode)}，
 * 因此试算结果与线上行为不会漂移——存在漂移的试算比没有试算更危险。
 *
 * <h2>判定顺序</h2>
 * <ol>
 *   <li>会话：无主体 → 401 {@link ForwardAuthDecision#NO_SESSION}，并给出登录跳转地址；</li>
 *   <li>主体状态：已锁定 / 已注销 → 403 {@link ForwardAuthDecision#PRINCIPAL_DISABLED}；</li>
 *   <li>路由匹配：最长前缀优先；无会话时跨租户唯一命中，命中多条 → 403
 *       {@link ForwardAuthDecision#AMBIGUOUS_ROUTE}；一条都没有 → 403
 *       {@link ForwardAuthDecision#NO_ROUTE}（fail-closed）；</li>
 *   <li>应用授权模式：路由关联了应用时，与该应用自己的协议入口用同一份判定
 *       （{@link AppAccessGuard}），不通过 → 403 {@link ForwardAuthDecision#APP_NOT_GRANTED}；</li>
 *   <li>角色 / scope 白名单校验。</li>
 * </ol>
 *
 * <p><b>授权模式那一步为什么在角色 / scope 之前。</b>两者不属于同一层：角色 / scope 是
 * 「这条路由要求什么」，授权模式是「该主体能否进入这个应用」。后者不通过时，无论路由怎么配
 * 都不应放行；先判它也使试算结果能直接区分「路由未匹配」与「应用未授权」。</p>
 *
 * <h2>白名单语义：空表示不限制</h2>
 * <p>{@code required_roles} 与 {@code required_scopes} 都是<b>白名单，留空表示不限制</b>
 * （即「只要登录就能访问」）。这与「空 = 拒绝」相反，必须注意：反代场景里绝大多数路由
 * 就是「登录后即可访问」，若把空当成拒绝，几乎所有路由都不可用。</p>
 *
 * <p>白名单非空时采用<b>任一命中（OR）</b>：反代场景的诉求通常是
 * 「这几个角色之一即可访问该应用」，而不是「必须同时具备全部角色」。
 * {@code required_roles} 与 {@code required_scopes} 两者都非空时，各自内部 OR、两者之间 AND。</p>
 *
 * <p>scope 的比对集合是主体的 {@code scopes} 与 {@code permissionCodes} 的并集——
 * 网关侧配置的「scope」在本平台里既可能是 OIDC scope，也可能直接是权限码，取并集可避免
 * 运维因命名差异而反复试错；命中/未命中明细都会回显在 {@code evaluationPath} 与 simulate 结果里。</p>
 *
 * <p>平台管理员跳过路由级角色 / scope 校验，与全站 {@code SecurityUtils.requirePermission} 的行为一致。</p>
 *
 * <h2>本组件不做反向代理</h2>
 * <p>本组件只产出「判定 + 应注入的头」。真正的流量转发由 Nginx / Traefik / Envoy 完成，
 * NexusIAM 永远不会连接路由上的 {@code upstreamUrl}。</p>
 */
@Slf4j
@Component
@RequiredArgsConstructor
public class ForwardAuthEvaluator {

    /** STRICT：/forward-auth/verify 的语义，未命中路由一律拒绝 */
    public static final String MODE_STRICT = "STRICT";
    /** SESSION_PROBE：oauth2-proxy /oauth2/auth 的语义，未命中路由时只做登录态断言 */
    public static final String MODE_SESSION_PROBE = "SESSION_PROBE";

    /** 判定通过时 verify 返回的状态码 */
    public static final int STATUS_ALLOW_VERIFY = 200;
    /** oauth2-proxy 约定：会话有效时 /oauth2/auth 返回 202 而不是 200 */
    public static final int STATUS_ALLOW_OAUTH2_AUTH = 202;

    private static final String TENANT_FROM_SESSION = "SESSION";
    private static final String TENANT_FROM_HOST = "HOST_LOOKUP";
    private static final String TENANT_UNKNOWN = "UNKNOWN";

    private static final Set<String> BLOCKED_PRINCIPAL_STATUS =
            Set.of("LOCKED", "OFFBOARDED", "DISABLED", "SUSPENDED");

    private final ProxyRouteService proxyRouteService;
    private final AppService appService;
    private final AppAccessGuard appAccessGuard;

    /**
     * IAM 控制台对外基地址。留空时登录跳转按契约输出相对路径 {@code /login?redirect=...}
     * （适用于控制台与被代理应用同域、共用一个网关的部署）；
     * 跨域部署必须配置成绝对地址，否则浏览器会跳到被代理应用自己的 /login。
     * 刻意不采信任何请求头作为基地址——那会让攻击者通过伪造头把用户导向钓鱼登录页。
     */
    @Value("${nexusiam.forward-auth.public-base-url:}")
    private String publicBaseUrl;

    /** 判定模式。 */
    public enum Mode {
        /** verify：未命中路由 → 403 */
        STRICT,
        /** oauth2/auth：未命中路由但已登录 → 202，仅做登录态断言 */
        SESSION_PROBE;

        public static Mode parse(String raw) {
            return MODE_SESSION_PROBE.equalsIgnoreCase(raw == null ? "" : raw.trim())
                    ? SESSION_PROBE : STRICT;
        }
    }

    /**
     * 唯一的判定入口。
     *
     * @param info      归一化后的被代理原始请求（由 {@link ForwardAuthRequestParser} 产出，或试算时直接构造）
     * @param principal 当前会话主体，未认证时为 null
     * @param mode      判定模式
     */
    public ForwardAuthDecision evaluate(ForwardAuthRequestInfo info, UserPrincipal principal, Mode mode) {
        Mode effectiveMode = mode == null ? Mode.STRICT : mode;
        List<String> trail = new ArrayList<>();
        trail.add("请求: " + info.getMethod() + " " + info.getOriginalUrl());
        trail.add("原始 URL 来源: " + (info.getPathSourceHeader() == null ? "(无代理头)" : info.getPathSourceHeader()));
        trail.add("子请求模式: " + (info.isSubrequest()
                ? "是（不会返回 3xx，Nginx auth_request 会把子请求的 302 当成 500）"
                : "否（浏览器直连，允许 302 到登录页）"));

        Long tenantId = principal == null ? null : principal.getTenantId();
        String tenantResolution = principal == null ? TENANT_FROM_HOST : TENANT_FROM_SESSION;

        // ---------- 1. 会话 ----------
        if (principal == null) {
            trail.add("会话: 无有效会话");
            String loginUrl = loginRedirectUrl(info.getOriginalUrl());
            return ForwardAuthDecision.builder()
                    .allowed(false)
                    .httpStatus(401)
                    .reasonCode(ForwardAuthDecision.NO_SESSION)
                    .reasonMessage("未认证或会话已失效，需要跳转登录页")
                    .loginRedirectUrl(loginUrl)
                    .tenantResolution(TENANT_UNKNOWN)
                    .sessionProbeMode(effectiveMode == Mode.SESSION_PROBE)
                    .evaluationPath(trail)
                    .build();
        }
        trail.add("会话: " + principal.getUsername() + " (id=" + principal.getId()
                + ", tenantId=" + principal.getTenantId() + ", type=" + principal.getPrincipalType() + ")");

        // ---------- 2. 主体状态 ----------
        String status = principal.getStatus() == null ? "" : principal.getStatus().toUpperCase(Locale.ROOT);
        if (BLOCKED_PRINCIPAL_STATUS.contains(status)) {
            trail.add("主体状态: " + status + " —— 拒绝");
            return deny(403, ForwardAuthDecision.PRINCIPAL_DISABLED,
                    "主体状态为 " + status + "，不允许访问被代理的应用", trail, null, tenantResolution,
                    tenantId, effectiveMode, info);
        }

        // ---------- 3. 路由匹配 ----------
        List<ProxyRouteEntity> matches =
                proxyRouteService.findMatches(tenantId, info.getMatchHost(), info.getPath());
        trail.add("路由匹配: host=" + info.getMatchHost() + ", path=" + info.getPath()
                + ", 命中 " + matches.size() + " 条");
        List<ProxyRouteEntity> ambiguous = new ArrayList<>();
        ProxyRouteEntity route = proxyRouteService.bestMatch(matches, ambiguous);

        if (route == null && !ambiguous.isEmpty()) {
            List<String> names = new ArrayList<>();
            ambiguous.forEach(item -> names.add(item.getName() + "(tenantId=" + item.getTenantId()
                    + ", prefix=" + item.getMatchPathPrefix() + ")"));
            trail.add("路由匹配: 最高优先级存在跨租户并列命中 " + names + " —— 拒绝（不猜租户）");
            return deny(403, ForwardAuthDecision.AMBIGUOUS_ROUTE,
                    "无会话时无法确定租户，且 host=" + info.getMatchHost() + " path=" + info.getPath()
                            + " 在多个租户下存在同等优先级的路由命中: " + names
                            + "。请为路由声明 match_host，或让用户先登录以确定租户。",
                    trail, null, TENANT_FROM_HOST, tenantId, effectiveMode, info)
                    .toBuilder()
                    .ambiguousCandidates(ambiguous)
                    .build();
        }

        if (route == null) {
            if (effectiveMode == Mode.SESSION_PROBE) {
                trail.add("路由匹配: 无命中；/oauth2/auth 按会话探测语义放行（仅断言登录态，不施加路由级角色/scope 限制）");
                Map<String, String> headers = buildHeaders(null, principal);
                trail.add("注入头: " + headers.keySet());
                return ForwardAuthDecision.builder()
                        .allowed(true)
                        .httpStatus(STATUS_ALLOW_OAUTH2_AUTH)
                        .reasonCode(ForwardAuthDecision.ALLOWED_NO_ROUTE)
                        .reasonMessage("已认证；未匹配到路由，按 oauth2-proxy /oauth2/auth 语义仅断言登录态")
                        .headers(headers)
                        .tenantResolution(tenantResolution)
                        .tenantId(tenantId)
                        .sessionProbeMode(true)
                        .evaluationPath(trail)
                        .build();
            }
            trail.add("路由匹配: 无命中 —— 拒绝（fail-closed，未声明的路径默认不受保护是不可接受的）");
            return deny(403, ForwardAuthDecision.NO_ROUTE,
                    "没有任何启用中的反向代理路由覆盖 host=" + info.getMatchHost()
                            + " path=" + info.getPath() + "。请在 /api/v1/proxy-routes 中为该路径创建路由。",
                    trail, null, tenantResolution, tenantId, effectiveMode, info);
        }

        trail.add("命中路由: " + route.getName() + " (id=" + route.getId()
                + ", prefix=" + route.getMatchPathPrefix()
                + ", host=" + (route.getMatchHost() == null ? "*" : route.getMatchHost()) + ")");
        if (matches.size() > 1) {
            trail.add("按最长前缀优先从 " + matches.size() + " 条候选中选定该路由");
        }
        if (tenantId == null) {
            tenantId = route.getTenantId();
            trail.add("租户解析: 由唯一命中路由确定为 tenantId=" + tenantId);
        }

        // ---------- 4. 应用授权模式 ----------
        // 与 SAML / OIDC / CAS 三条入口共用同一个判定实现：同一个 authorization_mode
        // 不允许在网关这条路上有另一种含义。路由没关联应用时不判（没有可授权的对象）。
        // ForwardAuthRequestInfo 刻意不含客户端 IP（判定逻辑本身不依赖它，试算也构造不出来），
        // 因此 PDP 的 env.ip 这里是空值。
        if (route.getAppId() == null) {
            trail.add("应用授权: 路由未关联应用 —— 不判授权模式");
        } else {
            AppEntity app = appService.findById(route.getAppId());
            if (app == null) {
                // 路由指向一个已不存在的应用：放行等于让这条路由退化成「登录即可访问」，
                // 而管理员删应用时不会想到还有网关流量挂在上面，所以必须失败关闭。
                trail.add("应用授权: 路由关联的 appId=" + route.getAppId() + " 已不存在 —— 拒绝（fail-closed）");
                return deny(403, ForwardAuthDecision.APP_NOT_GRANTED,
                        "路由 " + route.getName() + " 关联的应用（id=" + route.getAppId()
                                + "）已不存在。请修正该路由的关联应用，或删除这条路由。",
                        trail, route, tenantResolution, tenantId, effectiveMode, info);
            }
            /*
             * 应用必须与路由同租户。保存路由时 validateAppId 走 AppService.require（内部 requireSameTenant），
             * 但平台管理员在 requireSameTenant 里是直接放行的，所以「A 租户的路由指向 B 租户的应用」在库上是可能的。
             * 不拦的话，这一步会拿别家的 authorization_mode 判定本租户的流量，并把别家的 tenantId
             * 交给 AppGrantService 去查授权行——跨租户判定即使结论是拒绝，依据也已经越界了。
             */
            if (!Objects.equals(app.getTenantId(), route.getTenantId())) {
                trail.add("应用授权: 路由租户=" + route.getTenantId() + " 与应用租户=" + app.getTenantId()
                        + " 不一致 —— 拒绝（fail-closed）");
                return deny(403, ForwardAuthDecision.APP_NOT_GRANTED,
                        "路由 " + route.getName() + " 关联的应用（id=" + app.getId()
                                + "）不属于当前租户，配置有误。请重新选择一个本租户的应用，"
                                + "然后按应用自己的授权模式放行。",
                        trail, route, tenantResolution, tenantId, effectiveMode, info);
            }
            AppAccessGuard.Verdict verdict = appAccessGuard.check(app.getTenantId(), app.getId(),
                    app.getCode(), app.getAuthorizationMode(), principal, null,
                    AppAccessGuard.PEP_FORWARD_AUTH);
            trail.add("应用授权: app=" + app.getCode() + " (id=" + app.getId()
                    + ", mode=" + app.getAuthorizationMode() + ") —— "
                    + (verdict.allowed() ? "通过" : "拒绝"));
            if (!verdict.allowed()) {
                return deny(403, ForwardAuthDecision.APP_NOT_GRANTED, verdict.message(),
                        trail, route, tenantResolution, tenantId, effectiveMode, info);
            }
        }

        // ---------- 5. 角色 / scope ----------
        List<String> requiredRoles = ProxyRouteVO.split(route.getRequiredRoles());
        List<String> requiredScopes = ProxyRouteVO.split(route.getRequiredScopes());
        List<String> matchedRoles = new ArrayList<>();
        List<String> missingRoles = new ArrayList<>();
        List<String> matchedScopes = new ArrayList<>();
        List<String> missingScopes = new ArrayList<>();

        boolean platformAdmin = Boolean.TRUE.equals(principal.getPlatformAdmin());
        if (platformAdmin && (!requiredRoles.isEmpty() || !requiredScopes.isEmpty())) {
            trail.add("主体是平台管理员，跳过路由级角色 / scope 校验（与全站权限判定一致）");
            matchedRoles.addAll(requiredRoles);
            matchedScopes.addAll(requiredScopes);
        } else {
            Set<String> subjectRoles = new LinkedHashSet<>(principal.safeRoleCodes());
            for (String required : requiredRoles) {
                if (subjectRoles.contains(required)) {
                    matchedRoles.add(required);
                } else {
                    missingRoles.add(required);
                }
            }
            if (requiredRoles.isEmpty()) {
                trail.add("角色白名单: 未配置 —— 不限制（只要登录即可）");
            } else {
                trail.add("角色白名单(任一命中即可): 命中 " + matchedRoles + ", 未命中 " + missingRoles);
            }

            Set<String> subjectScopes = new LinkedHashSet<>();
            if (principal.getScopes() != null) {
                principal.getScopes().stream().filter(s -> s != null && !s.isBlank()).forEach(subjectScopes::add);
            }
            principal.safePermissionCodes().stream()
                    .filter(s -> s != null && !s.isBlank())
                    .forEach(subjectScopes::add);
            for (String required : requiredScopes) {
                if (subjectScopes.contains(required)) {
                    matchedScopes.add(required);
                } else {
                    missingScopes.add(required);
                }
            }
            if (requiredScopes.isEmpty()) {
                trail.add("scope 白名单: 未配置 —— 不限制");
            } else {
                trail.add("scope 白名单(任一命中即可，比对 scopes ∪ permissionCodes): 命中 "
                        + matchedScopes + ", 未命中 " + missingScopes);
            }
        }

        if (!requiredRoles.isEmpty() && matchedRoles.isEmpty()) {
            trail.add("结论: 角色白名单 " + requiredRoles + " 一个都没命中 —— 拒绝");
            return deny(403, ForwardAuthDecision.ROLE_REQUIRED,
                    "路由 " + route.getName() + " 要求角色 " + requiredRoles + " 之一，主体实际角色为 "
                            + principal.safeRoleCodes(),
                    trail, route, tenantResolution, tenantId, effectiveMode, info)
                    .toBuilder()
                    .matchedRoles(matchedRoles)
                    .missingRoles(missingRoles)
                    .matchedScopes(matchedScopes)
                    .missingScopes(missingScopes)
                    .build();
        }
        if (!requiredScopes.isEmpty() && matchedScopes.isEmpty()) {
            trail.add("结论: scope 白名单 " + requiredScopes + " 一个都没命中 —— 拒绝");
            return deny(403, ForwardAuthDecision.SCOPE_REQUIRED,
                    "路由 " + route.getName() + " 要求 scope / 权限 " + requiredScopes + " 之一，主体不具备",
                    trail, route, tenantResolution, tenantId, effectiveMode, info)
                    .toBuilder()
                    .matchedRoles(matchedRoles)
                    .missingRoles(missingRoles)
                    .matchedScopes(matchedScopes)
                    .missingScopes(missingScopes)
                    .build();
        }

        // ---------- 6. 放行 ----------
        Map<String, String> headers = buildHeaders(route, principal);
        trail.add("结论: 放行");
        trail.add("注入头: " + (headers.isEmpty() ? "(无，pass_user_headers=0 且无自定义映射)" : headers.keySet()));
        return ForwardAuthDecision.builder()
                .allowed(true)
                .httpStatus(effectiveMode == Mode.SESSION_PROBE ? STATUS_ALLOW_OAUTH2_AUTH : STATUS_ALLOW_VERIFY)
                .reasonCode(ForwardAuthDecision.ALLOWED)
                .reasonMessage("判定通过")
                .route(route)
                .headers(headers)
                .matchedRoles(matchedRoles)
                .missingRoles(missingRoles)
                .matchedScopes(matchedScopes)
                .missingScopes(missingScopes)
                .tenantResolution(tenantResolution)
                .tenantId(tenantId == null ? route.getTenantId() : tenantId)
                .sessionProbeMode(effectiveMode == Mode.SESSION_PROBE)
                .evaluationPath(trail)
                .build();
    }

    private ForwardAuthDecision deny(int httpStatus, String reasonCode, String message,
                                     List<String> trail, ProxyRouteEntity route, String tenantResolution,
                                     Long tenantId, Mode mode, ForwardAuthRequestInfo info) {
        trail.add("结论: 拒绝 (" + reasonCode + ")");
        return ForwardAuthDecision.builder()
                .allowed(false)
                .httpStatus(httpStatus)
                .reasonCode(reasonCode)
                .reasonMessage(message)
                .route(route)
                .headers(Map.of())
                .tenantResolution(tenantResolution)
                .tenantId(tenantId)
                .sessionProbeMode(mode == Mode.SESSION_PROBE)
                .evaluationPath(trail)
                .loginRedirectUrl(httpStatus == 401 ? loginRedirectUrl(info.getOriginalUrl()) : null)
                .build();
    }

    // ============================== 头注入 ==============================

    /**
     * 构造应注入上游的头。<b>只有判定通过时才会被调用</b>。
     *
     * <p>安全边界：这些头是发给上游应用的「可信身份断言」，上游会直接采信。
     * 部署方<b>必须</b>在网关侧剥离客户端伪造的同名入站头
     * （Nginx 需在 auth_request 之前 {@code proxy_set_header X-Auth-Request-User "";} 清空，
     * 或只透传 {@code $upstream_http_x_auth_request_user}；Traefik 需在 forwardAuth 之前挂一个
     * headers 中间件清空；Envoy 需在 route 上配 request_headers_to_remove）。
     * {@code GET /forward-auth/deploy-hints} 会返回可直接粘贴的完整配置片段。</p>
     *
     * <p>值为 null / 空白的字段一律<b>不注入</b>——注入空头会让上游把「没有邮箱」误判成合法状态。</p>
     */
    public Map<String, String> buildHeaders(ProxyRouteEntity route, UserPrincipal principal) {
        Map<String, String> headers = new LinkedHashMap<>();
        if (principal == null) {
            return headers;
        }
        boolean passUserHeaders = route == null || route.isPassUserHeaders();
        if (passUserHeaders) {
            put(headers, ForwardAuthRequestParser.H_REQ_USER, principal.getUsername());
            put(headers, ForwardAuthRequestParser.H_REQ_EMAIL, principal.getEmail());
            put(headers, ForwardAuthRequestParser.H_REQ_PREFERRED_USERNAME, principal.getUsername());
            put(headers, ForwardAuthRequestParser.H_REQ_GROUPS, join(principal.safeRoleCodes()));
            put(headers, ForwardAuthRequestParser.H_REQ_UID,
                    principal.getId() == null ? null : String.valueOf(principal.getId()));
        }
        if (route != null) {
            ProxyRouteService.safeMappings(route).forEach((name, code) ->
                    put(headers, name, ForwardAuthPrincipalField.resolve(principal, code)));
        }
        return headers;
    }

    private static void put(Map<String, String> headers, String name, String value) {
        if (name == null || name.isBlank() || value == null || value.isBlank()) {
            return;
        }
        String sanitized = sanitizeHeaderValue(value);
        if (!sanitized.isEmpty()) {
            headers.put(name, sanitized);
        }
    }

    /**
     * 头值安全化。
     *
     * <p>① 去掉 CR / LF / NUL 等控制字符，防响应头拆分与日志注入；
     * ② 纯可打印 ASCII 原样返回；
     * ③ 含非 ASCII 字符（例如中文姓名）时按 UTF-8 百分号编码后返回。</p>
     *
     * <p>为什么要百分号编码而不是直接写：Servlet 容器（Tomcat）以 ISO-8859-1 语义写响应头，
     * 非 ASCII 字符在到达上游之前即被错误解码，上游收到的是不可逆的损坏数据。
     * 百分号编码是无损且确定性的，上游需要原值时做一次 URLDecode 即可。</p>
     */
    static String sanitizeHeaderValue(String value) {
        StringBuilder sb = new StringBuilder(value.length());
        boolean asciiOnly = true;
        for (int i = 0; i < value.length(); i++) {
            char c = value.charAt(i);
            if (c < 0x20 || c == 0x7F) {
                continue;
            }
            if (c > 0x7E) {
                asciiOnly = false;
            }
            sb.append(c);
        }
        String cleaned = sb.toString();
        if (cleaned.isEmpty()) {
            return "";
        }
        if (asciiOnly) {
            return cleaned;
        }
        return URLEncoder.encode(cleaned, StandardCharsets.UTF_8).replace("+", "%20");
    }

    private static String join(List<String> values) {
        if (values == null || values.isEmpty()) {
            return null;
        }
        StringBuilder sb = new StringBuilder();
        for (String value : values) {
            if (value == null || value.isBlank()) {
                continue;
            }
            if (sb.length() > 0) {
                sb.append(',');
            }
            sb.append(value.trim());
        }
        return sb.length() == 0 ? null : sb.toString();
    }

    // ============================== 登录跳转地址 ==============================

    /**
     * 登录跳转地址。契约固定为 {@code /login?redirect=<URLEncoder.encode(原始完整 URL, UTF-8)>}，
     * 前端登录页据此在登录成功后跳回原始 URL。配置了
     * {@code nexusiam.forward-auth.public-base-url} 时输出绝对地址。
     */
    public String loginRedirectUrl(String originalUrl) {
        String target = originalUrl == null || originalUrl.isBlank() ? "/" : originalUrl;
        String encoded = URLEncoder.encode(target, StandardCharsets.UTF_8);
        return normalizedBase() + "/login?redirect=" + encoded;
    }

    private String normalizedBase() {
        if (publicBaseUrl == null || publicBaseUrl.isBlank()) {
            return "";
        }
        String base = publicBaseUrl.trim();
        while (base.endsWith("/")) {
            base = base.substring(0, base.length() - 1);
        }
        String lower = base.toLowerCase(Locale.ROOT);
        if (!lower.startsWith("http://") && !lower.startsWith("https://")) {
            log.warn("nexusiam.forward-auth.public-base-url 不是 http(s) 绝对地址，已忽略: {}", publicBaseUrl);
            return "";
        }
        // 调用方会拿 loginRedirectUrl(...) 的结果直接 URI.create(...) 写 Location 头。
        // 配置里出现空格、花括号等 URI 非法字符时 URI.create 会抛 IllegalArgumentException，
        // 把每一次 401 都变成 500（网关侧表现为全站不可用）。这里提前挡掉，退回相对地址。
        try {
            URI uri = new URI(base);
            if (uri.getHost() == null || uri.getHost().isBlank()) {
                log.warn("nexusiam.forward-auth.public-base-url 缺少主机名，已忽略: {}", publicBaseUrl);
                return "";
            }
        } catch (URISyntaxException e) {
            log.warn("nexusiam.forward-auth.public-base-url 不是合法 URI，已忽略: {} ({})",
                    publicBaseUrl, e.getMessage());
            return "";
        }
        return base;
    }

    public String configuredBaseUrl() {
        return normalizedBase();
    }
}
