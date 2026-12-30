package com.nexusiam.sso.proxy;

import jakarta.servlet.http.HttpServletRequest;
import org.springframework.stereotype.Component;

import java.net.URI;
import java.net.URISyntaxException;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;

/**
 * 网关部署配置生成器（{@code GET /forward-auth/deploy-hints?mode=nginx|traefik|envoy}）。
 *
 * <h2>为什么需要这个端点</h2>
 * <p>Forward Auth 的<b>功能实现</b>只是基础要求，决定它能否安全上线的是网关侧那几行配置：
 * 注入的 {@code X-Auth-Request-*} 是「可信身份断言」，上游应用会直接采信。
 * 如果网关没有剥离客户端伪造的同名入站头，任何人都能自带一个
 * {@code X-Auth-Request-User: admin} 伪造管理员身份——这是本模块最严重的安全边界缺口，
 * 且该问题在浏览器端不可见（响应一切正常，只有身份是伪造的）。</p>
 *
 * <p>因此这里直接返回<b>可以整段粘贴</b>的 Nginx server 片段 / Traefik 动态配置 YAML /
 * Envoy ext_authz 片段，并按当前租户已启用的路由逐条生成 location / router / route，
 * 使功能实现具备可部署性。</p>
 *
 * <h2>三种网关的重定向差异</h2>
 * <ul>
 *   <li><b>Nginx</b>：{@code auth_request} 只接受 2xx / 401 / 403，子请求返回 302 会被当成 500。
 *       因此配置里显式发送 {@code X-Auth-Mode: subrequest}，NexusIAM 返回
 *       401 + {@code X-Auth-Request-Redirect}，由 nginx 用 {@code error_page 401} 完成跳转。</li>
 *   <li><b>Traefik</b>：{@code forwardAuth} 会把授权服务的非 2xx 响应原样返回给客户端，
 *       302 可以被浏览器跟随；但它<b>没有</b>给授权请求追加自定义头的开关，
 *       所以配置里用 {@code ?redirect=1} 查询参数显式开启「未登录时直接 302 到登录页」。</li>
 *   <li><b>Envoy</b>：{@code ext_authz} 会把 3xx 当成拒绝，所以同样用
 *       {@code X-Auth-Mode: subrequest} 保持 401，跳转交给 Envoy 的 local_reply 或前端。</li>
 * </ul>
 *
 * <p>本端点只生成配置文本，不会向任何 {@code upstream_url} 发起请求——
 * NexusIAM 不做真正的反向代理转发，那是网关的职责。</p>
 */
@Component
public class ForwardAuthDeployHints {

    public static final String MODE_NGINX = "nginx";
    public static final String MODE_TRAEFIK = "traefik";
    public static final String MODE_ENVOY = "envoy";
    public static final List<String> SUPPORTED_MODES = List.of(MODE_NGINX, MODE_TRAEFIK, MODE_ENVOY);

    /** 上游应用可以采信的身份断言头，网关必须剥离客户端伪造的同名入站头 */
    public static final List<String> ASSERTION_HEADERS = List.of(
            ForwardAuthRequestParser.H_REQ_USER,
            ForwardAuthRequestParser.H_REQ_EMAIL,
            ForwardAuthRequestParser.H_REQ_PREFERRED_USERNAME,
            ForwardAuthRequestParser.H_REQ_GROUPS,
            ForwardAuthRequestParser.H_REQ_UID);

    /** 单次最多为多少条路由生成片段，避免租户路由极多时响应体失控 */
    private static final int MAX_SNIPPET_ROUTES = 50;

    /**
     * @param rawMode           nginx / traefik / envoy，大小写不敏感；为空返回三种模式的通用说明
     * @param request           当前请求，用于在未配置基地址时推断 IAM 对外地址
     * @param routes            当前租户启用中的路由
     * @param configuredBaseUrl {@code nexusiam.forward-auth.public-base-url}，可能为空
     */
    public Map<String, Object> hints(String rawMode, HttpServletRequest request,
                                     List<ProxyRouteEntity> routes, String configuredBaseUrl) {
        String mode = rawMode == null ? "" : rawMode.trim().toLowerCase(Locale.ROOT);
        String iamBase = resolveIamBase(request, configuredBaseUrl);
        List<ProxyRouteEntity> all = routes == null ? List.of() : routes;
        List<ProxyRouteEntity> limited = all.stream().limit(MAX_SNIPPET_ROUTES).toList();

        Map<String, Object> result = new LinkedHashMap<>();
        result.put("mode", mode.isEmpty() ? null : mode);
        result.put("supportedModes", SUPPORTED_MODES);
        result.put("iamBaseUrl", iamBase);
        result.put("verifyEndpoint", iamBase + "/forward-auth/verify");
        result.put("oauth2AuthEndpoint", iamBase + "/forward-auth/oauth2/auth");
        result.put("loginRedirectContract", "/login?redirect=<URLEncoder.encode(原始完整 URL, UTF-8)>");
        result.put("assertionHeaders", ASSERTION_HEADERS);
        result.put("securityWarnings", securityWarnings());
        result.put("routeCount", all.size());
        if (limited.size() < all.size()) {
            result.put("snippetRouteLimit", MAX_SNIPPET_ROUTES);
        }

        List<Map<String, String>> snippets = new ArrayList<>();
        List<String> notes = new ArrayList<>();
        if (MODE_NGINX.equals(mode)) {
            snippets.add(snippet("nginx-auth-endpoint.conf", nginxAuthEndpoint(iamBase)));
            snippets.add(snippet("nginx-routes.conf", nginxRoutes(limited)));
            notes.addAll(nginxNotes());
        } else if (MODE_TRAEFIK.equals(mode)) {
            snippets.add(snippet("traefik-nexusiam.yml", traefikConfig(iamBase, limited)));
            notes.addAll(traefikNotes());
        } else if (MODE_ENVOY.equals(mode)) {
            snippets.add(snippet("envoy-ext-authz.yaml", envoyConfig(iamBase, limited)));
            notes.addAll(envoyNotes());
        } else {
            notes.add("未指定 mode 或 mode 不识别；用 ?mode=nginx|traefik|envoy 取可直接粘贴的配置片段。");
            notes.add("三种网关的共同要求：① 把被代理的原始 URL 通过 X-Original-URI / X-Forwarded-Uri / "
                    + "X-Original-URL / X-Envoy-Original-Path 之一传过来；"
                    + "② 显式声明子请求模式（Nginx、Envoy 用 X-Auth-Mode: subrequest，"
                    + "Traefik 因为不支持追加请求头，改用 ?redirect=1 让它直接返回 302）；"
                    + "③ 剥离客户端伪造的 " + String.join(", ", ASSERTION_HEADERS) + "；"
                    + "④ 只把 NexusIAM 响应里的这些头透传给上游。");
        }
        if (limited.isEmpty() && !mode.isEmpty()) {
            notes.add("当前租户没有启用中的反向代理路由，生成的片段只包含公共部分；"
                    + "请先在 /api/v1/proxy-routes 创建路由，再回来取完整片段。");
        }
        result.put("snippets", snippets);
        result.put("notes", notes);
        return result;
    }

    private static Map<String, String> snippet(String name, String content) {
        Map<String, String> item = new LinkedHashMap<>(4);
        item.put("name", name);
        item.put("content", content);
        return item;
    }

    private static List<String> securityWarnings() {
        return List.of(
                "注入的 " + String.join(", ", ASSERTION_HEADERS)
                        + " 是可信身份断言，上游应用会直接采信。网关必须剥离客户端伪造的同名入站头，"
                        + "否则任何人都能自带 X-Auth-Request-User: admin 冒充管理员，而且浏览器侧看不出任何异常。",
                "Nginx auth_request / Envoy ext_authz 的子请求返回 3xx 会被当成错误（Nginx 表现为 500），"
                        + "所以这两种网关必须发送 X-Auth-Mode: subrequest，让 NexusIAM 一律返回 401 + "
                        + "X-Auth-Request-Redirect，再由网关自己完成跳转。",
                "Traefik forwardAuth 不支持给授权请求追加自定义头，请改用 "
                        + "/forward-auth/verify?redirect=1，由 NexusIAM 直接返回 302。",
                "IAM 不可达时必须 fail-closed（Envoy 配 failure_mode_allow: false，Nginx 不要写降级分支），"
                        + "否则身份源宕机等于全站匿名放行。",
                "不要把 NexusIAM 自己的控制台与登录页也放到同一条 forward-auth 规则后面，"
                        + "否则未登录用户会被 403 挡在登录页之外，形成死锁。",
                "无会话时 NexusIAM 只能按 host 在全租户范围内找唯一命中的路由，命中多条会直接拒绝。"
                        + "多租户共用一个网关时，务必为每条路由声明 match_host。",
                "跨域部署（控制台与被代理应用不同域）必须配置 nexusiam.forward-auth.public-base-url，"
                        + "否则登录跳转会是相对路径 /login，浏览器会跳到被保护应用自己的 /login 上。");
    }

    /** IAM 对外基地址：优先用配置值，其次从当前请求推断（deploy-hints 由管理端直接调用，非子请求）。 */
    private static String resolveIamBase(HttpServletRequest request, String configuredBaseUrl) {
        if (configuredBaseUrl != null && !configuredBaseUrl.isBlank()) {
            String base = configuredBaseUrl.trim();
            while (base.endsWith("/")) {
                base = base.substring(0, base.length() - 1);
            }
            return base;
        }
        String scheme = firstNonBlank(request.getHeader("X-Forwarded-Proto"), request.getScheme(), "https");
        String host = firstNonBlank(request.getHeader("X-Forwarded-Host"), request.getHeader("Host"),
                request.getServerName(), "localhost");
        int comma = host.indexOf(',');
        if (comma >= 0) {
            host = host.substring(0, comma);
        }
        String authority = host.trim();
        int port = request.getServerPort();
        boolean defaultPort = ("https".equalsIgnoreCase(scheme) && port == 443)
                || ("http".equalsIgnoreCase(scheme) && port == 80) || port <= 0;
        if (!defaultPort && !authority.contains(":")) {
            authority = authority + ":" + port;
        }
        return scheme.trim().toLowerCase(Locale.ROOT) + "://" + authority;
    }

    private static String firstNonBlank(String... values) {
        for (String value : values) {
            if (value != null && !value.isBlank()) {
                return value;
            }
        }
        return null;
    }

    // ============================== Nginx ==============================

    private static String nginxAuthEndpoint(String iamBase) {
        StringBuilder sb = new StringBuilder();
        sb.append("# =====================================================================\n");
        sb.append("# NexusIAM Forward Auth —— 认证子请求端点（放进被保护站点的 server 块）\n");
        sb.append("# internal 保证外部无法直接访问该 location，只能被 auth_request 内部调用\n");
        sb.append("# =====================================================================\n");
        sb.append("location = /_nexusiam_auth {\n");
        sb.append("    internal;\n");
        sb.append("    proxy_pass ").append(iamBase).append("/forward-auth/verify;\n");
        sb.append("    proxy_http_version 1.1;\n");
        sb.append("    proxy_pass_request_body off;\n");
        sb.append("    proxy_set_header Content-Length \"\";\n\n");
        sb.append("    # 把被代理的原始 URL 交给 NexusIAM（多给几个头，兼容不同网关与版本）\n");
        sb.append("    proxy_set_header X-Original-URI      $request_uri;\n");
        sb.append("    proxy_set_header X-Original-URL      $scheme://$host$request_uri;\n");
        sb.append("    proxy_set_header X-Forwarded-Uri     $request_uri;\n");
        sb.append("    proxy_set_header X-Forwarded-Host    $host;\n");
        sb.append("    proxy_set_header X-Forwarded-Proto   $scheme;\n");
        sb.append("    proxy_set_header X-Forwarded-Method  $request_method;\n");
        sb.append("    proxy_set_header Cookie              $http_cookie;\n\n");
        sb.append("    # 关键：显式声明这是子请求。auth_request 子请求返回 3xx 会被 nginx 当成 500，\n");
        sb.append("    # NexusIAM 看到这个头后一律返回 401 + X-Auth-Request-Redirect，绝不返回 302。\n");
        sb.append("    proxy_set_header X-Auth-Mode         subrequest;\n\n");
        sb.append("    # 防御性清理：绝不让客户端自带的身份断言头进入 IAM\n");
        for (String header : ASSERTION_HEADERS) {
            sb.append("    proxy_set_header ").append(pad(header, 32)).append(" \"\";\n");
        }
        sb.append("}\n\n");
        sb.append("# 401 -> 登录页。跳转由 nginx 完成，地址取自 NexusIAM 的 X-Auth-Request-Redirect，\n");
        sb.append("# 该地址已经是固定契约 /login?redirect=<URLEncode(原始完整 URL)> 的形式。\n");
        sb.append("location @nexusiam_login {\n");
        sb.append("    if ($nxi_redirect = \"\") {\n");
        sb.append("        return 302 ").append(iamBase).append("/login;\n");
        sb.append("    }\n");
        sb.append("    return 302 $nxi_redirect;\n");
        sb.append("}\n");
        return sb.toString();
    }

    private static String nginxRoutes(List<ProxyRouteEntity> routes) {
        StringBuilder sb = new StringBuilder();
        sb.append("# =====================================================================\n");
        sb.append("# NexusIAM Forward Auth —— 受保护路由（每条路由一个 location），共 ")
                .append(routes.size()).append(" 条\n");
        sb.append("# =====================================================================\n\n");
        for (ProxyRouteEntity route : routes) {
            sb.append("# ---- 路由「").append(route.getName()).append("」 id=").append(route.getId())
                    .append(" mode=").append(route.getMode()).append(" ----\n");
            String host = route.getMatchHost();
            if (host != null && !host.isBlank()) {
                sb.append("# 该路由只对 host ").append(host)
                        .append(" 生效，请把下面的 location 放进对应的 server_name 块\n");
            }
            String prefix = ProxyRouteService.trimTrailingSlash(
                    route.getMatchPathPrefix() == null ? "" : route.getMatchPathPrefix().trim());
            boolean rootPrefix = prefix.isEmpty() || "/".equals(prefix);
            String escaped = escapeRegex(prefix);

            if (rootPrefix) {
                sb.append("location / {\n");
            } else {
                sb.append("# 正则 location 与 IAM 侧的前缀匹配语义严格一致：\n");
                sb.append("#   命中 ").append(prefix).append(" 本身与 ").append(prefix).append("/... ；\n");
                sb.append("#   不命中 ").append(prefix).append("xxx 这类同前缀的兄弟路径。\n");
                sb.append("location ~ ^").append(escaped).append("(/.*)?$ {\n");
            }
            sb.append("    auth_request /_nexusiam_auth;\n");
            sb.append("    auth_request_set $nxi_user     $upstream_http_x_auth_request_user;\n");
            sb.append("    auth_request_set $nxi_email    $upstream_http_x_auth_request_email;\n");
            sb.append("    auth_request_set $nxi_pref     $upstream_http_x_auth_request_preferred_username;\n");
            sb.append("    auth_request_set $nxi_groups   $upstream_http_x_auth_request_groups;\n");
            sb.append("    auth_request_set $nxi_uid      $upstream_http_x_auth_request_uid;\n");
            sb.append("    auth_request_set $nxi_redirect $upstream_http_x_auth_request_redirect;\n");
            sb.append("    error_page 401 = @nexusiam_login;\n\n");
            sb.append("    # 关键安全项：proxy_set_header 会覆盖客户端发来的同名头，\n");
            sb.append("    # 因此这几行同时完成「剥离伪造入站头」和「注入可信断言」两件事；\n");
            sb.append("    # 变量为空时 nginx 不发送该头，上游不会收到空值断言。\n");
            if (route.isPassUserHeaders()) {
                sb.append("    proxy_set_header X-Auth-Request-User               $nxi_user;\n");
                sb.append("    proxy_set_header X-Auth-Request-Email              $nxi_email;\n");
                sb.append("    proxy_set_header X-Auth-Request-Preferred-Username $nxi_pref;\n");
                sb.append("    proxy_set_header X-Auth-Request-Groups             $nxi_groups;\n");
                sb.append("    proxy_set_header X-Auth-Request-Uid                $nxi_uid;\n");
            } else {
                sb.append("    # 该路由 pass_user_headers=0：不注入用户头，但仍必须清空客户端伪造值\n");
                for (String header : ASSERTION_HEADERS) {
                    sb.append("    proxy_set_header ").append(pad(header, 32)).append(" \"\";\n");
                }
            }
            Map<String, String> mappings = ProxyRouteService.safeMappings(route);
            if (!mappings.isEmpty()) {
                sb.append("\n    # header_mappings 自定义头：先在 /_nexusiam_auth 所在 server 块补\n");
                sb.append("    #   auth_request_set $nxi_custom_N $upstream_http_<小写头名>;\n");
                sb.append("    # 再在这里 proxy_set_header <头名> $nxi_custom_N;。涉及：\n");
                mappings.forEach((name, field) -> sb.append("    #   ").append(name)
                        .append("  <-  UserPrincipal.").append(field).append('\n'));
            }
            sb.append("\n    proxy_set_header Host              $host;\n");
            sb.append("    proxy_set_header X-Real-IP         $remote_addr;\n");
            sb.append("    proxy_set_header X-Forwarded-For   $proxy_add_x_forwarded_for;\n");
            sb.append("    proxy_set_header X-Forwarded-Proto $scheme;\n");
            if (route.isStripPath() && !rootPrefix) {
                // 两条规则分别覆盖「恰好等于前缀」和「前缀下还有子路径」，
                // 少任何一条都会让 /admin 或 /admin/x 之一拿到错误的上游 URI
                sb.append("\n    # strip_path=1：转发前剥掉前缀 ").append(prefix).append('\n');
                sb.append("    rewrite ^").append(escaped).append("/?$ / break;\n");
                sb.append("    rewrite ^").append(escaped).append("(/.*)$ $1 break;\n");
            }
            sb.append('\n');

            String target = nginxUpstreamTarget(route);
            if (target == null) {
                sb.append("    # 该路由的 upstream_url 未配置或无法解析，下面是占位地址，替换后才能生效。\n");
                sb.append("    #   当前 upstream_url: ")
                        .append(commentSafe(route.getUpstreamUrl() == null
                                ? "(未配置)" : route.getUpstreamUrl())).append('\n');
                target = "http://127.0.0.1:8080";
            }
            String droppedPath = nginxUpstreamPath(route);
            if (droppedPath != null) {
                sb.append("    # 注意：nginx 不允许在正则 location 里给 proxy_pass 带 URI 部分，\n");
                sb.append("    # 所以 upstream_url 的路径 ").append(commentSafe(droppedPath))
                        .append(" 没有出现在下面这行里。需要保留它时二选一：\n");
                if (!rootPrefix) {
                    sb.append("    #   ① 在本行之前加 rewrite ^").append(escaped).append("(/.*)?$ ")
                            .append(commentSafe(droppedPath)).append("$1 break;\n");
                    sb.append("    #   ② 把本条拆成两个前缀 location：location = ")
                            .append(prefix).append(" 与 location ").append(prefix).append("/\n");
                } else {
                    sb.append("    #   把本条拆成两个前缀 location，proxy_pass 里就可以带 URI 部分了\n");
                }
            }
            sb.append("    proxy_pass ").append(target).append(";\n}\n\n");
        }
        return sb.toString();
    }

    /**
     * 返回可直接写进 {@code proxy_pass} 的 {@code scheme://authority}（不含路径）。
     * {@code upstream_url} 为空或无法解析时返回 null，由调用方输出占位地址与说明——
     * 静默换成一个错误的后端比留一个显眼的占位更危险。
     */
    private static String nginxUpstreamTarget(ProxyRouteEntity route) {
        String upstream = route.getUpstreamUrl();
        if (upstream == null || upstream.isBlank()) {
            return null;
        }
        try {
            URI uri = new URI(upstream.trim());
            String host = uri.getHost();
            if (host == null || host.isBlank()) {
                return null;
            }
            StringBuilder sb = new StringBuilder();
            sb.append(uri.getScheme() == null || uri.getScheme().isBlank()
                    ? "http" : uri.getScheme().toLowerCase(Locale.ROOT)).append("://").append(host);
            if (uri.getPort() > 0) {
                sb.append(':').append(uri.getPort());
            }
            return sb.toString();
        } catch (URISyntaxException e) {
            return null;
        }
    }

    /** {@code upstream_url} 里被丢掉的路径部分（正则 location 的 proxy_pass 不能带 URI）；无路径时返回 null。 */
    private static String nginxUpstreamPath(ProxyRouteEntity route) {
        String upstream = route.getUpstreamUrl();
        if (upstream == null || upstream.isBlank()) {
            return null;
        }
        try {
            String path = new URI(upstream.trim()).getPath();
            return path == null || path.isBlank() || "/".equals(path) ? null : path;
        } catch (URISyntaxException e) {
            return null;
        }
    }

    /** 保证用户可控文本写入 nginx 注释行时不换行、也不超出片段长度上限。 */
    private static String commentSafe(String value) {
        if (value == null) {
            return "";
        }
        String single = value.replaceAll("[\\r\\n\\t]", " ");
        return single.length() > 200 ? single.substring(0, 200) + "..." : single;
    }

    /**
     * YAML 单引号标量。
     *
     * <p>RFC 7230 的 tchar 允许 {@code * & ! % | > #} 等字符出现在头名里，
     * 而这些字符在 YAML 无引号标量的开头分别表示别名、锚点、标签、块标量与注释，
     * 会让整份配置解析失败。单引号标量不做任何转义处理，唯一需要处理的是内部的
     * 单引号——按 YAML 规则写成两个即可。</p>
     */
    private static String yamlSingleQuoted(String value) {
        return "'" + (value == null ? "" : value.replace("'", "''")) + "'";
    }

    private static String pad(String value, int width) {
        StringBuilder sb = new StringBuilder(value);
        while (sb.length() < width) {
            sb.append(' ');
        }
        return sb.toString();
    }

    private static String escapeRegex(String prefix) {
        StringBuilder sb = new StringBuilder(prefix.length() + 8);
        for (int i = 0; i < prefix.length(); i++) {
            char c = prefix.charAt(i);
            if (".^$*+?()[]{}|".indexOf(c) >= 0) {
                sb.append('\\');
            }
            sb.append(c);
        }
        return sb.toString();
    }

    private static List<String> nginxNotes() {
        return List.of(
                "auth_request 模块需要 nginx 带 --with-http_auth_request_module（官方发行包默认带）。",
                "auth_request 子请求只发 GET 且不带请求体，NexusIAM 只读会话 Cookie 做判定，不受影响。",
                "每条受保护路由都生成为正则 location（~ ^前缀(/.*)?$）而不是裸前缀 location："
                        + "裸 location /admin/ 覆盖不到恰好等于 /admin 的那一次请求，而 IAM 侧覆盖得到；"
                        + "裸 location /admin 又会连带覆盖 /administrator，IAM 侧不覆盖。"
                        + "正则形式与 IAM 的前缀匹配语义严格等价。",
                "正则 location 里 proxy_pass 不允许带 URI 部分，所以只输出 upstream_url 的 scheme://authority。"
                        + "若配置的 upstream_url 带了路径，片段里会有一行注释说明如何用 rewrite 保留它。",
                "nginx 按文件顺序匹配正则 location，且正则 location 的优先级高于普通前缀 location"
                        + "（除非前缀 location 用了 ^~）。自己追加 location 时注意顺序。",
                "error_page 401 = @nexusiam_login; 必须写在带 auth_request 的 location 里，"
                        + "这样 $nxi_redirect 才是被 auth_request_set 声明过的已知变量，nginx 启动不会报 unknown variable。",
                "IAM 不可达时 auth_request 得到 502/504，默认就是拒绝访问（fail-closed），不要额外配降级分支。",
                "proxy_pass 的目标来自路由的 upstream_url，只是转发目标；NexusIAM 自己不会向它发起任何请求。",
                "如果 IAM 与被保护应用不在同一个 nginx 上，把 proxy_pass 的地址换成 "
                        + "nexusiam.forward-auth.public-base-url 配置的对外地址。");
    }

    // ============================== Traefik ==============================

    private static String traefikConfig(String iamBase, List<ProxyRouteEntity> routes) {
        StringBuilder middlewares = new StringBuilder();
        StringBuilder services = new StringBuilder();
        StringBuilder routers = new StringBuilder();

        // ---- middlewares ----
        middlewares.append("  middlewares:\n");
        middlewares.append("    # 1) 先剥离客户端伪造的身份断言头（必须排在 forwardAuth 之前）\n");
        middlewares.append("    nxi-strip-assertion-headers:\n      headers:\n        customRequestHeaders:\n");
        for (String header : ASSERTION_HEADERS) {
            middlewares.append("          ").append(header).append(": \"\"\n");
        }
        middlewares.append('\n');
        middlewares.append("    # 2) 认证中间件。Traefik 会自动带上 X-Forwarded-Uri / -Host / -Proto / -Method / -For。\n");
        middlewares.append("    #    ?redirect=1 让 NexusIAM 在未登录时直接返回 302 到登录页——\n");
        middlewares.append("    #    Traefik 会把授权服务的非 2xx 响应原样返回客户端，浏览器能跟随该 302。\n");
        middlewares.append("    #    不要给 Nginx / Envoy 用这个参数，它们的子请求会把 3xx 当成错误。\n");
        middlewares.append("    nxi-forward-auth:\n      forwardAuth:\n");
        middlewares.append("        address: \"").append(iamBase).append("/forward-auth/verify?redirect=1\"\n");
        middlewares.append("        trustForwardHeader: true\n");
        middlewares.append("        # Cookie 必须在名单里，否则 NexusIAM 看不到会话，永远返回 401\n");
        middlewares.append("        authRequestHeaders:\n");
        middlewares.append("          - \"Cookie\"\n          - \"Accept\"\n");
        middlewares.append("          - \"X-Forwarded-Host\"\n          - \"X-Forwarded-Proto\"\n");
        middlewares.append("          - \"X-Forwarded-Uri\"\n          - \"X-Forwarded-Method\"\n");
        middlewares.append("        # 白名单：只有列在这里的响应头会被 Traefik 复制给上游服务。\n");
        middlewares.append("        # 路由的 header_mappings 自定义头名已一并列出（漏一个上游就收不到那个头）。\n");
        middlewares.append("        authResponseHeaders:\n");
        Set<String> responseHeaders = new LinkedHashSet<>(ASSERTION_HEADERS);
        for (ProxyRouteEntity route : routes) {
            responseHeaders.addAll(ProxyRouteService.safeMappings(route).keySet());
        }
        for (String header : responseHeaders) {
            middlewares.append("          - \"").append(header).append("\"\n");
        }
        middlewares.append('\n');
        // ---- 每条 strip_path 路由一个 stripPrefix 中间件 ----
        for (ProxyRouteEntity route : routes) {
            if (needsStrip(route)) {
                middlewares.append("    # 3) 路由「").append(route.getName()).append("」的前缀剥离\n");
                middlewares.append("    ").append(stripMiddlewareName(route)).append(":\n");
                middlewares.append("      stripPrefix:\n        prefixes:\n          - \"")
                        .append(normalizedPrefix(route)).append("\"\n");
            }
        }

        // ---- services ----
        services.append("  services:\n");
        services.append("    nexusiam:\n      loadBalancer:\n        servers:\n");
        services.append("          - url: \"").append(iamBase).append("\"\n");
        for (ProxyRouteEntity route : routes) {
            String upstream = route.getUpstreamUrl();
            services.append("    # 路由「").append(route.getName()).append("」的上游\n");
            services.append("    ").append(serviceName(route)).append(":\n");
            services.append("      loadBalancer:\n        servers:\n");
            services.append("          - url: \"")
                    .append(upstream == null || upstream.isBlank() ? "http://127.0.0.1:8080" : upstream.trim())
                    .append("\"\n");
            if (upstream == null || upstream.isBlank()) {
                services.append("        # 请替换为真实后端地址：路由「").append(route.getName())
                        .append("」未配置 upstream_url\n");
            }
        }

        // ---- routers ----
        routers.append("  routers:\n");
        if (routes.isEmpty()) {
            routers.append("    # 当前租户没有启用中的路由，请先在 /api/v1/proxy-routes 创建路由，\n");
            routers.append("    # 再获取完整片段。以下为可直接使用的样例：\n");
        }
        for (ProxyRouteEntity route : routes) {
            routers.append("    # ---- 路由「").append(route.getName()).append("」 ----\n");
            routers.append("    ").append(routerName(route)).append(":\n");
            // rule 用 YAML 单引号：HostRegexp 里的 \. 在双引号标量里是非法转义，会让整份配置解析失败。
            // 单引号标量不做任何转义处理；前缀与主机名在入库时已禁止出现单引号，不会破坏定界。
            routers.append("      # Traefik v2 用户请把 HostRegexp(`...`) 改写成 v2 的 {name:pattern} 语法\n");
            routers.append("      rule: '").append(traefikRule(route)).append("'\n");
            routers.append("      service: ").append(serviceName(route)).append('\n');
            routers.append("      middlewares:\n");
            routers.append("        - nxi-strip-assertion-headers   # 顺序即执行顺序，必须在 forwardAuth 之前\n");
            routers.append("        - nxi-forward-auth\n");
            if (needsStrip(route)) {
                routers.append("        - ").append(stripMiddlewareName(route)).append('\n');
            }
            routers.append("      entryPoints:\n        - websecure\n\n");
        }

        // YAML 同一层不允许出现两个同名键，所以三个块各自只输出一次，
        // 顺序 middlewares -> services -> routers 不影响 Traefik 的解析
        return "# =====================================================================\n"
                + "# NexusIAM Forward Auth —— Traefik v2/v3 动态配置\n"
                + "# =====================================================================\n"
                + "http:\n"
                + middlewares
                + "\n"
                + services
                + "\n"
                + routers;
    }

    private static String routerName(ProxyRouteEntity route) {
        return "nxi-" + sanitizeName(route.getName()) + "-" + route.getId();
    }

    private static String serviceName(ProxyRouteEntity route) {
        return "svc-" + sanitizeName(route.getName()) + "-" + route.getId();
    }

    private static String stripMiddlewareName(ProxyRouteEntity route) {
        return "nxi-strip-" + sanitizeName(route.getName()) + "-" + route.getId();
    }

    /** Traefik stripPrefix 用的前缀，与 nginx / envoy 片段同一套算法（去掉尾斜杠）。 */
    private static String normalizedPrefix(ProxyRouteEntity route) {
        return ProxyRouteService.trimTrailingSlash(
                route.getMatchPathPrefix() == null ? "" : route.getMatchPathPrefix().trim());
    }

    /**
     * 这条路由需不需要一个 stripPrefix 中间件。
     *
     * <p>根前缀不算：{@code stripPrefix: ["/"]} 会把整条请求路径剥空，上游收到的是空串。
     * nginx 与 envoy 片段同样跳过了这种情况（那里的 {@code !rootPrefix} 判断）。</p>
     */
    private static boolean needsStrip(ProxyRouteEntity route) {
        if (!route.isStripPath()) {
            return false;
        }
        String prefix = normalizedPrefix(route);
        return !prefix.isEmpty() && !"/".equals(prefix);
    }

    private static String traefikRule(ProxyRouteEntity route) {
        String host = route.getMatchHost();
        boolean hasHost = host != null && !host.isBlank();
        StringBuilder rule = new StringBuilder();
        if (hasHost) {
            if (host.trim().startsWith("*.")) {
                // Traefik 的 Host() 不支持通配符，用 HostRegexp 表达。
                // 必须带结尾锚点 $：Traefik v3 的 HostRegexp 是 Go RE2 的非锚定匹配，
                // 少了 $ 就会把 evil.example.com.attacker.net 也算成 *.example.com。
                rule.append("HostRegexp(`^.+")
                        .append(host.trim().substring(1).replace(".", "\\."))
                        .append("$`)");
            } else {
                rule.append("Host(`").append(host.trim()).append("`)");
            }
        }
        String prefix = ProxyRouteService.trimTrailingSlash(
                route.getMatchPathPrefix() == null ? "" : route.getMatchPathPrefix().trim());
        if (prefix.isEmpty() || "/".equals(prefix)) {
            if (hasHost) {
                rule.append(" && ");
            }
            return rule.append("PathPrefix(`/`)").toString();
        }
        // Traefik 的 PathPrefix 是纯 strings.HasPrefix，PathPrefix(`/admin`) 会连带命中
        // /administrator，而 IAM 侧不会。这里显式补上「恰好等于前缀」的 Path()，
        // 并把前缀加上尾斜杠，使网关与 IAM 的匹配集合完全一致。
        // Traefik 里 && 的优先级高于 ||，所以有 Host 项时必须加括号，否则匹配语义会改变。
        String pathMatch = "PathPrefix(`" + prefix + "/`) || Path(`" + prefix + "`)";
        if (hasHost) {
            rule.append(" && (").append(pathMatch).append(')');
        } else {
            rule.append(pathMatch);
        }
        return rule.toString();
    }

    private static String sanitizeName(String name) {
        if (name == null) {
            return "route";
        }
        StringBuilder sb = new StringBuilder(name.length());
        for (int i = 0; i < name.length(); i++) {
            char c = name.charAt(i);
            sb.append(Character.isLetterOrDigit(c) ? Character.toLowerCase(c) : '-');
        }
        String result = sb.toString().replaceAll("-{2,}", "-");
        return result.isEmpty() ? "route" : result;
    }

    private static List<String> traefikNotes() {
        return List.of(
                "middlewares 列表顺序即执行顺序：nxi-strip-assertion-headers 必须排在 nxi-forward-auth 之前。",
                "authResponseHeaders 为白名单，仅列出的响应头会复制给上游。"
                        + "生成的片段已包含 5 个标准断言头与各路由 header_mappings 中的自定义头名。"
                        + "新增自定义头须同步补入该名单，否则上游无法收到。",
                "trustForwardHeader: true 表示 Traefik 采信上游传入的 X-Forwarded-*。"
                        + "Traefik 直接暴露于公网时须置为 false，否则 host 可被伪造并影响路由匹配。",
                "forwardAuth 地址上的 ?redirect=1 是给 Traefik 专用的：Traefik 会把授权服务的 302 "
                        + "原样返回客户端。Nginx / Envoy 的子请求会把 3xx 当成错误，不要用这个参数。",
                "entryPoints 名称要与 Traefik 静态配置里的一致，样例用的是 websecure。",
                "每条路由都生成了独立的 service，请确认 upstream_url 已填写；未填写时占位为 "
                        + "http://127.0.0.1:8080，必须替换后才能生效。");
    }

    // ============================== Envoy ==============================

    private static String envoyConfig(String iamBase, List<ProxyRouteEntity> routes) {
        StringBuilder sb = new StringBuilder();
        sb.append("# =====================================================================\n");
        sb.append("# NexusIAM Forward Auth —— Envoy ext_authz（HTTP 模式）\n");
        sb.append("# =====================================================================\n");
        sb.append("static_resources:\n  clusters:\n");
        sb.append("    - name: nexusiam\n      connect_timeout: 1s\n");
        sb.append("      type: STRICT_DNS\n      lb_policy: ROUND_ROBIN\n");
        sb.append("      load_assignment:\n        cluster_name: nexusiam\n        endpoints:\n");
        sb.append("          - lb_endpoints:\n              - endpoint:\n                  address:\n");
        sb.append("                    socket_address:\n                      address: ").append(hostOf(iamBase))
                .append("\n                      port_value: ").append(portOf(iamBase)).append('\n');
        sb.append("\n# --- 放进 http_connection_manager.http_filters，必须排在 router 之前 ---\n");
        sb.append("http_filters:\n");
        sb.append("  - name: envoy.filters.http.ext_authz\n    typed_config:\n");
        sb.append("      \"@type\": type.googleapis.com/envoy.extensions.filters.http.ext_authz.v3.ExtAuthz\n");
        sb.append("      http_service:\n        server_uri:\n");
        sb.append("          uri: \"").append(iamBase).append("\"\n");
        sb.append("          cluster: nexusiam\n          timeout: 1s\n");
        sb.append("        # 检查请求的 path = path_prefix + 原始 :path。\n");
        sb.append("        # Envoy 不会把 :path 伪头单独传给外部授权服务，\n");
        sb.append("        # NexusIAM 会按 path_prefix 语义剥掉前缀还原出被代理的原始路径。\n");
        sb.append("        path_prefix: \"/forward-auth/verify\"\n");
        sb.append("        authorization_request:\n          allowed_headers:\n            patterns:\n");
        sb.append("              - exact: cookie\n              - exact: accept\n");
        sb.append("              - exact: x-forwarded-proto\n              - exact: x-forwarded-host\n");
        sb.append("              - exact: x-forwarded-uri\n              - exact: x-original-url\n");
        sb.append("              - exact: x-envoy-original-path\n");
        sb.append("          headers_to_add:\n");
        sb.append("            # 关键：ext_authz 会把 3xx 当成拒绝，显式声明子请求模式，\n");
        sb.append("            # NexusIAM 于是永远返回 401 + X-Auth-Request-Redirect，不返回 302。\n");
        sb.append("            - key: X-Auth-Mode\n              value: subrequest\n");
        sb.append("        authorization_response:\n");
        sb.append("          # allowed_upstream_headers 是白名单：没列进来的响应头 Envoy 不会转发给上游。\n");
        sb.append("          allowed_upstream_headers:\n            patterns:\n");
        sb.append("              - prefix: x-auth-request-\n");
        Set<String> customHeaders = new LinkedHashSet<>();
        for (ProxyRouteEntity route : routes) {
            ProxyRouteService.safeMappings(route).keySet()
                    .forEach(name -> customHeaders.add(name.toLowerCase(Locale.ROOT)));
        }
        customHeaders.removeAll(ASSERTION_HEADERS.stream()
                .map(name -> name.toLowerCase(Locale.ROOT)).toList());
        if (!customHeaders.isEmpty()) {
            sb.append("              # 各路由 header_mappings 声明的自定义断言头（漏一个上游就收不到）\n");
            for (String name : customHeaders) {
                sb.append("              - exact: ").append(yamlSingleQuoted(name)).append('\n');
            }
        }
        sb.append("          # allowed_client_headers 决定拒绝响应回给浏览器的头，\n");
        sb.append("          # 刻意只放 x-auth-request- 前缀：自定义身份断言不应该回显给客户端。\n");
        sb.append("          allowed_client_headers:\n            patterns:\n");
        sb.append("              - prefix: x-auth-request-\n");
        sb.append("      # 关键：IAM 不可达时拒绝，绝不能放行\n");
        sb.append("      failure_mode_allow: false\n");
        sb.append("      status_on_error:\n        code: 403\n");
        sb.append("\n# --- 每条受保护 route 上剥离客户端伪造的入站断言头 ---\n");
        sb.append("route_config:\n  virtual_hosts:\n");
        if (routes.isEmpty()) {
            sb.append("    # 当前租户没有启用中的路由，请按下面的样例补 route\n");
        }
        for (ProxyRouteEntity route : routes) {
            String host = route.getMatchHost();
            String vhost = host == null || host.isBlank() ? "*" : host;
            sb.append("    # ---- 路由「").append(route.getName()).append("」 ----\n");
            sb.append("    - name: nxi-").append(sanitizeName(route.getName())).append('-')
                    .append(route.getId()).append("\n      domains:\n        - \"").append(vhost).append("\"\n");
            if (vhost.equals("*")) {
                sb.append("        # match_host 为空 = 匹配任意 host；多租户共用网关时强烈建议声明具体域名\n");
            }
            String prefix = ProxyRouteService.trimTrailingSlash(
                    route.getMatchPathPrefix() == null ? "" : route.getMatchPathPrefix().trim());
            boolean rootPrefix = prefix.isEmpty() || "/".equals(prefix);
            String escaped = escapeRegex(prefix);
            sb.append("      routes:\n        - match:\n");
            if (rootPrefix) {
                sb.append("            prefix: \"/\"\n");
            } else {
                // Envoy 的 prefix 是纯字符串前缀，"/admin" 会连带命中 /administrator，
                // 而 IAM 侧不会。用锚定的 safe_regex 让两边的匹配集合完全一致。
                // 正则里的反斜杠在 YAML 双引号标量中是非法转义，所以一律用单引号标量。
                sb.append("            # 与 IAM 的前缀匹配严格等价：命中 ").append(prefix)
                        .append(" 本身与 ").append(prefix).append("/...，不命中 ")
                        .append(prefix).append("xxx\n");
                sb.append("            safe_regex:\n              regex: '^")
                        .append(escaped).append("(/.*)?$'\n");
            }
            sb.append("          request_headers_to_remove:\n");
            for (String header : ASSERTION_HEADERS) {
                sb.append("            - ").append(header.toLowerCase(Locale.ROOT)).append('\n');
            }
            ProxyRouteService.safeMappings(route).keySet().forEach(name ->
                    sb.append("            - ").append(yamlSingleQuoted(name.toLowerCase(Locale.ROOT)))
                            .append('\n'));
            sb.append("          route:\n            cluster: ")
                    .append(sanitizeName(route.getName())).append('-').append(route.getId()).append('\n');
            if (route.isStripPath() && !rootPrefix) {
                // 正则 match 匹配的是整条路径，prefix_rewrite 会把子路径一并截去，
                // 所以必须用 regex_rewrite：/admin 与 /admin/ -> /，/admin/x -> /x
                sb.append("            # strip_path=1：转发前剥掉前缀 ").append(prefix).append('\n');
                sb.append("            regex_rewrite:\n              pattern:\n                regex: '^")
                        .append(escaped).append("/?(.*)$'\n");
                sb.append("              substitution: '/\\1'\n");
            }
            String upstream = route.getUpstreamUrl();
            sb.append('\n');
            if (upstream == null || upstream.isBlank()) {
                sb.append("# 请在 clusters 里补上路由「").append(route.getName())
                        .append("」的后端 cluster ").append(sanitizeName(route.getName()))
                        .append('-').append(route.getId())
                        .append("（该路由未配置 upstream_url）\n\n");
            } else {
                sb.append("# 后端 cluster 指向 ").append(upstream.trim()).append('\n');
                sb.append("# cluster 名: ").append(sanitizeName(route.getName())).append('-')
                        .append(route.getId()).append("\n\n");
            }
        }
        return sb.toString();
    }

    private static String hostOf(String url) {
        try {
            String host = new URI(url).getHost();
            return host == null || host.isBlank() ? "127.0.0.1" : host;
        } catch (URISyntaxException e) {
            return "127.0.0.1";
        }
    }

    private static int portOf(String url) {
        try {
            URI uri = new URI(url);
            if (uri.getPort() > 0) {
                return uri.getPort();
            }
            return "https".equalsIgnoreCase(uri.getScheme()) ? 443 : 80;
        } catch (URISyntaxException e) {
            return 8080;
        }
    }

    private static List<String> envoyNotes() {
        return List.of(
                "Envoy 的 ext_authz HTTP 模式不会把 :path 伪头单独传给外部服务，"
                        + "所以这里用 path_prefix: /forward-auth/verify，"
                        + "NexusIAM 从检查请求自身的 URI 上剥掉该前缀来还原被代理的原始路径。",
                "每条 route 的 match 用的是锚定 safe_regex（^前缀(/.*)?$）而不是 prefix："
                        + "Envoy 的 prefix 是裸字符串前缀，\"/admin\" 会连带命中 /administrator，"
                        + "而 IAM 侧按路径段边界匹配。两侧须一致，否则网关转发的请求在 IAM 侧无匹配路由。",
                "strip_path 使用 regex_rewrite 而非 prefix_rewrite："
                        + "正则 match 匹配整条路径，prefix_rewrite 会一并去除子路径，上游仅收到 /。"
                        + "样例中的 ^前缀/?(.*)$ -> /\\1 同时覆盖 /admin、/admin/ 与 /admin/x。",
                "allowed_upstream_headers 为白名单，生成时已以 exact 形式纳入各路由 header_mappings 中的自定义头名。"
                        + "新增自定义头须同步补入该名单，否则上游无法收到。"
                        + "allowed_client_headers 刻意只保留 x-auth-request- 前缀，不把身份断言回显给浏览器。",
                "failure_mode_allow 必须是 false：IAM 不可达时放行等于全站匿名。",
                "request_headers_to_remove 是 Envoy 侧剥离客户端伪造身份断言头的唯一手段，必须逐条 route 配置。",
                "allowed_upstream_headers / allowed_client_headers 的前缀按小写比较，Envoy 会先把头名转小写。",
                "Envoy 不会自动把 401 变成登录跳转。要自动跳转，请在 virtual_host 上配 "
                        + "require_tls / direct_response，或用 lua 过滤器把 401 改写成 302 到 "
                        + "/forward-auth/oauth2/start?rd=<原始 URL>；也可以让前端应用捕获 401 后自行跳转。",
                "样例里的 cluster 只给出了 nexusiam 一个，业务后端 cluster 请按注释补齐。");
    }
}
