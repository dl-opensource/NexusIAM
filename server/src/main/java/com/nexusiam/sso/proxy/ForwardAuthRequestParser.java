package com.nexusiam.sso.proxy;

import jakarta.servlet.http.HttpServletRequest;

import java.util.Locale;

/**
 * 把代理子请求的头归一化成 {@link ForwardAuthRequestInfo}。
 *
 * <p>不同网关发来的头不一样，按下列优先级还原被代理的原始 URL：</p>
 * <ol>
 *   <li>Nginx {@code auth_request}：{@code X-Original-URI}（配合 {@code X-Forwarded-Host} /
 *       {@code X-Forwarded-Proto} / {@code Host}）</li>
 *   <li>Traefik {@code forwardAuth}：{@code X-Forwarded-Uri} + {@code X-Forwarded-Host} +
 *       {@code X-Forwarded-Proto}</li>
 *   <li>Envoy {@code ext_authz}（HTTP 模式）：{@code :path} 伪头在检查请求里拿不到，
 *       认 {@code X-Original-URL} 或 {@code X-Forwarded-Uri}，同时认 {@code X-Envoy-Original-Path}；
 *       若这些头都没有，则按 Envoy 的 {@code path_prefix} 语义从检查请求自身的 URI 上剥掉前缀还原</li>
 *   <li>兜底：{@code X-Original-URL}</li>
 * </ol>
 *
 * <p>本类只做纯函数式的头解析，不查库、不读会话，因此可以被判定端点与试算端点共用。</p>
 */
public final class ForwardAuthRequestParser {

    /** Nginx auth_request 约定：$request_uri */
    public static final String H_ORIGINAL_URI = "X-Original-URI";
    /** Traefik forwardAuth / Envoy 约定 */
    public static final String H_FORWARDED_URI = "X-Forwarded-Uri";
    /** 通用兜底 */
    public static final String H_ORIGINAL_URL = "X-Original-URL";
    /** Envoy 改写路径后保留的原始 path */
    public static final String H_ENVOY_ORIGINAL_PATH = "X-Envoy-Original-Path";
    public static final String H_FORWARDED_HOST = "X-Forwarded-Host";
    public static final String H_FORWARDED_SERVER = "X-Forwarded-Server";
    public static final String H_FORWARDED_PROTO = "X-Forwarded-Proto";
    public static final String H_FORWARDED_SCHEME = "X-Forwarded-Scheme";
    public static final String H_FORWARDED_METHOD = "X-Forwarded-Method";
    public static final String H_ORIGINAL_METHOD = "X-Original-Method";
    /**
     * 由网关显式声明本次检查是子请求还是浏览器直连。
     * 取值 {@code subrequest}（默认，绝不返回 3xx）或 {@code browser}（允许 302 到登录页）。
     */
    public static final String H_AUTH_MODE = "X-Auth-Mode";
    public static final String AUTH_MODE_SUBREQUEST = "subrequest";
    public static final String AUTH_MODE_BROWSER = "browser";
    /**
     * 本端点上的查询参数，取值 1 / true。给无法追加自定义请求头的网关（Traefik forwardAuth）
     * 使用，表示「未登录时直接返回 302 到登录页」而不是返回不带跳转信息的 401。
     */
    public static final String QUERY_REDIRECT = "redirect";

    /** 判定通过时注入的用户头（oauth2-proxy 事实标准） */
    public static final String H_REQ_USER = "X-Auth-Request-User";
    public static final String H_REQ_EMAIL = "X-Auth-Request-Email";
    public static final String H_REQ_PREFERRED_USERNAME = "X-Auth-Request-Preferred-Username";
    public static final String H_REQ_GROUPS = "X-Auth-Request-Groups";
    public static final String H_REQ_UID = "X-Auth-Request-Uid";
    /** 未认证时告诉网关/前端应该跳去的登录 URL */
    public static final String H_REQ_REDIRECT = "X-Auth-Request-Redirect";
    /** 判定被拒时的机器可读原因，便于网关日志与运维排查 */
    public static final String H_DENY_REASON = "X-Auth-Denied-Reason";
    public static final String H_DENY_MESSAGE = "X-Auth-Denied-Message";
    public static final String H_ROUTE_NAME = "X-Auth-Route-Name";

    /** 路径类头的优先级顺序，先命中先用。 */
    private static final String[] PATH_HEADERS = {
            H_ORIGINAL_URI, H_FORWARDED_URI, H_ORIGINAL_URL, H_ENVOY_ORIGINAL_PATH
    };

    /** Envoy path_prefix 场景：检查请求自身的 URI 形如 <前缀>/<原始路径>。 */
    private static final String[] SELF_PREFIXES = {
            "/forward-auth/verify", "/forward-auth/oauth2/auth", "/forward-auth/check"
    };

    private static final int MAX_PATH = 4096;
    private static final int MAX_QUERY = 4096;
    private static final int MAX_HOST = 255;

    private ForwardAuthRequestParser() {
    }

    public static ForwardAuthRequestInfo parse(HttpServletRequest request) {
        String rawPathValue = null;
        String pathSourceHeader = null;
        for (String header : PATH_HEADERS) {
            String value = sanitize(header(request, header), MAX_PATH + MAX_QUERY);
            if (value != null) {
                rawPathValue = value;
                pathSourceHeader = header;
                break;
            }
        }

        String scheme = firstNonBlank(
                sanitize(header(request, H_FORWARDED_PROTO), 16),
                sanitize(header(request, H_FORWARDED_SCHEME), 16),
                request.getScheme());

        String hostHeader = firstNonBlank(
                firstOfList(sanitize(header(request, H_FORWARDED_HOST), MAX_HOST)),
                firstOfList(sanitize(header(request, H_FORWARDED_SERVER), MAX_HOST)),
                firstOfList(sanitize(header(request, "Host"), MAX_HOST)),
                request.getServerName());

        String path;
        String query = null;
        String warning = null;

        if (rawPathValue != null && isAbsoluteUrl(rawPathValue)) {
            // 头里直接给了完整 URL（部分 Envoy / IIS 配置如此），从 URL 上取 scheme/host/path/query
            String[] parts = splitAbsoluteUrl(rawPathValue);
            if (parts[0] != null) {
                scheme = parts[0];
            }
            if (parts[1] != null) {
                hostHeader = parts[1];
            }
            path = parts[2];
            query = parts[3];
        } else if (rawPathValue != null) {
            int cut = rawPathValue.indexOf('?');
            if (cut >= 0) {
                path = rawPathValue.substring(0, cut);
                query = truncate(sanitize(rawPathValue.substring(cut + 1), MAX_QUERY), MAX_QUERY);
            } else {
                path = rawPathValue;
            }
        } else {
            // 没有任何代理原始 URL 头：先看是不是 Envoy path_prefix 语义，再退回请求自身 URI
            String envoyPath = stripSelfPrefix(request.getRequestURI());
            if (envoyPath != null) {
                path = envoyPath;
                query = sanitize(request.getQueryString(), MAX_QUERY);
                pathSourceHeader = "(envoy path_prefix)";
                warning = "未检测到原始 URL 头，已按 Envoy path_prefix 语义从检查请求 URI 还原原始路径";
            } else {
                path = request.getRequestURI();
                query = sanitize(request.getQueryString(), MAX_QUERY);
                warning = "未检测到任何代理原始 URL 头，按本端点自身 URI 处理；"
                        + "若这是网关子请求，请确认已转发 " + String.join(" / ", PATH_HEADERS);
            }
        }

        path = normalizePath(path);
        hostHeader = normalizeHost(hostHeader, request.getServerName());
        if (hostHeader == null || hostHeader.isBlank()) {
            hostHeader = "localhost";
        }
        scheme = scheme == null || scheme.isBlank() ? "https" : scheme.trim().toLowerCase(Locale.ROOT);

        boolean fromProxyHeader = pathSourceHeader != null && !pathSourceHeader.startsWith("(");
        boolean acceptHtml = acceptContainsHtml(header(request, "Accept"));
        String authMode = sanitize(header(request, H_AUTH_MODE), 32);
        boolean explicitSubrequest = authMode != null && AUTH_MODE_SUBREQUEST.equalsIgnoreCase(authMode.trim());
        boolean explicitBrowser = authMode != null && AUTH_MODE_BROWSER.equalsIgnoreCase(authMode.trim());
        String redirectParam = sanitize(request.getParameter(QUERY_REDIRECT), 16);
        boolean redirectRequested = "1".equals(redirectParam) || "true".equalsIgnoreCase(redirectParam);

        // 见 ForwardAuthRequestInfo#subrequest 的注释：只要来自代理头就默认按子请求处理，
        // 避免 Nginx 把浏览器的 Accept 透传进子请求导致误判并返回 302（Nginx 会把子请求 302 变成 500）。
        // 显式声明 X-Auth-Mode: subrequest 的优先级最高，任何情况下都不会返回 3xx。
        boolean subrequest = explicitSubrequest
                || (fromProxyHeader && !explicitBrowser && !redirectRequested);
        boolean redirectAllowed = !explicitSubrequest
                && (explicitBrowser || redirectRequested || (!fromProxyHeader && acceptHtml));

        String method = firstNonBlank(
                sanitize(header(request, H_FORWARDED_METHOD), 16),
                sanitize(header(request, H_ORIGINAL_METHOD), 16),
                request.getMethod());

        String originalUrl = scheme + "://" + hostHeader + path
                + (query == null || query.isBlank() ? "" : "?" + query);

        return ForwardAuthRequestInfo.builder()
                .scheme(scheme)
                .hostHeader(hostHeader)
                .matchHost(stripPort(hostHeader).toLowerCase(Locale.ROOT))
                .path(path)
                .query(query)
                .method(method == null || method.isBlank() ? "GET" : method.trim().toUpperCase(Locale.ROOT))
                .originalUrl(originalUrl)
                .pathSourceHeader(pathSourceHeader)
                .fromProxyHeader(fromProxyHeader)
                .acceptHtml(acceptHtml)
                .explicitSubrequest(explicitSubrequest)
                .explicitBrowser(explicitBrowser)
                .redirectParam(redirectRequested)
                .subrequest(subrequest)
                .redirectAllowed(redirectAllowed)
                .warning(warning)
                .build();
    }

    /**
     * 供 simulate 复用：不走 HTTP，直接由调用方给出 host / path / method。
     * {@code host} 留空表示「不限定主机」，此时只有 {@code match_host} 为空的路由才会命中——
     * 刻意不回落成 localhost，否则会静默命中某条为 localhost 声明的路由，试算结果失真。
     */
    public static ForwardAuthRequestInfo of(String host, String path, String method, String scheme) {
        String sanitizedHost = host == null ? null : sanitize(host, MAX_HOST);
        String listed = sanitizedHost == null ? null : firstOfList(sanitizedHost);
        String normalizedHost = listed == null ? "" : listed.trim();
        String normalizedPath = normalizePath(path);
        String normalizedScheme = scheme == null || scheme.isBlank()
                ? "https" : scheme.trim().toLowerCase(Locale.ROOT);
        String normalizedMethod = method == null || method.isBlank()
                ? "GET" : method.trim().toUpperCase(Locale.ROOT);
        String query = null;
        int cut = normalizedPath.indexOf('?');
        if (cut >= 0) {
            query = normalizedPath.substring(cut + 1);
            normalizedPath = normalizePath(normalizedPath.substring(0, cut));
        }
        String suffix = normalizedPath + (query == null || query.isBlank() ? "" : "?" + query);
        String originalUrl = normalizedHost.isBlank() ? suffix : normalizedScheme + "://" + normalizedHost + suffix;
        return ForwardAuthRequestInfo.builder()
                .scheme(normalizedScheme)
                .hostHeader(normalizedHost)
                .matchHost(stripPort(normalizedHost).toLowerCase(Locale.ROOT))
                .path(normalizedPath)
                .query(query)
                .method(normalizedMethod)
                .originalUrl(originalUrl)
                .pathSourceHeader("(simulate)")
                .fromProxyHeader(true)
                .acceptHtml(false)
                .explicitSubrequest(true)
                .explicitBrowser(false)
                .subrequest(true)
                .redirectAllowed(false)
                .build();
    }

    // ============================== 归一化辅助 ==============================

    private static String header(HttpServletRequest request, String name) {
        try {
            return request.getHeader(name);
        } catch (RuntimeException e) {
            // 某些容器在非法头名上抛异常；这里退化为「该头不存在」，不影响其余头的解析
            return null;
        }
    }

    private static boolean acceptContainsHtml(String accept) {
        return accept != null && accept.toLowerCase(Locale.ROOT).contains("text/html");
    }

    private static boolean isAbsoluteUrl(String value) {
        String lower = value.toLowerCase(Locale.ROOT);
        return lower.startsWith("http://") || lower.startsWith("https://") || value.startsWith("//");
    }

    /** 返回 {scheme, host, path, query}，任一不可解析时为 null。 */
    private static String[] splitAbsoluteUrl(String raw) {
        String value = raw;
        String scheme = null;
        int schemeCut = value.indexOf("://");
        if (schemeCut > 0) {
            scheme = value.substring(0, schemeCut);
            value = value.substring(schemeCut + 3);
        } else if (value.startsWith("//")) {
            value = value.substring(2);
        }
        int pathCut = value.indexOf('/');
        String host = pathCut < 0 ? value : value.substring(0, pathCut);
        String rest = pathCut < 0 ? "/" : value.substring(pathCut);
        String query = null;
        int queryCut = rest.indexOf('?');
        if (queryCut >= 0) {
            query = rest.substring(queryCut + 1);
            rest = rest.substring(0, queryCut);
        }
        return new String[]{scheme, host.isBlank() ? null : host, rest, query};
    }

    /** Envoy path_prefix 语义：/forward-auth/verify/foo/bar -> /foo/bar */
    private static String stripSelfPrefix(String requestUri) {
        if (requestUri == null) {
            return null;
        }
        for (String prefix : SELF_PREFIXES) {
            if (requestUri.length() > prefix.length() && requestUri.startsWith(prefix + "/")) {
                return requestUri.substring(prefix.length());
            }
        }
        return null;
    }

    public static String normalizePath(String path) {
        String value = path == null ? "" : path.trim();
        if (value.isEmpty()) {
            return "/";
        }
        if (!value.startsWith("/")) {
            value = "/" + value;
        }
        // 去掉 ./ 与 ../ 片段，避免前缀匹配被路径穿越绕过（/admin/../public 之类）
        value = removeDotSegments(value);
        if (value.length() > MAX_PATH) {
            value = value.substring(0, MAX_PATH);
        }
        return value.isEmpty() ? "/" : value;
    }

    static String removeDotSegments(String path) {
        if (!path.contains("./")) {
            return path;
        }
        String[] segments = path.split("/", -1);
        java.util.ArrayDeque<String> stack = new java.util.ArrayDeque<>();
        for (String segment : segments) {
            if (segment.isEmpty() || ".".equals(segment)) {
                continue;
            }
            if ("..".equals(segment)) {
                stack.pollLast();
            } else {
                stack.addLast(segment);
            }
        }
        StringBuilder sb = new StringBuilder();
        for (String segment : stack) {
            sb.append('/').append(segment);
        }
        return sb.length() == 0 ? "/" : sb.toString();
    }

    public static String normalizeHost(String host, String fallback) {
        String value = host == null ? null : host.trim();
        if (value == null || value.isEmpty()) {
            value = fallback;
        }
        if (value == null) {
            return null;
        }
        value = firstOfList(value);
        // IPv6 字面量形如 [::1]:8080，去掉方括号外的端口时要保留方括号
        if (value.startsWith("[")) {
            int close = value.indexOf(']');
            if (close > 0) {
                return close + 1 < value.length() && value.charAt(close + 1) == ':'
                        ? value.substring(0, close + 1)
                        : value;
            }
            return value;
        }
        return stripPort(value);
    }

    /** 去掉 host:port 里的端口；X-Forwarded-Host 可能是逗号分隔的列表，取第一个。 */
    public static String stripPort(String host) {
        if (host == null) {
            return null;
        }
        String value = host.trim();
        if (value.startsWith("[")) {
            return value;
        }
        int colon = value.indexOf(':');
        return colon > 0 ? value.substring(0, colon) : value;
    }

    private static String firstOfList(String value) {
        if (value == null) {
            return null;
        }
        int comma = value.indexOf(',');
        String first = comma >= 0 ? value.substring(0, comma) : value;
        first = first.trim();
        return first.isEmpty() ? null : first;
    }

    private static String firstNonBlank(String... values) {
        for (String value : values) {
            if (value != null && !value.isBlank()) {
                return value;
            }
        }
        return null;
    }

    /** 去掉 CR/LF/NUL 等控制字符（响应头拆分与日志注入防护）并截断。 */
    private static String sanitize(String value, int maxLength) {
        if (value == null) {
            return null;
        }
        String trimmed = value.trim();
        if (trimmed.isEmpty()) {
            return null;
        }
        StringBuilder sb = new StringBuilder(trimmed.length());
        for (int i = 0; i < trimmed.length(); i++) {
            char c = trimmed.charAt(i);
            if (c >= 0x20 && c != 0x7F) {
                sb.append(c);
            }
        }
        String result = sb.toString();
        if (result.isEmpty()) {
            return null;
        }
        return result.length() > maxLength ? result.substring(0, maxLength) : result;
    }

    private static String truncate(String value, int maxLength) {
        if (value == null) {
            return null;
        }
        return value.length() > maxLength ? value.substring(0, maxLength) : value;
    }
}
