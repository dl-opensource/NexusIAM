package com.nexusiam.sso.proxy;

import com.nexusiam.common.api.BizException;
import com.nexusiam.common.api.ErrorCode;
import jakarta.servlet.http.HttpServletRequest;
import lombok.extern.slf4j.Slf4j;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.http.ResponseCookie;
import org.springframework.stereotype.Component;

import java.net.URI;
import java.net.URISyntaxException;
import java.time.Duration;
import java.util.Locale;
import java.util.Set;

/**
 * oauth2-proxy 兼容跳转的开放重定向防护。
 *
 * <p>{@code /forward-auth/oauth2/start?rd=...} 与 {@code /forward-auth/oauth2/callback} 都会把
 * {@code rd} 原样透传到 302 的 {@code Location} 上。如果不做白名单校验，
 * 这两个端点就成了一台开放重定向器——钓鱼邮件里放一个
 * {@code https://iam.example.com/forward-auth/oauth2/start?rd=https://evil.com} 的链接，
 * 用户看到的是自己公司 IAM 的域名，杀伤力极大。</p>
 *
 * <p>放行规则（满足任一即可）：</p>
 * <ol>
 *   <li>站内相对路径：以<b>恰好一个</b> {@code /} 开头，且不含 {@code \}、CR/LF、控制字符。
 *       {@code //host/path} 与 {@code /\host/path} 一律拒绝——浏览器会把它们当成协议相对 URL；</li>
 *   <li>绝对 http(s) URL 且主机等于本次请求的 Host（同源）；</li>
 *   <li>绝对 http(s) URL 且主机等于配置的 {@code nexusiam.forward-auth.public-base-url} 的主机；</li>
 *   <li>绝对 http(s) URL 且主机出现在 {@link ProxyRouteService#redirectWhitelistHosts()} 里
 *       （即某条启用路由声明的 {@code match_host}、{@code upstream_url} 主机，
 *       或这些路由所属租户下 ACTIVE 应用的 {@code home_url} 主机）。</li>
 * </ol>
 *
 * <p>同源判定<b>刻意只读 {@code Host} 头，不读 {@code X-Forwarded-Host}</b>：
 * 后者是普通请求头，浏览器里的攻击者可以任意伪造；而 {@code Host} 由浏览器根据地址栏生成，
 * 无法通过链接伪造，用它做同源基准是安全的。</p>
 */
@Slf4j
@Component
public class ForwardAuthRedirectGuard {

    /** 保存 rd 的 Cookie 名，登录回跳后由 callback 端点读取 */
    public static final String RD_COOKIE = "_forward_auth_rd";

    private static final int MAX_LENGTH = 2048;
    private static final Duration RD_COOKIE_TTL = Duration.ofMinutes(10);

    private final ProxyRouteService proxyRouteService;

    @Value("${nexusiam.forward-auth.public-base-url:}")
    private String publicBaseUrl;

    public ForwardAuthRedirectGuard(ProxyRouteService proxyRouteService) {
        this.proxyRouteService = proxyRouteService;
    }

    /** 校验并返回可安全跳转的目标；不合法时抛 {@link BizException}，绝不静默改写成别处。 */
    public String requireSafeTarget(String rd, HttpServletRequest request) {
        String target = normalize(rd);
        if (target == null) {
            throw new BizException(ErrorCode.VALIDATION_FAILED,
                    "rd 参数缺失或为空，无法确定登录后要跳回的地址");
        }
        String violation = checkViolation(target, request);
        if (violation != null) {
            throw new BizException(ErrorCode.VALIDATION_FAILED,
                    "拒绝跳转到 rd=" + abbreviate(target) + "：" + violation
                            + "。如需放行该域名，请在某条反向代理路由的 match_host / upstream_url"
                            + " 或应用的 home_url 中声明它。");
        }
        return target;
    }

    /** 只做判定不抛异常，供 callback 端点在缺失 rd 时走兜底跳转。 */
    public boolean isSafe(String rd, HttpServletRequest request) {
        String target = normalize(rd);
        return target != null && checkViolation(target, request) == null;
    }

    /** 返回违规原因，null 表示合法。 */
    private String checkViolation(String target, HttpServletRequest request) {
        if (target.length() > MAX_LENGTH) {
            return "长度超过 " + MAX_LENGTH + " 字符";
        }
        for (int i = 0; i < target.length(); i++) {
            char c = target.charAt(i);
            if (c < 0x20 || c == 0x7F) {
                return "包含控制字符（可能是响应头拆分尝试）";
            }
        }
        if (target.indexOf('\\') >= 0) {
            return "包含反斜杠，浏览器会把它当成 / 从而变成协议相对 URL";
        }
        if (target.startsWith("/")) {
            if (target.startsWith("//")) {
                return "以 // 开头是协议相对 URL，等价于跳转到外部主机";
            }
            // 站内相对路径也要过一遍 URI 语法校验：调用方拿到返回值后会直接 URI.create(target)
            // 写 Location 头，像 "/foo bar"、"/a{b}" 这种含非法字符的路径会让 URI.create 抛
            // IllegalArgumentException 变成 500。在这里就拒绝，错误信息才对操作者有用。
            try {
                new URI(target);
            } catch (URISyntaxException e) {
                return "不是合法的 URL（站内相对路径含 URI 非法字符，如空格或花括号）";
            }
            return null;
        }
        URI uri;
        try {
            uri = new URI(target);
        } catch (URISyntaxException e) {
            return "不是合法的 URL";
        }
        String scheme = uri.getScheme() == null ? "" : uri.getScheme().toLowerCase(Locale.ROOT);
        if (!"http".equals(scheme) && !"https".equals(scheme)) {
            return "协议必须是 http 或 https，收到 " + (uri.getScheme() == null ? "(空)" : uri.getScheme());
        }
        String host = uri.getHost();
        if (host == null || host.isBlank()) {
            return "缺少主机名";
        }
        host = host.toLowerCase(Locale.ROOT);
        if (host.equals(currentOriginHost(request))) {
            return null;
        }
        if (host.equals(configuredBaseHost())) {
            return null;
        }
        Set<String> whitelist = proxyRouteService.redirectWhitelistHosts();
        if (whitelist.contains(host)) {
            return null;
        }
        return "主机 " + host + " 不在重定向白名单内";
    }

    /** 本次请求的 Host（不含端口，小写）。刻意忽略 X-Forwarded-Host，见类注释。 */
    public String currentOriginHost(HttpServletRequest request) {
        String host = request.getHeader("Host");
        if (host == null || host.isBlank()) {
            host = request.getServerName();
        }
        if (host == null) {
            return "";
        }
        int comma = host.indexOf(',');
        if (comma >= 0) {
            host = host.substring(0, comma);
        }
        String stripped = ForwardAuthRequestParser.stripPort(host.trim());
        return stripped == null ? "" : stripped.toLowerCase(Locale.ROOT);
    }

    private String configuredBaseHost() {
        if (publicBaseUrl == null || publicBaseUrl.isBlank()) {
            return null;
        }
        try {
            String host = new URI(publicBaseUrl.trim()).getHost();
            return host == null ? null : host.toLowerCase(Locale.ROOT);
        } catch (URISyntaxException e) {
            log.warn("nexusiam.forward-auth.public-base-url 无法解析，已忽略: {}", publicBaseUrl);
            return null;
        }
    }

    /** 去掉首尾空白；空串归一为 null。 */
    private static String normalize(String rd) {
        if (rd == null) {
            return null;
        }
        String value = rd.trim();
        return value.isEmpty() ? null : value;
    }

    private static String abbreviate(String value) {
        return value.length() > 160 ? value.substring(0, 160) + "..." : value;
    }

    /** 读取 start 阶段写入的 rd Cookie。 */
    public String readCookieTarget(HttpServletRequest request) {
        if (request.getCookies() == null) {
            return null;
        }
        for (jakarta.servlet.http.Cookie cookie : request.getCookies()) {
            if (RD_COOKIE.equals(cookie.getName())) {
                return normalize(cookie.getValue());
            }
        }
        return null;
    }

    /** 生成保存 rd 的 Cookie；登录成功后 callback 端点据此跳回原始地址。 */
    public ResponseCookie buildRdCookie(String rd, boolean secure, String domain) {
        ResponseCookie.ResponseCookieBuilder builder = ResponseCookie.from(RD_COOKIE, rd == null ? "" : rd)
                .httpOnly(true)
                .secure(secure)
                .path("/")
                .maxAge(RD_COOKIE_TTL)
                .sameSite("Lax");
        if (domain != null && !domain.isBlank()) {
            builder.domain(domain.trim());
        }
        return builder.build();
    }

    /** 清除 rd Cookie。 */
    public ResponseCookie clearRdCookie(boolean secure, String domain) {
        ResponseCookie.ResponseCookieBuilder builder = ResponseCookie.from(RD_COOKIE, "")
                .httpOnly(true)
                .secure(secure)
                .path("/")
                .maxAge(0)
                .sameSite("Lax");
        if (domain != null && !domain.isBlank()) {
            builder.domain(domain.trim());
        }
        return builder.build();
    }
}
