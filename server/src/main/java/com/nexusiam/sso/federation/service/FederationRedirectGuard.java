package com.nexusiam.sso.federation.service;

import com.nexusiam.common.api.BizException;
import com.nexusiam.common.api.ErrorCode;
import lombok.extern.slf4j.Slf4j;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Component;

import java.net.URI;
import java.net.URISyntaxException;
import java.util.Arrays;
import java.util.LinkedHashSet;
import java.util.Locale;
import java.util.Set;

/**
 * 回跳地址校验：防开放重定向。
 *
 * <p>{@code /sso/upstream/{code}/authorize?redirect=...} 的 redirect 完全由请求方控制。
 * 不校验时攻击者可以构造一个本站域名的链接，让用户登录成功后被重定向到钓鱼站，
 * 而地址栏起始段确实是本站域名。</p>
 *
 * <p>放行规则（从严）：</p>
 * <ol>
 *   <li>站内相对路径：以单个 {@code /} 开头，且第二个字符不是 {@code /} 或 {@code \}
 *       （{@code //evil.com} 与 {@code /\evil.com} 都会被浏览器当成协议相对地址）；</li>
 *   <li>绝对地址：主机名等于本次请求的 Host，或等于/属于 {@code nexusiam.base-url} 的主机，
 *       或命中运维显式配置的白名单 {@code nexusiam.federation.allowed-redirect-hosts}。</li>
 * </ol>
 *
 * <p>一律拒绝带 {@code userinfo}（{@code https://iam.com@evil.com}）的地址，
 * 也拒绝非 http/https 协议（{@code javascript:}、{@code data:}）。</p>
 */
@Slf4j
@Component
public class FederationRedirectGuard {

    /** 校验失败或参数缺失时的兜底回跳地址。 */
    public static final String DEFAULT_REDIRECT = "/";

    private final Set<String> allowedHosts = new LinkedHashSet<>();
    private final String baseUrlHost;

    public FederationRedirectGuard(
            @Value("${nexusiam.base-url:http://localhost:8080}") String baseUrl,
            @Value("${nexusiam.federation.allowed-redirect-hosts:}") String configuredHosts) {
        this.baseUrlHost = hostOf(baseUrl);
        if (baseUrlHost != null) {
            allowedHosts.add(baseUrlHost.toLowerCase(Locale.ROOT));
        }
        if (configuredHosts != null && !configuredHosts.isBlank()) {
            Arrays.stream(configuredHosts.split(","))
                    .map(String::trim)
                    .filter(item -> !item.isEmpty())
                    .map(item -> item.toLowerCase(Locale.ROOT))
                    .forEach(allowedHosts::add);
        }
        log.info("[federation] 联邦登录回跳白名单主机: {}", allowedHosts);
    }

    /**
     * 校验并规范化回跳地址。
     *
     * @param redirect    请求方给出的地址，可为空
     * @param requestHost 本次请求的 Host（用于同源判定）
     * @return 通过校验的地址；redirect 为空时返回 {@value #DEFAULT_REDIRECT}
     * @throws BizException 地址非法或指向站外时
     */
    public String validate(String redirect, String requestHost) {
        if (redirect == null || redirect.isBlank()) {
            return DEFAULT_REDIRECT;
        }
        String trimmed = redirect.trim();
        if (trimmed.length() > 2048) {
            throw new BizException(ErrorCode.BAD_REQUEST, "回跳地址过长（超过 2048 字符）");
        }
        if (trimmed.startsWith("/")) {
            if (trimmed.length() > 1 && (trimmed.charAt(1) == '/' || trimmed.charAt(1) == '\\')) {
                throw new BizException(ErrorCode.BAD_REQUEST,
                        "回跳地址不能是协议相对地址: " + trimmed);
            }
            if (trimmed.contains("\\")) {
                throw new BizException(ErrorCode.BAD_REQUEST, "回跳地址不能包含反斜杠: " + trimmed);
            }
            return trimmed;
        }
        URI uri = parse(trimmed);
        String scheme = uri.getScheme() == null ? "" : uri.getScheme().toLowerCase(Locale.ROOT);
        if (!"https".equals(scheme) && !"http".equals(scheme)) {
            throw new BizException(ErrorCode.BAD_REQUEST,
                    "回跳地址只允许 http/https 或站内相对路径，当前协议: "
                            + (scheme.isEmpty() ? "(缺失)" : scheme));
        }
        if (uri.getUserInfo() != null) {
            throw new BizException(ErrorCode.BAD_REQUEST, "回跳地址不允许包含 userinfo 段");
        }
        String host = uri.getHost();
        if (host == null || host.isBlank()) {
            throw new BizException(ErrorCode.BAD_REQUEST, "回跳地址缺少主机名: " + trimmed);
        }
        String normalizedHost = host.toLowerCase(Locale.ROOT);
        if (isAllowed(normalizedHost, requestHost)) {
            return trimmed;
        }
        log.warn("[federation] 拒绝站外回跳地址 host={} requestHost={}", normalizedHost, requestHost);
        throw new BizException(ErrorCode.BAD_REQUEST,
                "回跳地址指向未登记的站外主机 " + host + "，已拒绝。"
                        + "如确需使用，请运维把它加入 nexusiam.federation.allowed-redirect-hosts");
    }

    private boolean isAllowed(String host, String requestHost) {
        if (allowedHosts.contains(host)) {
            return true;
        }
        if (requestHost != null && !requestHost.isBlank()) {
            String normalizedRequestHost = stripPort(requestHost).toLowerCase(Locale.ROOT);
            if (host.equals(normalizedRequestHost)) {
                return true;
            }
            // 允许 base-url 主机名的子域（多租户子域部署）
            for (String allowed : allowedHosts) {
                if (host.endsWith("." + allowed)) {
                    return true;
                }
            }
        }
        return false;
    }

    private URI parse(String value) {
        try {
            return new URI(value);
        } catch (URISyntaxException e) {
            throw new BizException(ErrorCode.BAD_REQUEST, "回跳地址格式非法: " + e.getMessage());
        }
    }

    private static String hostOf(String url) {
        if (url == null || url.isBlank()) {
            return null;
        }
        try {
            String host = new URI(url.trim()).getHost();
            return host == null ? null : stripPort(host).toLowerCase(Locale.ROOT);
        } catch (URISyntaxException e) {
            log.warn("[federation] nexusiam.base-url 配置无法解析: {}", url);
            return null;
        }
    }

    private static String stripPort(String host) {
        int colon = host.indexOf(':');
        return colon > 0 ? host.substring(0, colon) : host;
    }

    /** 当前生效的白名单，供管理端排查「为什么这个回跳被拒了」。 */
    public Set<String> allowedHosts() {
        return Set.copyOf(allowedHosts);
    }
}
