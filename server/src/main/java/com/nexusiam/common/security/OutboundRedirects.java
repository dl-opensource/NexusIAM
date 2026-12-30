package com.nexusiam.common.security;

import lombok.extern.slf4j.Slf4j;
import org.springframework.http.HttpHeaders;

import java.net.URI;
import java.util.LinkedHashSet;
import java.util.Locale;
import java.util.Objects;
import java.util.Set;

/**
 * 出站重定向的跟随规则：哪些跳可跟随、跟随后方法与请求体如何变化、凭据是否保留。
 *
 * <p>本类是唯一来源。联邦链路（上游 IdP 的 issuer / token / JWKS）与同步链路
 * （SCIM、CSV 下载地址、厂商代理）都自带出站地址守卫，而<b>自动跟随的重定向是这类守卫
 * 最常见的绕过面</b>：守卫只在入口对第一个 URL 生效时，上游返回
 * {@code Location: http://169.254.169.254/} 即可绕过检查，且该跳不出现在本服务的日志中。
 * 两侧独立实现跟随规则会导致一侧正确、另一侧存在遗漏。</p>
 *
 * <p>四条规则各自的理由：</p>
 * <ol>
 *   <li><b>只接受 301/302/303/307/308，且必须有可解析的 {@code Location}</b>。其余 3xx（含 304、
 *       以及属于 {@code 3xx} 但语义不是跳转的状态码）原样交给调用方处理；{@code Location} 无法解析为
 *       URI 时同样原样交回，上游返回格式非法的跳转属于其集成问题，
 *       不应被转换为「连不上上游」而覆盖真正原因。</li>
 *   <li><b>跳数有上限（{@value #MAX_HOPS}）</b>。真实集成最多一两跳，更多跳表示出站请求
 *       被用作内网访问中转；立即终止优于跟随到第 N 台后失败。</li>
 *   <li><b>301/302/303 将 POST 降级为 GET 并丢弃请求体，307/308 保持原方法与请求体</b>。
 *       这是 HTTP 的既定语义；对携带一次性凭证（授权码、SAML 报文、SCIM 写入载荷）的请求，
 *       判定方向错误等同于向新地址重放凭证。</li>
 *   <li><b>跨源跳转剥离凭据头</b>。{@code Authorization} / {@code Cookie} / {@code X-Api-Key}
 *       只属于原服务器；跟随跳转到另一台主机会将令牌发送给该主机。</li>
 * </ol>
 *
 * <p>与地址规则（{@link OutboundAddressPolicy}）的分工：本类只决定是否跟随与如何跟随，
 * 每一跳的<b>目标是否允许连接</b>由调用方在跟随之前重新判定。缺少该判定会使本类成为
 * 绕过地址守卫的路径。</p>
 */
@Slf4j
public final class OutboundRedirects {

    /** 跟随跳数上限；不含入口那一次请求。 */
    public static final int MAX_HOPS = 3;

    /** 只属于上一条连接的凭据头，跨源跳转后一律不带。 */
    private static final Set<String> CREDENTIAL_HEADERS = Set.of(
            "authorization", "proxy-authorization", "cookie", "x-api-key");

    private OutboundRedirects() {
    }

    /**
     * 解析可跟随的重定向目标；返回 {@code null} 表示不跟随，该 3xx 原样交给调用方。
     *
     * <p>{@code Location} 允许为相对地址（规范明确允许），因此必须基于<b>当前跳</b>的 URL
     * 而非最初的 URL 解析，否则多级相对跳转在第二跳即解析错误。</p>
     *
     * @param status   响应状态码
     * @param location 响应头中的 {@code Location}，可能为 null、空串或相对地址
     * @param fromUrl  产生这条响应的请求地址
     */
    public static URI target(int status, String location, String fromUrl) {
        if (!isRedirect(status) || location == null || location.isBlank()) {
            return null;
        }
        try {
            return URI.create(fromUrl).resolve(location.trim());
        } catch (IllegalArgumentException | NullPointerException e) {
            log.warn("[outbound] 上游给的 Location 无法解析成地址，不跟随: {}", location);
            return null;
        }
    }

    /** 是否是需要跟随的重定向状态码。 */
    public static boolean isRedirect(int status) {
        return status == 301 || status == 302 || status == 303 || status == 307 || status == 308;
    }

    /** 301/302/303 会让 POST 变成 GET；307/308 要求保持原方法与请求体。 */
    public static boolean rewritesToGet(int status) {
        return status == 301 || status == 302 || status == 303;
    }

    /** 协议、主机、端口三者全同才算同一源；判不了时按「不同源」处理，宁少带一个头。 */
    public static boolean sameOrigin(String fromUrl, URI target) {
        if (target == null) {
            return false;
        }
        try {
            URI base = URI.create(fromUrl);
            return base.getPort() == target.getPort()
                    && Objects.equals(base.getHost(), target.getHost())
                    && Objects.equals(base.getScheme(), target.getScheme());
        } catch (IllegalArgumentException e) {
            return false;
        }
    }

    /** 跳转到另一台服务器时剥离凭据头：token 与 client_secret 只属于原服务器。 */
    public static HttpHeaders stripCredentials(HttpHeaders source) {
        HttpHeaders copy = new HttpHeaders();
        if (source == null) {
            return copy;
        }
        Set<String> dropped = new LinkedHashSet<>();
        source.forEach((key, values) -> {
            if (CREDENTIAL_HEADERS.contains(key.toLowerCase(Locale.ROOT))) {
                dropped.add(key);
                return;
            }
            copy.addAll(key, values);
        });
        if (!dropped.isEmpty()) {
            // 只说头名不说值：值本身就是那条不该外送的凭据
            log.warn("[outbound] 跨源重定向，已去掉凭据头 {}", dropped);
        }
        return copy;
    }
}
