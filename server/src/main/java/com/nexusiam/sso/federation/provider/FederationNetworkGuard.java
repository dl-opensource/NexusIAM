package com.nexusiam.sso.federation.provider;

import com.nexusiam.common.security.OutboundAddressPolicy;
import lombok.extern.slf4j.Slf4j;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Component;

import java.net.InetAddress;
import java.net.URI;
import java.net.URISyntaxException;
import java.net.UnknownHostException;
import java.util.Locale;

/**
 * 出站 SSRF 防护。
 *
 * <p>管理员可以在 {@code OIDC}/{@code OAUTH2} 类型里填任意 issuer 与 token 端点，
 * 服务端会据此发起请求。不加拦截时，一个填成 {@code http://169.254.169.254/latest/meta-data/}
 * 的 issuer 即可使 NexusIAM 代为读取云元数据（含实例角色临时凭据）。</p>
 *
 * <p>规则：</p>
 * <ol>
 *   <li>各厂商<b>内置类型的固定域名</b>免检——它们是硬编码常量，不受管理员输入影响，
 *       而且很多部署环境本身就在内网通过代理访问这些域名；</li>
 *   <li>自定义端点必须 HTTPS；</li>
 *   <li>解析出的每一个地址都不得是环回/私网/链路本地/任意本地/组播/运营商级 NAT/IPv6 ULA。</li>
 * </ol>
 *
 * <p>地址层的规则不在本类：全部委托给 {@link OutboundAddressPolicy}，与同步链路共用一份。
 * 分成两份的后果是联邦侧拒绝的地址同步器仍可访问，
 * 而 {@code SCIM}/{@code CSV} 的 baseUrl 同样是租户管理员可填的输入。</p>
 *
 * <p>已知残留风险：DNS 解析与实际连接之间存在 TOCTOU 窗口（重绑定攻击）。
 * 彻底消除需要自定义 {@code SocketFactory} 把已校验的地址固定到连接上，
 * 本版通过「自定义端点必须 HTTPS + 全量解析结果校验」把可利用面压到最小。</p>
 */
@Slf4j
@Component
public class FederationNetworkGuard {

    /**
     * 是否允许访问解析到私网地址的自定义端点。
     *
     * <p>默认 false。政企内网部署里上游 IdP 常常就在内网，
     * 运维可通过 {@code nexusiam.federation.allow-private-endpoints=true} 显式放开；
     * 即便放开，<b>环回、链路本地与运营商级 NAT 仍然一律拒绝</b>——
     * {@code 169.254.169.254} 与阿里云的 {@code 100.100.100.200} 都是元数据端点，
     * 放开它们等于把实例角色的临时凭据交出去。</p>
     */
    private final boolean allowPrivateEndpoints;

    public FederationNetworkGuard(
            @Value("${nexusiam.federation.allow-private-endpoints:false}") boolean allowPrivateEndpoints) {
        this.allowPrivateEndpoints = allowPrivateEndpoints;
        if (allowPrivateEndpoints) {
            log.warn("[federation] 已允许上游端点解析到私网地址（nexusiam.federation.allow-private-endpoints=true），"
                    + "SSRF 防护范围缩小到环回、链路本地与运营商级 NAT 地址");
        }
    }

    /**
     * 校验一个出站 URL 是否允许访问；不允许时抛 {@link ProviderException}。
     *
     * @param url      目标地址
     * @param builtIn  是否为内置类型的固定端点（由适配器自己声明，不接受管理员输入）
     */
    public void assertAllowed(String url, boolean builtIn) {
        URI uri = parse(url);
        String scheme = uri.getScheme() == null ? "" : uri.getScheme().toLowerCase(Locale.ROOT);
        if (!"https".equals(scheme) && !"http".equals(scheme)) {
            throw new ProviderException("不支持的协议: " + scheme + "，上游端点只能是 http/https");
        }
        String host = uri.getHost();
        if (host == null || host.isBlank()) {
            throw new ProviderException("上游端点缺少主机名: " + FederationHttpClient.scrubUrls(url));
        }
        if (builtIn && isTrusted(host)) {
            return;
        }
        if (!"https".equals(scheme) && !allowPrivateEndpoints) {
            throw new ProviderException("自定义上游端点必须使用 HTTPS，当前为: "
                    + FederationHttpClient.scrubUrls(url)
                    + "（内网 HTTP 端点需运维显式开启 nexusiam.federation.allow-private-endpoints）");
        }
        InetAddress[] addresses = resolve(host);
        OutboundAddressPolicy.Decision decision =
                OutboundAddressPolicy.checkAll(host, addresses, allowPrivateEndpoints);
        if (!decision.allowed()) {
            throw new ProviderException("上游端点 " + host + " " + decision.reason()
                    + "，已拒绝访问（SSRF 防护）"
                    + (decision.privateTier()
                    ? "。内网 IdP 需运维显式开启 nexusiam.federation.allow-private-endpoints" : ""));
        }
    }

    private URI parse(String url) {
        try {
            return new URI(url);
        } catch (URISyntaxException e) {
            throw new ProviderException("非法的上游端点地址: " + FederationHttpClient.scrubUrls(url), e);
        }
    }

    private InetAddress[] resolve(String host) {
        try {
            return InetAddress.getAllByName(host);
        } catch (UnknownHostException e) {
            throw new ProviderException("上游端点域名无法解析: " + host, e);
        }
    }

    /** 主机名是否命中内置厂商域名白名单（精确或后缀匹配）。 */
    public boolean isTrusted(String host) {
        return OutboundAddressPolicy.isTrustedVendorHost(host);
    }
}
