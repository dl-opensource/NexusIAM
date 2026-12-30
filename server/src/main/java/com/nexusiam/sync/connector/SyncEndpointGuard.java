package com.nexusiam.sync.connector;

import com.nexusiam.common.security.OutboundAddressPolicy;
import lombok.extern.slf4j.Slf4j;

import java.net.InetAddress;
import java.net.URI;
import java.net.URISyntaxException;
import java.net.UnknownHostException;
import java.util.Locale;

/**
 * 同步链路的出站地址守卫：连接器要主动去连的 http/https 目标，先按 {@link OutboundAddressPolicy} 判一次。
 *
 * <p>为什么同步侧也需要这道闸：SCIM 的 {@code baseUrl}、CSV 的 {@code fileUrl}、
 * 钉钉/飞书/企微可配的自建代理 {@code baseUrl} 都是<b>租户管理员</b>填进来的，服务端随后据此发请求。
 * 没有守卫时，填一个 {@code http://169.254.169.254/latest/meta-data/} 或
 * {@code http://127.0.0.1:9080/actuator} 即可使 NexusIAM 代为探测内网并读取实例凭据 ——
 * 且回显通道已存在：SCIM 连接器会把响应体里的字段当作用户属性带回来。</p>
 *
 * <p>判定失败时抛什么异常由调用方决定：连接器运行期用 {@link #assertAllowed}
 * （{@link ConnectorException}，fatal，整轮任务中止），保存期用 {@link #violation}
 * （由校验器包成 400）。<b>规则只有一份</b>，两条路径不可能出现「保存时通过、同步时被拒」。</p>
 *
 * <p>本方法也用于重定向的每一跳：{@link OutboundRedirectRequestFactory} 关掉了 JDK 的自动跳转，
 * 自行跟随时每一跳都回到这里校验一次。缺少该次重校验，一个配成公网地址的 {@code baseUrl}
 * 只要被对方 302 到内网，入口这道闸就失效。</p>
 *
 * <p>与联邦侧的两点刻意差异：</p>
 * <ol>
 *   <li>{@code allowPrivate} 默认 {@code true}。身份同步的主要对象本来就在企业内网
 *       （自建 SCIM、内网反代），沿用联邦侧「默认拒私网」会让现有部署大面积连不上。
 *       默认档只关闭真正危险的地址（环回、链路本地、任意本地、组播、运营商级 NAT），
 *       运维可用 {@code nexusiam.identity-source.allow-private-endpoints=false} 收紧到与联邦侧同一强度。</li>
 *   <li>DNS 解析失败时<b>放行并告警</b>。联邦侧拒绝是为了让自检给出明确结论；这一侧如果也拒，
 *       离线环境与内网 DNS 里「主机名暂时解析不出」会变成保存与同步都失败，
 *       而那次请求本来也连不上——真正的连接由 HTTP 客户端去做，它会给出更准的错误。
 *       字面量 IP 的目标不受影响（{@code http://169.254.169.254} 不需要解析，仍拒）。</li>
 * </ol>
 *
 * <p>不入这一道闸的目标类型：LDAP/AD 的 {@code url} 与 DATABASE 的 {@code jdbcUrl}。
 * 它们的<b>用途</b>就是连接内网目录与业务库，单机 docker-compose 部署里 AD 甚至就配成
 * {@code ldap://127.0.0.1:389}；把它们按 HTTP 的规则判，会使「始终拒绝环回」这一档阻断真实部署。
 * 这两个入口的风险在别处收口：LDAP 只看协议前缀，JDBC 见 {@link JdbcSourceGuard}。</p>
 */
@Slf4j
public final class SyncEndpointGuard {

    /** 私网那一档的拒绝才配这句提示：环回/元数据地址无论怎么开关都不该放开。 */
    private static final String PRIVATE_ENDPOINT_HINT =
            "；如需访问内网目标，由运维显式开启 nexusiam.identity-source.allow-private-endpoints";

    private SyncEndpointGuard() {
    }

    /**
     * 判定一个出站地址；允许时返回 {@code null}，否则返回可直接拼进报错文本的原因。
     *
     * @param url          待判定的地址，空串按「没有外部目标」放行
     * @param allowPrivate 是否允许目标解析到私网；见类注释，同步侧默认 true
     * @param label        出现在原因里的字段名（{@code baseUrl} / {@code fileUrl}），便于定位
     */
    public static String violation(String url, boolean allowPrivate, String label) {
        if (url == null || url.isBlank()) {
            return null;
        }
        URI uri;
        try {
            uri = new URI(url.trim());
        } catch (URISyntaxException e) {
            return label + " 不是合法的 URL";
        }
        String scheme = uri.getScheme() == null ? "" : uri.getScheme().toLowerCase(Locale.ROOT);
        if (!"http".equals(scheme) && !"https".equals(scheme)) {
            return label + " 只支持 http/https 协议，当前为 " + scheme;
        }
        String host = uri.getHost();
        if (host == null || host.isBlank()) {
            return label + " 缺少主机名";
        }
        if (OutboundAddressPolicy.isTrustedVendorHost(host)) {
            return null;
        }
        if (!allowPrivate && !"https".equals(scheme)) {
            // 这句也补上开关名：被拒的人想要的正是「内网那个 http 地址」，
            // 只说「不被允许」而不给可执行的配置项，等于把人推向去改上游的证书
            return label + " 使用 http 明文：未开启私网访问时只允许 https 目标" + PRIVATE_ENDPOINT_HINT;
        }
        InetAddress[] addresses;
        try {
            addresses = OutboundAddressPolicy.resolve(host);
        } catch (UnknownHostException e) {
            log.warn("[sync] {} 的主机名 {} 暂时无法解析，本次不做地址校验（实际连接仍会给出真实错误）",
                    label, host);
            return null;
        }
        OutboundAddressPolicy.Decision decision =
                OutboundAddressPolicy.checkAll(host, addresses, allowPrivate);
        if (decision.allowed()) {
            return null;
        }
        return label + " " + host + " " + decision.reason() + "，已拒绝访问（SSRF 防护）"
                + (decision.privateTier() ? PRIVATE_ENDPOINT_HINT : "");
    }

    /** {@link #violation} 的运行期出口：不允许就抛 fatal 的连接器异常，整轮同步中止。 */
    public static void assertAllowed(String url, boolean allowPrivate, String label) {
        String reason = violation(url, allowPrivate, label);
        if (reason != null) {
            throw ConnectorException.connectFailed("出站地址校验未通过: " + reason, null);
        }
    }
}
