package com.nexusiam.common.security;

import com.nexusiam.common.util.IpUtils;

import java.net.Inet4Address;
import java.net.Inet6Address;
import java.net.InetAddress;
import java.net.UnknownHostException;
import java.util.Locale;
import java.util.Set;

/**
 * 出站地址的可达性规则：服务端<b>主动</b>连接由配置决定的目标时，判定该目标是否允许连接。
 *
 * <p>本类是唯一来源。联邦链路（上游 IdP 的 issuer / token 端点）与同步链路（SCIM baseUrl、
 * CSV 下载地址、钉钉飞书企微的自建代理地址）共用同一套地址规则；两处独立实现会导致
 * 联邦侧拒绝的地址仍可被同步器访问，而同步器的配置面同样向租户管理员开放。</p>
 *
 * <p>规则分两档，档次差异为刻意设计：</p>
 * <ol>
 *   <li><b>无条件拒绝</b>：任意本地地址（{@code 0.0.0.0}）、环回、链路本地、组播，
 *       以及 {@code 100.64.0.0/10}。前三者对应 {@code 169.254.169.254} 这类云元数据端点与
 *       本机的 actuator／管理端口；最后一段形式上属于私网，实际是
 *       <b>阿里云元数据端点 {@code 100.100.100.200} 所在网段</b>，
 *       因此不随「允许私网」开关放开。</li>
 *   <li><b>仅在收紧时拒绝</b>（{@code allowPrivate=false}）：RFC1918 站点本地地址、
 *       {@link IpUtils#isPrivate} 认定的私有地址、IPv6 唯一本地地址 {@code fc00::/7}。
 *       内网自建 IdP 与企业内网代理属于这一档，默认放开，由运维显式收紧。</li>
 * </ol>
 *
 * <p>已知残留风险与 {@code FederationNetworkGuard} 一致：DNS 解析与实际连接之间存在
 * 重绑定（TOCTOU）窗口。彻底消除需要将已校验的地址绑定到连接上（自定义
 * {@code SocketFactory}），本类只负责判定，不承担连接。</p>
 */
public final class OutboundAddressPolicy {

    /**
     * 内置厂商的固定域名后缀，免地址检查。
     *
     * <p>这些域名的解析结果由厂商 DNS 决定，部分内网部署通过代理将其解析到内部地址；
     * 将其排除在检查之外不构成漏洞，因为这些目标不是管理员可任意指定的内网中转地址。
     * 该清单与 {@code FederationNetworkGuard} 的白名单为同一份。</p>
     */
    private static final Set<String> TRUSTED_VENDOR_SUFFIXES = Set.of(
            "accounts.google.com", "googleapis.com", "google.com",
            "github.com", "githubusercontent.com", "githubapp.com",
            "microsoftonline.com", "microsoft.com", "windows.net", "login.microsoft.com",
            "weixin.qq.com", "qq.com", "wechat.com",
            "dingtalk.com", "aliyuncs.com",
            "feishu.cn", "larksuite.com", "bytedance.com",
            "work.weixin.qq.com", "qyapi.weixin.qq.com",
            "weibo.com", "weibo.cn", "sinaimg.cn");

    /** 100.64.0.0/10 运营商级 NAT；阿里云元数据端点落在此段，因此属于「无论如何都拒绝」。 */
    private static final long CGNAT_BASE = ipToLong("100.64.0.0");
    private static final long CGNAT_MASK = ipToLong("255.192.0.0");

    private OutboundAddressPolicy() {
    }

    /**
     * 判定结果。
     *
     * @param reason      拒绝原因；{@code null} 表示放行
     * @param privateTier 这条拒绝是否来自「私网」那一档：调用方据此决定是否补一句
     *                    「可开启 allow-private-endpoints 放开」的运维提示。
     *                    开关名各模块不同，所以提示由调用方拼，本类只说明档次
     */
    public record Decision(String reason, boolean privateTier) {

        public boolean allowed() {
            return reason == null;
        }

        static Decision ok() {
            return new Decision(null, false);
        }
    }

    /** 放行判定，供调用方在免检分支上直接返回。 */
    public static Decision allowed() {
        return Decision.ok();
    }

    /**
     * 判定单个已解析地址。
     *
     * @param host         主机名，只用于拼进原因文本
     * @param address      解析出的地址，IPv4 映射的 IPv6 会自动递归按 IPv4 规则再判一次
     * @param allowPrivate 是否允许目标落在私网；{@code false} 时第二档也拒绝
     */
    public static Decision check(InetAddress address, String host, boolean allowPrivate) {
        if (address == null) {
            return new Decision("地址解析结果为空", false);
        }
        if (address.isAnyLocalAddress() || address.isLoopbackAddress() || address.isLinkLocalAddress()
                || address.isMulticastAddress()) {
            return new Decision("解析到环回/链路本地地址 " + address.getHostAddress() + "（云厂商元数据端点在此段）",
                    false);
        }
        if (address instanceof Inet4Address) {
            String ip = address.getHostAddress();
            long value = ipToLong(ip);
            if ((value & CGNAT_MASK) == (CGNAT_BASE & CGNAT_MASK)) {
                return new Decision("解析到运营商级 NAT 地址 " + ip
                        + "（阿里云元数据端点 100.100.100.200 落在此段）", false);
            }
            if (!allowPrivate && IpUtils.isPrivate(ip)) {
                return new Decision("解析到私有地址 " + ip, true);
            }
            return Decision.ok();
        }
        if (address instanceof Inet6Address v6) {
            byte[] bytes = v6.getAddress();
            // 与上面 RFC1918 同一档：只有收紧时才拒。少了 allowPrivate 这个条件，
            // 同步侧（默认允许内网）会把 fd00:: 这种常见内网地址无条件拒绝，
            // 而拒绝又标着 privateTier，于是报错还附带一句「可以开启开关放开」——开关拨了也没用
            if (!allowPrivate && bytes.length == 16 && (bytes[0] & 0xFE) == 0xFC) {
                return new Decision("解析到 IPv6 唯一本地地址", true);
            }
            InetAddress mapped = unwrapIpv4Mapped(v6);
            if (mapped != null) {
                // ::ffff:a.b.c.d 本质还是一个 IPv4 目标，必须按 IPv4 规则重判，
                // 否则写个 ::ffff:169.254.169.254 就能绕过整条检查
                return check(mapped, host, allowPrivate);
            }
        }
        return Decision.ok();
    }

    /**
     * 判定一个主机名的<b>全部</b>解析结果：只要有一个地址不合格就拒绝。
     *
     * <p>只判第一个结果是经典绕过：一个域名的 A 记录里同时放一个公网 IP 和一个 127.0.0.1，
     * 客户端挑到哪个全看运气。</p>
     */
    public static Decision checkAll(String host, InetAddress[] addresses, boolean allowPrivate) {
        if (addresses == null || addresses.length == 0) {
            return new Decision("域名无法解析: " + host, false);
        }
        for (InetAddress address : addresses) {
            Decision decision = check(address, host, allowPrivate);
            if (!decision.allowed()) {
                return decision;
            }
        }
        return Decision.ok();
    }

    /** 主机名是否命中内置厂商域名白名单（精确或后缀匹配）。 */
    public static boolean isTrustedVendorHost(String host) {
        if (host == null) {
            return false;
        }
        String normalized = host.toLowerCase(Locale.ROOT).trim();
        while (normalized.endsWith(".")) {
            normalized = normalized.substring(0, normalized.length() - 1);
        }
        for (String suffix : TRUSTED_VENDOR_SUFFIXES) {
            if (normalized.equals(suffix) || normalized.endsWith("." + suffix)) {
                return true;
            }
        }
        return false;
    }

    /** 解析主机名，交由调用方决定解析失败如何处置（联邦侧视为拒绝，同步侧视为放行并告警）。 */
    public static InetAddress[] resolve(String host) throws UnknownHostException {
        return InetAddress.getAllByName(host);
    }

    private static InetAddress unwrapIpv4Mapped(Inet6Address address) {
        byte[] bytes = address.getAddress();
        if (bytes.length != 16) {
            return null;
        }
        for (int i = 0; i < 10; i++) {
            if (bytes[i] != 0) {
                return null;
            }
        }
        if ((bytes[10] & 0xFF) != 0xFF || (bytes[11] & 0xFF) != 0xFF) {
            return null;
        }
        try {
            return InetAddress.getByAddress(new byte[]{bytes[12], bytes[13], bytes[14], bytes[15]});
        } catch (UnknownHostException e) {
            return null;
        }
    }

    private static long ipToLong(String ip) {
        String[] octets = ip.split("\\.");
        long result = 0;
        for (String octet : octets) {
            result = (result << 8) | (Integer.parseInt(octet) & 0xFF);
        }
        return result;
    }
}
