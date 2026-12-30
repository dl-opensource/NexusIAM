package com.nexusiam.common.security;

import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.net.Inet6Address;
import java.net.InetAddress;
import java.net.UnknownHostException;
import java.util.List;

import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * 出站地址规则本身（纯函数，无 Spring / 无 DNS）。
 *
 * <p>本类是联邦链路与同步链路的<b>共用规则来源</b>，规则一处出错会导致两侧同时出错。
 * 所有地址均以字面量字节构造：依赖 DNS 会使测试结论取决于执行机器的解析结果，
 * 而本类断言的对象是地址本身的判定结果。</p>
 */
class OutboundAddressPolicyTest {

    // ================================================================== 无论如何都拒

    @Test
    @DisplayName("环回、任意本地、链路本地、组播：开关拨到哪一档都拒")
    void dangerousRangesAreAlwaysDenied() {
        List<InetAddress> never = List.of(
                v4(127, 0, 0, 1),
                v4(0, 0, 0, 0),
                v4(169, 254, 169, 254),
                v4(224, 0, 0, 5));
        for (InetAddress address : never) {
            for (boolean allowPrivate : List.of(true, false)) {
                OutboundAddressPolicy.Decision decision =
                        OutboundAddressPolicy.check(address, "target", allowPrivate);
                assertTrue(!decision.allowed(), address + " 应当被拒（allowPrivate=" + allowPrivate + "）");
                assertTrue(decision.reason().contains("环回/链路本地"), address + " -> " + decision.reason());
            }
        }
    }

    @Test
    @DisplayName("100.64.0.0/10 不跟着「允许私网」放开：阿里云元数据端点就落在这段里")
    void cgnatIsDeniedEvenWhenPrivateIsAllowed() {
        for (InetAddress address : List.of(v4(100, 100, 100, 200), v4(100, 64, 0, 0), v4(100, 127, 255, 255))) {
            OutboundAddressPolicy.Decision decision = OutboundAddressPolicy.check(address, "target", true);
            assertTrue(!decision.allowed(), address + " 应当被拒");
            assertTrue(decision.reason().contains("运营商级 NAT"), address + " -> " + decision.reason());
            // 这一段不属于「私网那一档」，否则调用方会给出一句「可以开启开关放开」的误导提示
            assertFalse(decision.privateTier(), address + " 的拒绝必须是无条件的");
        }
    }

    @Test
    @DisplayName("掩码边界：100.63.255.255 与 100.128.0.0 在段外，是公网地址")
    void cgnatBoundary() {
        // 写成 /8 或 /16 都会使该测试失败：前者拒绝大量公网地址，后者放行了 100.128 之外的地址
        assertNull(OutboundAddressPolicy.check(v4(100, 63, 255, 255), "target", false).reason());
        assertNull(OutboundAddressPolicy.check(v4(100, 128, 0, 0), "target", false).reason());
    }

    // ================================================================== 只在收紧时拒

    @Test
    @DisplayName("RFC1918：同步侧默认放行（内网是同步主场），收紧后拒且标成私网那一档")
    void siteLocalFollowsTheSwitch() {
        for (InetAddress address : List.of(v4(10, 1, 2, 3), v4(172, 16, 0, 1), v4(192, 168, 1, 10))) {
            assertNull(OutboundAddressPolicy.check(address, "target", true).reason(),
                    address + " 在默认档应当放行");

            OutboundAddressPolicy.Decision tight = OutboundAddressPolicy.check(address, "target", false);
            assertTrue(!tight.allowed(), address + " 在收紧档应当被拒");
            assertTrue(tight.privateTier(),
                    "这条拒绝要能被调用方补上「可显式开启开关」的提示，否则运维看不出该调哪个配置");
        }
    }

    @Test
    @DisplayName("公网地址任何一档都放行")
    void publicAddressesAreAllowed() {
        assertNull(OutboundAddressPolicy.check(v4(8, 8, 8, 8), "target", false).reason());
        assertNull(OutboundAddressPolicy.check(v4(223, 5, 5, 5), "target", true).reason());
    }

    // ================================================================== IPv6

    @Test
    @DisplayName("IPv4 映射的 IPv6 必须按 IPv4 规则重判：否则 ::ffff:169.254.169.254 直接绕过")
    void ipv4MappedV6IsRejudgedAsV4() {
        OutboundAddressPolicy.Decision metadata =
                OutboundAddressPolicy.check(v4Mapped(169, 254, 169, 254), "target", true);
        assertTrue(!metadata.allowed(), "映射地址绕过了整条检查");
        assertTrue(metadata.reason().contains("环回/链路本地"), metadata.reason());

        assertNull(OutboundAddressPolicy.check(v4Mapped(8, 8, 8, 8), "target", true).reason());
        assertTrue(!OutboundAddressPolicy.check(v4Mapped(10, 0, 0, 1), "target", false).allowed(),
                "映射回 IPv4 之后，私网那一档也要照常生效");
    }

    @Test
    @DisplayName("IPv6 唯一本地地址属于私网那一档：开关拨到哪一档都要与 IPv4 的 RFC1918 同构")
    void ipv6Ranges() {
        OutboundAddressPolicy.Decision open = OutboundAddressPolicy.check(v6(0xFC, 0x00), "target", true);
        assertNull(open.reason(), "fc00::/7 在企业内网很常见，跟着开关走才是同步侧该有的强度；"
                + "无条件拒会让报错文案承诺一个开关改了也不生效的放开");

        OutboundAddressPolicy.Decision tight = OutboundAddressPolicy.check(v6(0xFD, 0x12), "target", false);
        assertTrue(!tight.allowed(), "收紧档下 fd00::/8（ULA 的实际使用段）必须被拒");
        assertTrue(tight.privateTier(), tight.reason());

        assertTrue(!OutboundAddressPolicy.check(v6(0xFE, 0x80), "target", true).allowed(),
                "fe80::/10 是链路本地，与 169.254 同一性质，不能跟着开关放开");

        assertNull(OutboundAddressPolicy.check(v6(0x20, 0x01), "target", false).reason(),
                "2001:db8:: 这类可路由地址不该被拒");
    }

    // ================================================================== 多解析结果

    @Test
    @DisplayName("一个主机名的全部解析结果都要过关：只看第一条是经典绕过")
    void everyResolvedAddressMustPass() {
        InetAddress[] split = {v4(8, 8, 8, 8), v4(127, 0, 0, 1)};

        OutboundAddressPolicy.Decision decision = OutboundAddressPolicy.checkAll("tricky.example", split, true);

        assertTrue(!decision.allowed(), "A 记录里同时放一个公网 IP 和一个环回时，客户端挑到哪个全看运气");
        assertTrue(decision.reason().contains("环回/链路本地"), decision.reason());
        assertTrue(OutboundAddressPolicy.checkAll("ok.example", new InetAddress[]{v4(8, 8, 8, 8)}, true).allowed());
    }

    @Test
    @DisplayName("拒绝解析结果为空在这一层算：怎么处置由调用方决定")
    void emptyResolutionIsADenialAtThisLayer() {
        assertTrue(!OutboundAddressPolicy.checkAll("gone.example", new InetAddress[0], true).allowed());
        assertTrue(!OutboundAddressPolicy.checkAll("gone.example", null, true).allowed());
        // 同步侧把解析失败当「暂时解析不出」放行并告警，联邦侧当拒绝——
        // 差异在调用方对空结果的处理上，不在本条规则里（见 SyncEndpointGuardTest）
        assertTrue(OutboundAddressPolicy.checkAll("gone.example", new InetAddress[0], true).reason()
                .contains("无法解析"));
    }

    // ================================================================== 厂商白名单

    @Test
    @DisplayName("白名单按整段后缀匹配：厂商域名作为子串拼接在前后均不通过")
    void vendorWhitelistIsSuffixBasedNotSubstringBased() {
        assertTrue(OutboundAddressPolicy.isTrustedVendorHost("dingtalk.com"));
        assertTrue(OutboundAddressPolicy.isTrustedVendorHost("api.dingtalk.com"));
        assertTrue(OutboundAddressPolicy.isTrustedVendorHost("API.DingTalk.COM."));
        assertTrue(OutboundAddressPolicy.isTrustedVendorHost("qyapi.weixin.qq.com"));

        assertFalse(OutboundAddressPolicy.isTrustedVendorHost("evil-dingtalk.com"),
                "子串匹配会让任何一个注册了 evil-dingtalk.com 的人免检");
        assertFalse(OutboundAddressPolicy.isTrustedVendorHost("dingtalk.com.evil.cn"));
        assertFalse(OutboundAddressPolicy.isTrustedVendorHost("not-dingtalk.com"));
        assertFalse(OutboundAddressPolicy.isTrustedVendorHost(""));
        assertFalse(OutboundAddressPolicy.isTrustedVendorHost(null));
    }

    // ================================================================== 辅助

    private static InetAddress v4(int a, int b, int c, int d) {
        try {
            return InetAddress.getByAddress(new byte[]{(byte) a, (byte) b, (byte) c, (byte) d});
        } catch (UnknownHostException e) {
            throw new AssertionError(e);
        }
    }

    /** {@code ::ffff:a.b.c.d}。 */
    private static InetAddress v4Mapped(int a, int b, int c, int d) {
        try {
            return InetAddress.getByAddress(new byte[]{0, 0, 0, 0, 0, 0, 0, 0, 0, 0, (byte) 0xFF, (byte) 0xFF,
                    (byte) a, (byte) b, (byte) c, (byte) d});
        } catch (UnknownHostException e) {
            throw new AssertionError(e);
        }
    }

    /** 只给前两个字节，其余留零：够定位到 {@code fc00::/7} 与 {@code fe80::/10} 这类前缀段。 */
    private static InetAddress v6(int first, int second) {
        try {
            InetAddress address = InetAddress.getByAddress(new byte[]{
                    (byte) first, (byte) second, 0, 0, 0, 0, 0, 0,
                    0, 0, 0, 0, 0, 0, 0, 1});
            assertTrue(address instanceof Inet6Address, "构造结果必须是 IPv6，否则本用例不构成有效断言");
            return address;
        } catch (UnknownHostException e) {
            throw new AssertionError(e);
        }
    }
}
