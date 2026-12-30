package com.nexusiam.sync.connector;

import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.util.List;

import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * 同步链路出站地址闸（纯函数，目标一律写字面量 IP，不依赖 DNS）。
 *
 * <p>这一道闸管的是<b>租户管理员能填的</b>那几项：SCIM 的 {@code baseUrl}、CSV 的 {@code fileUrl}、
 * 钉钉飞书企微可配的自建代理地址。没有它，填一个 {@code http://169.254.169.254/latest/meta-data/}
 * 即可使 NexusIAM 代为读取实例凭据，且回显通道已存在——SCIM 连接器会把响应体字段当用户属性带回来。</p>
 *
 * <p>同时固定同步侧与联邦侧的两点<b>刻意</b>差异：私网默认放行（内网是同步的主要目标环境），
 * 以及解析失败放行并告警（离线环境与内网 DNS 里「暂时解析不出」不应变成保存失败）。
 * 地址分档本身由 {@code OutboundAddressPolicyTest} 负责，本类只管这一侧的出口与措辞。</p>
 */
class SyncEndpointGuardTest {

    // ================================================================== 无论如何都拒

    @Test
    @DisplayName("云元数据地址：私网开关开着也拒，因为它不是「内网服务」而是实例凭据")
    void metadataEndpointsAreDeniedOnTheDefaultTier() {
        String aws = SyncEndpointGuard.violation("http://169.254.169.254/latest/meta-data/", true, "baseUrl");
        String aliyun = SyncEndpointGuard.violation("http://100.100.100.200/latest/meta-data/", true, "baseUrl");

        assertNotNull(aws);
        assertNotNull(aliyun);
        assertTrue(aws.contains("SSRF"), aws);
        // 阿里云那一段是运营商级 NAT，不属于「私网那一档」，所以不该带出「可以开启开关」这句提示
        assertTrue(aliyun.contains("运营商级 NAT"), aliyun);
        assertTrue(!aliyun.contains("allow-private-endpoints"), aliyun);
    }

    @Test
    @DisplayName("打到自己身上的 actuator／管理端口：默认档也拒，报错里带上字段名")
    void loopbackIsDeniedOnTheDefaultTier() {
        String reason = SyncEndpointGuard.violation("http://127.0.0.1:9080/actuator/env", true, "fileUrl");

        assertNotNull(reason);
        assertTrue(reason.contains("fileUrl"), "报错要带上字段名，管理员才知道改哪一项: " + reason);
    }

    @Test
    @DisplayName("IPv4 映射写法不是新地址：判据落在解析结果上，不在字面形式上")
    void encodedLoopbackFormsAreDenied() {
        // http://[::ffff:127.0.0.1]/ —— 不 unwrap 回 IPv4 就会被当成一个陌生的 v6 目标放行
        assertNotNull(SyncEndpointGuard.violation("http://[::ffff:127.0.0.1]/x", true, "baseUrl"));
    }

    // ================================================================== 随开关收紧

    @Test
    @DisplayName("内网目标：默认放行，运维显式收紧后才拒，并给出可执行的开关名")
    void privateTargetsFollowTheSwitch() {
        assertNull(SyncEndpointGuard.violation("http://10.20.30.40:8080/scim/v2/Users", true, "baseUrl"),
                "同步的主要对象本来就在企业内网，照搬联邦侧的默认会打断现有部署");

        // 用 https 才能走到「地址」那一档：明文规则排在它前面，http 的目标会先被明文规则拦下
        String tight = SyncEndpointGuard.violation("https://10.20.30.40:8443/scim/v2/Users", false, "baseUrl");

        assertNotNull(tight);
        assertTrue(tight.contains("SSRF"), tight);
        assertTrue(tight.contains("nexusiam.identity-source.allow-private-endpoints"),
                "这一档的拒绝必须告诉运维去调哪个配置: " + tight);
    }

    @Test
    @DisplayName("收紧档同时拒绝 http 明文：这一档的语义是「只信 https 的公网目标」")
    void plaintextIsDeniedOnlyWhenTightened() {
        String plain = SyncEndpointGuard.violation("http://8.8.8.8/scim", false, "baseUrl");

        assertNotNull(plain);
        assertTrue(plain.contains("http 明文"), plain);
        // 被拒的人想要的正是「内网那个 http 地址」，不给出开关名就等于让人去改上游的证书
        assertTrue(plain.contains("allow-private-endpoints"), plain);
        assertNull(SyncEndpointGuard.violation("https://8.8.8.8/scim", false, "baseUrl"));
        assertNull(SyncEndpointGuard.violation("http://8.8.8.8/scim", true, "baseUrl"));
    }

    // ================================================================== 输入形态

    @Test
    @DisplayName("留空即「没有外部目标」：inline 内容的 CSV、内置端点的厂商类型都靠这一条不被拦")
    void blankUrlIsNotATarget() {
        assertNull(SyncEndpointGuard.violation(null, false, "baseUrl"));
        assertNull(SyncEndpointGuard.violation("   ", false, "baseUrl"));
    }

    @Test
    @DisplayName("拒绝非 http/https 协议：该协议不在连接器支持范围内，但可作为探测本机的另一入口")
    void onlyHttpAndHttps() {
        for (String url : List.of("file:///etc/passwd", "gopher://127.0.0.1:6379/", "dict://127.0.0.1:11211/")) {
            String reason = SyncEndpointGuard.violation(url, true, "fileUrl");

            assertNotNull(reason, url);
            assertTrue(reason.contains("http/https"), url + " -> " + reason);
        }
    }

    @Test
    @DisplayName("缺主机名与非法 URL 各自给出对应的说法，别都推给「SSRF 防护」")
    void malformedUrls() {
        assertTrue(SyncEndpointGuard.violation("http://:8080/scim", true, "baseUrl").contains("主机名"));
        assertTrue(SyncEndpointGuard.violation("http://exa mple.com/scim", true, "baseUrl").contains("合法的 URL"));
    }

    @Test
    @DisplayName("内置厂商域名免检：内网代理常把厂商域名解析到内部地址，按地址判会打断正常链路")
    void trustedVendorsBypassTheAddressCheck() {
        // 收紧档下也免检：白名单判在协议与开关之前，否则自建 DNS 把厂商域名指到内网反代就全线失效
        assertNull(SyncEndpointGuard.violation("http://qyapi.weixin.qq.com/cgi-bin/gettoken", false, "baseUrl"));

        // 免检只认主机名：厂商域名出现在路径里，指向的仍然是本机
        assertNotNull(SyncEndpointGuard.violation("http://127.0.0.1/dingtalk.com", true, "baseUrl"),
                "路径里出现厂商域名不该被免检");
        assertNotNull(SyncEndpointGuard.violation("http://evil-dingtalk.com@127.0.0.1/", true, "baseUrl"),
                "把厂商域名写进 userinfo 段是经典绕过写法");
    }

    @Test
    @DisplayName("主机名暂时解析不出：放行并交给真正的连接去报错，比让保存与同步双双失败更准")
    void unresolvableHostIsPassedThrough() {
        // .invalid 是 RFC 2606 保留的「永不解析」顶级域；换成公网地址判定就会引入 DNS 依赖
        assertNull(SyncEndpointGuard.violation("https://nexus-iam-does-not-exist.invalid/scim", false, "baseUrl"),
                "解析失败被当成拒绝的话，离线环境连保存都做不下去");
        // 字面量 IP 不需要解析，因此不受这条豁免影响（见上面几个元数据地址用例）
    }

    // ================================================================== 运行期出口

    @Test
    @DisplayName("运行期出口抛 fatal：地址被拒要中止整轮任务，而不是记成一条记录失败")
    void assertAllowedThrowsFatalConnectorException() {
        ConnectorException error = assertThrows(ConnectorException.class,
                () -> SyncEndpointGuard.assertAllowed("http://169.254.169.254/", true, "baseUrl"));

        assertTrue(error.isFatal(), error.getMessage());
        assertTrue(error.getMessage().contains("baseUrl"), error.getMessage());
    }

    @Test
    @DisplayName("运行期对合法目标不打断：闸只负责拒绝，不应改写请求")
    void assertAllowedPassesLegitTargets() {
        SyncEndpointGuard.assertAllowed("http://10.0.0.7:8080/scim/v2", true, "baseUrl");
        SyncEndpointGuard.assertAllowed(null, true, "baseUrl");
    }
}
