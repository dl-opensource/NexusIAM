package com.nexusiam.device;

import com.nexusiam.crypto.DataCryptoService;
import jakarta.servlet.http.Cookie;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.springframework.mock.web.MockHttpServletResponse;

import java.time.Duration;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.mockito.Mockito.mock;

/**
 * 设备 cookie 的 Domain 归一化（{@code MockHttpServletResponse}，不起 Spring）。
 *
 * <p>约束为 {@code SESSION_COOKIE_DOMAIN} 配置为 {@code .iam.example.com} 时登录仍然成功。
 * 该值来自 {@code deploy/.env.example} 与 {@code application.yml} 的示例，运维按其填写，
 * 而 Tomcat 的 {@code Rfc6265CookieProcessor.validateDomain} 不接受前导点，
 * 因此在 {@code TrustedDeviceService.writeCookies} 中抛 {@code IllegalArgumentException}。
 * 抛出点位于 {@code LoginOrchestrator.completeLogin} 建立会话之后、记录登录成功之前，
 * 整笔登录返回 500；指纹 cookie 每次登录都写入、与可信设备开关无关，因此受影响的是全部登录。</p>
 *
 * <p>会话 cookie 侧（{@code TenantScopedSessionIdResolver}）已归一化，设备侧必须采用同一规则：
 * 同一配置项的两个消费方行为不一致即为缺陷。</p>
 *
 * <p><b>断言属性值而非不抛异常的原因。</b>{@code MockHttpServletResponse.addCookie}
 * 不执行 Tomcat 的 cookie 处理器，在此透传前导点也不会抛异常。因此本用例校验写出的
 * {@code Domain} 本身：其不带前导点时，真实容器的校验必然通过。</p>
 */
class TrustedDeviceCookieDomainTest {

    private static final Duration MAX_AGE = Duration.ofMinutes(30);

    private final DeviceSecurityProperties properties = new DeviceSecurityProperties();
    private final TrustedDeviceService service = new TrustedDeviceService(
            mock(DataCryptoService.class), mock(DeviceService.class), properties);

    @Test
    @DisplayName("前导点与首尾空白均被去除：可信凭证与指纹两个 cookie 都写出 Domain=iam.example.com")
    void theLeadingDotIsStrippedFromBothCookies() {
        properties.setCookieDomain(" .iam.example.com ");

        MockHttpServletResponse response = new MockHttpServletResponse();
        service.writeCookies(response, "td1-credential", MAX_AGE, "fp-abc");

        assertEquals("iam.example.com", domainOf(response, properties.getTrustedDeviceCookie()),
                "前导点必须去除：Tomcat 的 validateDomain 不接受它，透传会在 addCookie 时抛异常，"
                        + "使整笔登录返回 500，而配置本身无可见异常");
        assertEquals("iam.example.com", domainOf(response, properties.getDeviceFpCookie()),
                "指纹 cookie 与可信设备开关无关、每次登录都写入，遗漏会导致全部登录失败");
    }

    @Test
    @DisplayName("不带前导点的配置原样写出：归一化不改变已正确的部署")
    void aPlainDomainIsLeftAlone() {
        properties.setCookieDomain("iam.example.com");

        MockHttpServletResponse response = new MockHttpServletResponse();
        service.writeCookies(response, "td1-credential", MAX_AGE, "fp-abc");

        assertEquals("iam.example.com", domainOf(response, properties.getTrustedDeviceCookie()));
        assertEquals("iam.example.com", domainOf(response, properties.getDeviceFpCookie()));
    }

    @Test
    @DisplayName("未配置 Domain 时保持 host-only：与既有默认行为一致")
    void withoutDomainTheCookiesStayHostOnly() {
        MockHttpServletResponse response = new MockHttpServletResponse();
        service.writeCookies(response, "td1-credential", MAX_AGE, "fp-abc");

        assertNull(domainOf(response, properties.getTrustedDeviceCookie()),
                "cookie-domain 留空是默认值。无条件写出 Domain 会把所有既有部署的边界"
                        + "从单个主机扩大到整个父域，且并非部署要求");
        assertNull(domainOf(response, properties.getDeviceFpCookie()));
    }

    @Test
    @DisplayName("空白与仅含点的配置等价于未配置，回到 host-only，不写出 Domain= 空值")
    void blankAndDotOnlyValuesFallBackToHostOnly() {
        for (String configured : new String[]{"   ", ".", "..", " . "}) {
            properties.setCookieDomain(configured);

            MockHttpServletResponse response = new MockHttpServletResponse();
            service.writeCookies(response, "td1-credential", MAX_AGE, "fp-abc");

            assertNull(domainOf(response, properties.getTrustedDeviceCookie()),
                    "归一化后为空应等价于未配置（host-only），配置值=[" + configured + "]");
            assertNull(domainOf(response, properties.getDeviceFpCookie()),
                    "配置值=[" + configured + "]");
        }
    }

    @Test
    @DisplayName("清除 cookie 带同一个 Domain：否则带 Domain 的 cookie 无法删除，登出后仍被送回")
    void clearingCarriesTheSameNormalizedDomain() {
        properties.setCookieDomain(".iam.example.com");

        MockHttpServletResponse response = new MockHttpServletResponse();
        service.clearCookies(response);

        assertEquals("iam.example.com", domainOf(response, properties.getTrustedDeviceCookie()),
                "删除同样经过 buildCookie，必须带同一个 Domain："
                        + "否则浏览器中带 Domain 的 cookie 无法删除，下次请求仍会送回");
    }

    @Test
    @DisplayName("只写指纹（未信任设备）时同样归一化：该分支影响全部登录")
    void fingerprintOnlyLoginIsAlsoNormalized() {
        properties.setCookieDomain(".iam.example.com");

        MockHttpServletResponse response = new MockHttpServletResponse();
        // credential 为 null：设备尚未设为可信，completeLogin 仍会写入指纹 cookie
        service.writeCookies(response, null, MAX_AGE, "fp-abc");

        assertNull(response.getCookie(properties.getTrustedDeviceCookie()),
                "无可信凭证时不得写出凭证 cookie");
        assertEquals("iam.example.com", domainOf(response, properties.getDeviceFpCookie()));
    }

    private static String domainOf(MockHttpServletResponse response, String name) {
        Cookie cookie = response.getCookie(name);
        assertNotNull(cookie, "cookie 未写出: " + name);
        return cookie.getDomain();
    }
}