package com.nexusiam.mfa.impl;

import com.nexusiam.common.tenant.TenantResolver;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.springframework.mock.web.MockHttpServletRequest;
import org.springframework.test.util.ReflectionTestUtils;
import org.springframework.web.context.request.RequestContextHolder;
import org.springframework.web.context.request.ServletRequestAttributes;

import java.util.Optional;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

/**
 * 子域入口下 WebAuthn Origin 的判定规则（纯 Mockito，不起 Spring 容器）。
 *
 * <p>固定的约束：从 {@code https://sxu.{基域}} 登录后在个人设置里创建 Passkey 必须成功。
 * 允许集合只含 {@code nexusiam.base-url} 一个 origin 时，租户子域不在集合内，
 * webauthn4j 报 {@code The collectedClientData 'https://sxu.iam.example.com' origin doesn't match
 * any of the preconfigured server origin}，与部署文档「rp-id 设为父域后子域可用」的约定不一致。</p>
 *
 * <p>同时固定不得放宽的一侧：域外主机、以及域内但解析不到任何租户的主机，都必须被丢弃，
 * 否则支持子域会同时允许任意主机注册凭据。</p>
 */
class WebAuthnOriginResolverTest {

    private static final String BASE_URL = "https://iam.example.com";
    private static final String RP_ID = "iam.example.com";

    private TenantResolver tenantResolver;
    private WebAuthnOriginResolver resolver;

    @BeforeEach
    void setUp() {
        tenantResolver = mock(TenantResolver.class);
        resolver = new WebAuthnOriginResolver(tenantResolver);
        ReflectionTestUtils.setField(resolver, "baseUrl", BASE_URL);
    }

    @AfterEach
    void tearDown() {
        RequestContextHolder.resetRequestAttributes();
    }

    // ============================== 子域 origin 必须被接受 ==============================

    @Test
    @DisplayName("租户子域的 Origin 被接受：主域注册的 Passkey 才可能在子域用得上")
    void tenantSubdomainOriginIsAccepted() {
        bindRequest("Origin", "https://sxu.iam.example.com", null);
        when(tenantResolver.resolveByDomain("sxu.iam.example.com"))
                .thenReturn(Optional.of(tenant(3L, "sxu")));

        assertEquals("https://sxu.iam.example.com", resolver.resolve(RP_ID),
                "依赖域是父域、主机又确实解析到租户时，这个 origin 必须进允许集合。"
                        + "否则子域登录后创建 Passkey 会被 webauthn4j 判为 origin 不匹配");
    }

    @Test
    @DisplayName("基址自身仍然被接受，且不必回查租户")
    void baseHostOriginIsAccepted() {
        bindRequest("Origin", BASE_URL, null);

        assertEquals(BASE_URL, resolver.resolve(RP_ID));
        verify(tenantResolver, never()).resolveByDomain(anyString());
    }

    @Test
    @DisplayName("开发环境的端口被保留：Origin 的语义是 scheme + host + port 三段")
    void portIsPreserved() {
        ReflectionTestUtils.setField(resolver, "baseUrl", "http://localhost:8080");
        bindRequest("Origin", "http://localhost:5173", null);

        assertEquals("http://localhost:5173", resolver.resolve("localhost"),
                "移除端口会把开发机的 Vite 端口误判成另一个来源");
    }

    @Test
    @DisplayName("Origin 头缺失时回落到 Referer，并只取前两段")
    void refererFallbackStripsPath() {
        bindRequest(null, null, "https://sxu.iam.example.com/t/sxu/login?tab=passkey");
        when(tenantResolver.resolveByDomain("sxu.iam.example.com"))
                .thenReturn(Optional.of(tenant(3L, "sxu")));

        assertEquals("https://sxu.iam.example.com", resolver.resolve(RP_ID),
                "代理改写掉 Origin 的部署只留下 Referer，此时不能直接放弃判定");
    }

    // ============================== 不得放宽的边界 ==============================

    @Test
    @DisplayName("依赖域之外的 Origin 一律不接受（即使其形式上属于某个租户）")
    void originOutsideRpIdIsRejected() {
        bindRequest("Origin", "https://hzy.evil.com", null);
        when(tenantResolver.resolveByDomain("hzy.evil.com"))
                .thenReturn(Optional.of(tenant(9L, "hzy")));

        assertNull(resolver.resolve(RP_ID),
                "域外主机即使能在租户表里对上号，浏览器也不会给它创建该 rpId 的凭据；"
                        + "放进来只会掩盖一处配置错误");
        verify(tenantResolver, never()).resolveByDomain(anyString());
    }

    @Test
    @DisplayName("依赖域之下但解析不到租户的主机不接受：Host 头是调用方可控的")
    void unknownHostUnderRpIdIsRejected() {
        bindRequest("Origin", "https://ghost.iam.example.com", null);
        when(tenantResolver.resolveByDomain("ghost.iam.example.com")).thenReturn(Optional.empty());

        assertNull(resolver.resolve(RP_ID), "子域回落失败时这个 origin 不该进允许集合");
    }

    @Test
    @DisplayName("后缀相似不等于子域：eviliam.example.com 不是 iam.example.com 的子域")
    void lookalikeSuffixIsNotASubdomain() {
        assertTrue(WebAuthnOriginResolver.underRpId("iam.example.com", RP_ID));
        assertTrue(WebAuthnOriginResolver.underRpId("sxu.iam.example.com", RP_ID));
        assertFalse(WebAuthnOriginResolver.underRpId("eviliam.example.com", RP_ID),
                "字符串 endsWith(\"iam.example.com\") 会把这个域名也算进来，必须按带点的后缀比");
    }

    @Test
    @DisplayName("没有请求上下文时返回 null，不抛异常")
    void noRequestContextYieldsNull() {
        assertNull(resolver.resolve(RP_ID),
                "WebAuthn 也可能在非 Web 线程被调用；此时退回「只看配置」的旧行为即可");
    }

    @Test
    @DisplayName("非 http(s) 的 Origin 被忽略")
    void nonHttpSchemeIsIgnored() {
        bindRequest("Origin", "file://sxu.iam.example.com", null);

        assertNull(resolver.resolve(RP_ID));
    }

    // ============================== helpers ==============================

    private static void bindRequest(String originHeader, String originValue, String referer) {
        MockHttpServletRequest request = new MockHttpServletRequest("POST", "/api/v1/mfa/webauthn/register/complete");
        if (originHeader != null && originValue != null) {
            request.addHeader(originHeader, originValue);
        }
        if (referer != null) {
            request.addHeader("Referer", referer);
        }
        RequestContextHolder.setRequestAttributes(new ServletRequestAttributes(request));
    }

    private static TenantResolver.TenantInfo tenant(Long id, String code) {
        return new TenantResolver.TenantInfo(id, code, code, "ACTIVE", false);
    }
}
