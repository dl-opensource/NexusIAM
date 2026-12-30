package com.nexusiam.common.web;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.nexusiam.common.api.ErrorCode;
import com.nexusiam.common.tenant.TenantContext;
import com.nexusiam.common.tenant.TenantQuotaGuard;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.springframework.mock.web.MockFilterChain;
import org.springframework.mock.web.MockHttpServletRequest;
import org.springframework.mock.web.MockHttpServletResponse;

import java.nio.charset.StandardCharsets;
import java.util.Optional;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.ArgumentMatchers.anyLong;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.times;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.verifyNoInteractions;
import static org.mockito.Mockito.when;

/**
 * {@link TenantRateLimitFilter} 的三件事：<b>计谁的额度</b>、<b>什么时候不计数</b>、<b>超限长什么样</b>。
 *
 * <p>第一件是多租户隔离的直接体现：额度只按请求解析出的租户算，平台租户（{@code 0}）一个字节都不计
 * ——平台管理员切入租户 B 操作时请求仍解析在 0 上，于是不占 B 的额度；B 自己的流量也一分不少地计在 B 上。</p>
 *
 * <p>第三件是前端唯一看得见的解释：{@code console/src/api/client.ts} 对非 2xx 也会读 {@code R.message}
 * 并 toast，所以 429 的信封必须是标准 {@code R} 形状，否则用户只会看到一句「网络错误」。</p>
 */
class TenantRateLimitFilterTest {

    private static final long TENANT = 7L;

    private final ObjectMapper objectMapper = new ObjectMapper();
    private final TenantQuotaGuard guard = mock(TenantQuotaGuard.class);

    @AfterEach
    void tearDown() {
        TenantContext.clear();
    }

    private static MockHttpServletRequest request(String method, String uri) {
        MockHttpServletRequest request = new MockHttpServletRequest(method, uri);
        request.setRequestURI(uri);
        return request;
    }

    private static void inTenant(long tenantId) {
        TenantContext.set(TenantContext.Ctx.builder().tenantId(tenantId).tenantCode("acme").build());
    }

    // ============================== 超限 ==============================

    @Test
    @DisplayName("超限：HTTP 429 + 标准 R 信封 + Retry-After，并且绝不把请求交给下游")
    void rejectedRequestsGetA429Envelope() throws Exception {
        inTenant(TENANT);
        when(guard.acquireApiRequest(TENANT))
                .thenReturn(TenantQuotaGuard.ApiQuota.rejected(600, 601, 42));
        TenantRateLimitFilter filter = new TenantRateLimitFilter(Optional.of(guard));

        MockHttpServletResponse response = new MockHttpServletResponse();
        MockFilterChain chain = new MockFilterChain();

        filter.doFilter(request("GET", "/api/v1/users"), response, chain);

        assertEquals(429, response.getStatus(), "配额用尽走 429（Too Many Requests），不是 403");
        assertEquals("42", response.getHeader("Retry-After"),
                "RFC 6585 的重试提示：脚本与网关要能照着退避，而不是盲目重试");
        assertNull(chain.getRequest(), "被限流的请求绝不能进入业务层");

        JsonNode body = objectMapper.readTree(response.getContentAsString(StandardCharsets.UTF_8));
        assertEquals(ErrorCode.QUOTA_EXCEEDED.getCode(), body.get("code").asInt(),
                "错误码必须是 1008：调用方靠它判断「该扩容」，而不是去查权限或网络");
        assertTrue(body.get("message").asText().contains("600"),
                "文案要带上限值，否则用户不知道该把配额调到多少: " + body.get("message").asText());
        assertTrue(body.get("message").asText().contains("42"),
                "还要说多少秒后重试: " + body.get("message").asText());
    }

    // ============================== 放行 ==============================

    @Test
    @DisplayName("未超限：交给下游，并带上 limit / remaining 两项速率头")
    void allowedRequestsPassThroughWithRateHeaders() throws Exception {
        inTenant(TENANT);
        when(guard.acquireApiRequest(TENANT)).thenReturn(TenantQuotaGuard.ApiQuota.allowed(600, 5));
        TenantRateLimitFilter filter = new TenantRateLimitFilter(Optional.of(guard));

        MockHttpServletResponse response = new MockHttpServletResponse();
        MockFilterChain chain = new MockFilterChain();

        filter.doFilter(request("GET", "/api/v1/users"), response, chain);

        assertNotNull(chain.getRequest(), "放行的请求必须交给下游");
        assertEquals(200, response.getStatus());
        assertEquals("600", response.getHeader("X-RateLimit-Limit"));
        assertEquals("595", response.getHeader("X-RateLimit-Remaining"));
    }

    @Test
    @DisplayName("不限（limit = 0）时不写速率头：0 不是「剩余 0 次」的意思")
    void unlimitedRequestsGetNoRateHeaders() throws Exception {
        inTenant(TENANT);
        when(guard.acquireApiRequest(TENANT)).thenReturn(TenantQuotaGuard.ApiQuota.unlimited());
        TenantRateLimitFilter filter = new TenantRateLimitFilter(Optional.of(guard));

        MockHttpServletResponse response = new MockHttpServletResponse();
        MockFilterChain chain = new MockFilterChain();

        filter.doFilter(request("GET", "/api/v1/users"), response, chain);

        assertNotNull(chain.getRequest());
        assertNull(response.getHeader("X-RateLimit-Limit"),
                "0 表示不限，写进速率头会被客户端读成「额度已经用光」");
    }

    // ============================== 不计数 ==============================

    @Test
    @DisplayName("平台租户不计数：平台自己的流量没有可归属的额度")
    void thePlatformTenantIsNotCounted() throws Exception {
        inTenant(TenantContext.PLATFORM_TENANT_ID);
        TenantRateLimitFilter filter = new TenantRateLimitFilter(Optional.of(guard));

        MockFilterChain chain = new MockFilterChain();
        filter.doFilter(request("GET", "/api/v1/users"), new MockHttpServletResponse(), chain);

        assertNotNull(chain.getRequest());
        verifyNoInteractions(guard);
    }

    @Test
    @DisplayName("跨域预检不计数：浏览器自动发的 OPTIONS 不代表一次业务请求")
    void corsPreflightIsNotCounted() throws Exception {
        inTenant(TENANT);
        TenantRateLimitFilter filter = new TenantRateLimitFilter(Optional.of(guard));

        MockFilterChain chain = new MockFilterChain();
        filter.doFilter(request("OPTIONS", "/api/v1/users"), new MockHttpServletResponse(), chain);

        assertNotNull(chain.getRequest());
        verifyNoInteractions(guard);
    }

    @Test
    @DisplayName("不属于对外能力面的路径不计数：探针被限流会让整个平台被摘流量")
    void nonApiPathsAreNotCounted() throws Exception {
        inTenant(TENANT);
        TenantRateLimitFilter filter = new TenantRateLimitFilter(Optional.of(guard));

        for (String uri : new String[]{"/actuator/health", "/index.html", "/assets/app.js", "/favicon.ico"}) {
            MockFilterChain chain = new MockFilterChain();
            filter.doFilter(request("GET", uri), new MockHttpServletResponse(), chain);
            assertNotNull(chain.getRequest(), "被跳过的路径必须放行: " + uri);
        }
        verifyNoInteractions(guard);
    }

    @Test
    @DisplayName("浏览器可达的协议端点一律计数：它们才是最容易被脚本刷的那一类")
    void protocolPathsAreCounted() throws Exception {
        inTenant(TENANT);
        when(guard.acquireApiRequest(TENANT)).thenReturn(TenantQuotaGuard.ApiQuota.allowed(600, 1));
        TenantRateLimitFilter filter = new TenantRateLimitFilter(Optional.of(guard));

        for (String uri : new String[]{"/api/v1/users", "/oauth2/token", "/connect/logout",
                "/saml2/metadata", "/cas/login", "/userinfo", "/.well-known/openid-configuration"}) {
            filter.doFilter(request("POST", uri), new MockHttpServletResponse(), new MockFilterChain());
        }
        verify(guard, times(7)).acquireApiRequest(TENANT);
    }

    @Test
    @DisplayName("两条机器凭据链不在这里计数：此刻租户还是默认租户，计数会归属到无关租户")
    void machineCredentialPathsAreNotCountedBeforeAuthentication() throws Exception {
        inTenant(TENANT);
        TenantRateLimitFilter filter = new TenantRateLimitFilter(Optional.of(guard));

        for (String uri : new String[]{"/open/v1/users", "/scim/v2/Users"}) {
            MockFilterChain chain = new MockFilterChain();
            filter.doFilter(request("POST", uri), new MockHttpServletResponse(), chain);
            assertNotNull(chain.getRequest(), "机器链必须放行到认证环节，配额在那里判: " + uri);
        }
        // 调用方用平台域名、不带 X-Tenant-Code，过滤器解出来的是默认租户而不是凭据所属租户。
        // 在这里计数等于「调用方自己的额度永远不动，默认租户被其他调用方的机器流量耗尽配额」，两头同时错。
        // 真正的计数点是 OpenApiAuthFilter.acquireQuota 与 ScimGuard.requireTenantId。
        verifyNoInteractions(guard);
    }

    // ============================== 故障 ==============================

    @Test
    @DisplayName("守卫缺失或自己抛错都放行：一次商业约束的实现故障不该变成全站 500")
    void aBrokenOrMissingGuardNeverBlocks() throws Exception {
        inTenant(TENANT);

        TenantRateLimitFilter withoutGuard = new TenantRateLimitFilter(Optional.empty());
        MockFilterChain first = new MockFilterChain();
        withoutGuard.doFilter(request("GET", "/api/v1/users"), new MockHttpServletResponse(), first);
        assertNotNull(first.getRequest(), "没有配额实现时应当全部放行");

        when(guard.acquireApiRequest(anyLong())).thenThrow(new IllegalStateException("boom"));
        TenantRateLimitFilter broken = new TenantRateLimitFilter(Optional.of(guard));
        MockFilterChain second = new MockFilterChain();
        broken.doFilter(request("GET", "/api/v1/users"), new MockHttpServletResponse(), second);
        assertNotNull(second.getRequest(), "守卫自己抛错时也要放行");
    }
}
