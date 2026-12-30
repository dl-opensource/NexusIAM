package com.nexusiam.auth.oidc;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.nexusiam.common.tenant.TenantQuotaGuard;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.springframework.mock.web.MockFilterChain;
import org.springframework.mock.web.MockHttpServletRequest;
import org.springframework.mock.web.MockHttpServletResponse;

import java.nio.charset.StandardCharsets;
import java.util.Base64;
import java.util.Optional;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertSame;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.verifyNoInteractions;
import static org.mockito.Mockito.when;

/**
 * {@link AppRateLimitFilter} 的三件事：<b>计入谁的额度</b>、<b>何时不计数</b>、<b>超限的响应形态</b>。
 *
 * <p>第三件与租户限流刻意不同：这条链上的调用方是 OAuth2 客户端库，不是控制台。
 * 它们按 RFC 6749 §5.2 解析 {@code error} / {@code error_description}，
 * 返回 {@code R} 信封会使它们报「无法解析的响应」。</p>
 *
 * <p>第一件断言的是「归属不明即不计」：解不出 client_id 的请求应由授权服务器返回
 * {@code invalid_client}，在这里被限流会把配置错误伪装成限流。</p>
 */
class AppRateLimitFilterTest {

    private static final String CLIENT_ID = "nxi_crm_web";

    private final ObjectMapper objectMapper = new ObjectMapper();
    private final TenantQuotaGuard guard = mock(TenantQuotaGuard.class);

    private static MockHttpServletRequest tokenRequest() {
        MockHttpServletRequest request = new MockHttpServletRequest("POST", "/oauth2/token");
        request.setRequestURI("/oauth2/token");
        request.setParameter("client_id", CLIENT_ID);
        request.setParameter("grant_type", "client_credentials");
        return request;
    }

    // ============================== 超限 ==============================

    @Test
    @DisplayName("超限：429 + RFC 6749 错误体 + Retry-After，并且绝不把请求交给下游")
    void rejectedRequestsGetAnOAuth2ErrorBody() throws Exception {
        when(guard.acquireAppRequest(CLIENT_ID))
                .thenReturn(TenantQuotaGuard.ApiQuota.rejected(600, 601, 42));
        AppRateLimitFilter filter = new AppRateLimitFilter(Optional.of(guard));
        MockHttpServletResponse response = new MockHttpServletResponse();
        MockFilterChain chain = new MockFilterChain();

        filter.doFilter(tokenRequest(), response, chain);

        assertEquals(429, response.getStatus());
        assertEquals("42", response.getHeader("Retry-After"));
        assertNull(chain.getRequest(), "被拒的请求不该走到授权服务器");

        JsonNode body = objectMapper.readTree(response.getContentAsString(StandardCharsets.UTF_8));
        assertEquals("temporarily_unavailable", body.path("error").asText(),
                "RFC 6749 里唯一表达「服务器暂时处理不了」的错误码");
        String description = body.path("error_description").asText();
        assertTrue(description.contains("600"), "文案要带上上限: " + description);
        assertTrue(description.contains("42"), "文案要带上重试秒数: " + description);
        assertNull(body.get("code"), "这条链上不该出现 R 信封的 code 字段");
    }

    @Test
    @DisplayName("放行时带上 X-RateLimit 两件套，剩余量不会是负数")
    void allowedRequestsCarryTheRateLimitHeaders() throws Exception {
        when(guard.acquireAppRequest(CLIENT_ID))
                .thenReturn(TenantQuotaGuard.ApiQuota.allowed(600, 600));
        AppRateLimitFilter filter = new AppRateLimitFilter(Optional.of(guard));
        MockHttpServletResponse response = new MockHttpServletResponse();
        MockFilterChain chain = new MockFilterChain();

        filter.doFilter(tokenRequest(), response, chain);

        assertEquals(200, response.getStatus());
        assertNotNull(chain.getRequest(), "放行的请求必须继续往下走");
        assertEquals("600", response.getHeader("X-RateLimit-Limit"));
        assertEquals("0", response.getHeader("X-RateLimit-Remaining"));
    }

    @Test
    @DisplayName("不限（上限 0）时不写 X-RateLimit 头：写一个 0 上限会让客户端以为额度已耗尽")
    void unlimitedRequestsCarryNoHeaders() throws Exception {
        when(guard.acquireAppRequest(CLIENT_ID)).thenReturn(TenantQuotaGuard.ApiQuota.unlimited());
        AppRateLimitFilter filter = new AppRateLimitFilter(Optional.of(guard));
        MockHttpServletResponse response = new MockHttpServletResponse();
        MockFilterChain chain = new MockFilterChain();

        filter.doFilter(tokenRequest(), response, chain);

        assertNotNull(chain.getRequest());
        assertNull(response.getHeader("X-RateLimit-Limit"));
        assertNull(response.getHeader("X-RateLimit-Remaining"));
    }

    // ============================== 不计数 ==============================

    @Test
    @DisplayName("解不出 client_id 就不问配额：那是 invalid_client 的活")
    void anUnattributableRequestIsNotCounted() throws Exception {
        AppRateLimitFilter filter = new AppRateLimitFilter(Optional.of(guard));
        MockHttpServletRequest request = new MockHttpServletRequest("POST", "/oauth2/token");
        request.setRequestURI("/oauth2/token");
        MockFilterChain chain = new MockFilterChain();

        filter.doFilter(request, new MockHttpServletResponse(), chain);

        assertNotNull(chain.getRequest());
        verifyNoInteractions(guard);
    }

    @Test
    @DisplayName("同意页与 /userinfo 不计：前者是用户会反复刷新的浏览器页，后者的客户端身份在令牌里")
    void consentAndUserinfoAreExcluded() throws Exception {
        AppRateLimitFilter filter = new AppRateLimitFilter(Optional.of(guard));
        for (String uri : new String[]{"/oauth2/consent", "/userinfo"}) {
            MockHttpServletRequest request = new MockHttpServletRequest("GET", uri);
            request.setRequestURI(uri);
            request.setParameter("client_id", CLIENT_ID);
            MockFilterChain chain = new MockFilterChain();

            filter.doFilter(request, new MockHttpServletResponse(), chain);

            assertNotNull(chain.getRequest(), uri + " 应当直接放行");
        }
        verifyNoInteractions(guard);
    }

    @Test
    @DisplayName("非协议路径不计：本层挂在授权服务器链上，不得把管理接口一并计入")
    void unrelatedPathsAreExcluded() throws Exception {
        AppRateLimitFilter filter = new AppRateLimitFilter(Optional.of(guard));
        MockHttpServletRequest request = new MockHttpServletRequest("GET", "/api/v1/apps");
        request.setRequestURI("/api/v1/apps");
        request.setParameter("client_id", CLIENT_ID);
        MockFilterChain chain = new MockFilterChain();

        filter.doFilter(request, new MockHttpServletResponse(), chain);

        assertNotNull(chain.getRequest());
        verifyNoInteractions(guard);
    }

    @Test
    @DisplayName("模块未装配时全部放行")
    void withoutAGuardEverythingPasses() throws Exception {
        AppRateLimitFilter filter = new AppRateLimitFilter(Optional.empty());
        MockFilterChain chain = new MockFilterChain();

        filter.doFilter(tokenRequest(), new MockHttpServletResponse(), chain);

        assertNotNull(chain.getRequest());
    }

    @Test
    @DisplayName("守卫自己抛异常时放行：一个商业约束的实现出问题不该把令牌签发变成 500")
    void aGuardFailureFailsOpen() throws Exception {
        when(guard.acquireAppRequest(anyString())).thenThrow(new IllegalStateException("boom"));
        AppRateLimitFilter filter = new AppRateLimitFilter(Optional.of(guard));
        MockHttpServletResponse response = new MockHttpServletResponse();
        MockFilterChain chain = new MockFilterChain();

        filter.doFilter(tokenRequest(), response, chain);

        assertNotNull(chain.getRequest());
        assertEquals(200, response.getStatus());
    }

    // ============================== 客户端归属 ==============================

    @Test
    @DisplayName("client_secret_basic 的 client_id 从 Basic 头里解出来，密钥那半段绝不进任何输出")
    void theClientIdComesFromTheBasicHeader() throws Exception {
        when(guard.acquireAppRequest(CLIENT_ID))
                .thenReturn(TenantQuotaGuard.ApiQuota.rejected(10, 11, 5));
        AppRateLimitFilter filter = new AppRateLimitFilter(Optional.of(guard));
        MockHttpServletRequest request = new MockHttpServletRequest("POST", "/oauth2/token");
        request.setRequestURI("/oauth2/token");
        String secret = "super-secret-value";
        request.addHeader("Authorization", "Basic " + Base64.getEncoder()
                .encodeToString((CLIENT_ID + ":" + secret).getBytes(StandardCharsets.UTF_8)));
        MockHttpServletResponse response = new MockHttpServletResponse();

        filter.doFilter(request, response, new MockFilterChain());

        verify(guard).acquireAppRequest(CLIENT_ID);
        assertTrue(!response.getContentAsString(StandardCharsets.UTF_8).contains(secret),
                "客户端密钥绝不能出现在响应里");
    }

    @Test
    @DisplayName("捕获的上下文挂在 request 上，观测层随后复用同一份，不必再解一次 Basic 头")
    void theContextIsStashedForTheObservationFilter() throws Exception {
        when(guard.acquireAppRequest(CLIENT_ID)).thenReturn(TenantQuotaGuard.ApiQuota.unlimited());
        AppRateLimitFilter filter = new AppRateLimitFilter(Optional.of(guard));
        MockHttpServletRequest request = tokenRequest();

        filter.doFilter(request, new MockHttpServletResponse(), new MockFilterChain());

        Object stashed = request.getAttribute(OidcRequestContext.ATTRIBUTE);
        assertTrue(stashed instanceof OidcRequestContext);
        assertEquals(CLIENT_ID, ((OidcRequestContext) stashed).clientId());
        assertSame(stashed, OidcRequestContext.captureOrReuse(request), "第二次必须是同一份实例");
    }

    @Test
    @DisplayName("带上下文路径的部署上仍识别端点：判定用 endsWith 而不是 equals")
    void aContextPathDoesNotBreakEndpointMatching() throws Exception {
        when(guard.acquireAppRequest(CLIENT_ID))
                .thenReturn(TenantQuotaGuard.ApiQuota.rejected(10, 11, 5));
        AppRateLimitFilter filter = new AppRateLimitFilter(Optional.of(guard));
        MockHttpServletRequest request = new MockHttpServletRequest("POST", "/iam/oauth2/token");
        request.setRequestURI("/iam/oauth2/token");
        request.setParameter("client_id", CLIENT_ID);
        MockHttpServletResponse response = new MockHttpServletResponse();

        filter.doFilter(request, response, new MockFilterChain());

        assertEquals(429, response.getStatus());
        verify(guard, never()).acquireApiRequest(org.mockito.ArgumentMatchers.anyLong());
    }
}