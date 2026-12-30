package com.nexusiam.auth.security;

import com.nexusiam.common.tenant.TenantContext;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.springframework.mock.web.MockHttpServletRequest;
import org.springframework.mock.web.MockHttpServletResponse;
import org.springframework.security.authentication.InsufficientAuthenticationException;
import org.springframework.security.web.savedrequest.HttpSessionRequestCache;
import org.springframework.web.util.UriComponentsBuilder;

import java.util.List;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * {@link SpaAuthenticationEntryPoint} 的跳转地址必须带上租户（{@code MockHttpServletRequest}，不起 Spring）。
 *
 * <p>本类断言跳转地址携带租户这一半。另一半（按 {@code client_id} 解析出租户）由
 * {@code TenantResolveFilterTest} 覆盖；本类验证解析结果被传递到浏览器。
 * 缺少它时浏览器落在裸 {@code /login} 上，前端推导不出租户，axios 拦截器不设置
 * {@code X-Tenant-Code}，登录即对<b>默认租户</b>执行严格的按租户 {@code findByLoginId}，
 * 租户 B 的用户收到「用户不存在」，而该账号确实存在。</p>
 */
class SpaAuthenticationEntryPointTenantTest {

    private static final String LOGIN_URL = "https://console.example.com/login";

    private final SpaAuthenticationEntryPoint entryPoint = new SpaAuthenticationEntryPoint(LOGIN_URL);

    @AfterEach
    void tearDown() {
        TenantContext.clear();
    }

    @Test
    @DisplayName("没有 saved request 时也要带上 tenant：登录页得知道该显示哪个租户的品牌与表单")
    void theTenantIsCarriedEvenWithoutASavedRequest() {
        givenTenant("acme");

        String location = commence("/oauth2/authorize", null);

        assertEquals(LOGIN_URL + "?tenant=acme", location);
    }

    @Test
    @DisplayName("有 saved request 时 redirect 与 tenant 两个参数都在，且 tenant 只有一个")
    void bothRedirectAndTenantAreCarried() {
        givenTenant("acme");

        String location = commence("/oauth2/authorize", "client_id=app-b&response_type=code");

        assertNotNull(location);
        assertTrue(location.startsWith(LOGIN_URL + "?redirect="), "redirect 参数必须还在: " + location);
        assertTrue(location.endsWith("&tenant=acme"), "tenant 要续在 redirect 之后: " + location);
        assertEquals(List.of("acme"), tenantParams(location));
        assertEquals(2, UriComponentsBuilder.fromHttpUrl(location).build().getQueryParams().size(),
                "只该有 redirect 与 tenant 两个参数，实际=" + location);
    }

    @Test
    @DisplayName("平台上下文没有租户编码：不拼空的 tenant=，跳转地址与改动前逐字相同")
    void noTenantMeansNoParameter() {
        assertEquals(LOGIN_URL, commence("/oauth2/authorize", null));
    }

    private String commence(String uri, String queryString) {
        MockHttpServletRequest request = new MockHttpServletRequest("GET", uri);
        if (queryString != null) {
            request.setQueryString(queryString);
            // 与生产一致：ExceptionTranslationFilter 先存请求，再交给 entry point
            new HttpSessionRequestCache().saveRequest(request, new MockHttpServletResponse());
        }
        MockHttpServletResponse response = new MockHttpServletResponse();
        try {
            entryPoint.commence(request, response, new InsufficientAuthenticationException("需要登录"));
        } catch (Exception e) {
            throw new IllegalStateException(e);
        }
        return response.getRedirectedUrl();
    }

    private static List<String> tenantParams(String url) {
        return UriComponentsBuilder.fromHttpUrl(url).build().getQueryParams().getOrDefault("tenant", List.of());
    }

    private static void givenTenant(String code) {
        TenantContext.Ctx ctx = TenantContext.Ctx.builder().tenantId(7L).build();
        ctx.setTenantCode(code);
        TenantContext.set(ctx);
    }
}
