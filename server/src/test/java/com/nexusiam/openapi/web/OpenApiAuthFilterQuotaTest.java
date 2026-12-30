package com.nexusiam.openapi.web;

import com.fasterxml.jackson.databind.ObjectMapper;
import com.nexusiam.common.api.ErrorCode;
import com.nexusiam.common.tenant.TenantContext;
import com.nexusiam.common.tenant.TenantQuotaGuard;
import com.nexusiam.openapi.service.OpenApiTokenService;
import com.nexusiam.openapi.support.OpenApiPrincipal;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.springframework.mock.web.MockFilterChain;
import org.springframework.mock.web.MockHttpServletRequest;
import org.springframework.mock.web.MockHttpServletResponse;
import org.springframework.security.core.context.SecurityContextHolder;

import java.util.Optional;
import java.util.Set;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.ArgumentMatchers.anyLong;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.verifyNoInteractions;
import static org.mockito.Mockito.when;

/**
 * 开放 API 的租户配额归属（纯 Mockito）。
 *
 * <p>本类约束一个<b>不报错</b>的缺陷：机器调用方使用平台域名、不带 {@code X-Tenant-Code}，
 * {@code TenantResolveFilter} 为该请求填入<b>默认租户</b>，真实归属需由令牌反查得出。
 * 配额若在认证之前判定，计数会记到默认租户上：调用方自身额度不减少（实际不受限），
 * 默认租户却被其他调用方的机器流量占满（跨租户拒绝服务）。两侧同时错误且均不抛异常。</p>
 */
class OpenApiAuthFilterQuotaTest {

    /** TenantResolveFilter 为平台域名机器调用方填入的占位租户。 */
    private static final long DEFAULT_TENANT = 1L;
    /** 由令牌反查得出的应用真实所属租户。 */
    private static final long CALLER_TENANT = 7L;
    private static final String TOKEN = "tok";

    private OpenApiTokenService tokenService;
    private TenantQuotaGuard guard;
    private MockHttpServletRequest request;
    private MockHttpServletResponse response;

    @BeforeEach
    void setUp() {
        tokenService = mock(OpenApiTokenService.class);
        guard = mock(TenantQuotaGuard.class);
        when(tokenService.authenticate(TOKEN)).thenReturn(new OpenApiPrincipal(
                CALLER_TENANT, "acme", 31L, "portal", "Portal", "client-abc", "OIDC", Set.of("user:read")));

        TenantContext.clear();
        SecurityContextHolder.clearContext();
        TenantContext.set(TenantContext.Ctx.builder().tenantId(DEFAULT_TENANT).tenantCode("default").build());

        request = new MockHttpServletRequest("GET", "/open/v1/users");
        request.setRequestURI("/open/v1/users");
        request.addHeader("Authorization", "Bearer " + TOKEN);
        response = new MockHttpServletResponse();
    }

    @AfterEach
    void tearDown() {
        TenantContext.clear();
        SecurityContextHolder.clearContext();
    }

    @Test
    @DisplayName("配额记到凭据所属租户，不记到过滤器填入的默认租户")
    void quotaIsChargedToTheCredentialsTenant() throws Exception {
        when(guard.acquireApiRequest(CALLER_TENANT)).thenReturn(TenantQuotaGuard.ApiQuota.allowed(600, 1));
        MockFilterChain chain = new MockFilterChain();

        filter(Optional.of(guard)).doFilter(request, response, chain);

        assertNotNull(chain.getRequest(), "额度充足时必须放行到调度器");
        verify(guard).acquireApiRequest(CALLER_TENANT);
        verify(guard, never()).acquireApiRequest(DEFAULT_TENANT);
        assertEquals("600", response.getHeader("X-RateLimit-Limit"));
        assertEquals("599", response.getHeader("X-RateLimit-Remaining"));
        assertEquals(DEFAULT_TENANT, TenantContext.tenantId(), "请求结束后必须恢复原上下文");
    }

    @Test
    @DisplayName("配额已满：429 + Retry-After，请求不进入调度器")
    void exhaustedQuotaReturns429BeforeDispatch() throws Exception {
        when(guard.acquireApiRequest(CALLER_TENANT))
                .thenReturn(TenantQuotaGuard.ApiQuota.rejected(600, 601, 42));
        MockFilterChain chain = new MockFilterChain();

        filter(Optional.of(guard)).doFilter(request, response, chain);

        assertNull(chain.getRequest(), "超限请求不该进入业务逻辑");
        assertEquals(429, response.getStatus());
        assertEquals("42", response.getHeader("Retry-After"), "RFC 6585：脚本与网关按该值退避");
        assertTrue(response.getContentAsString().contains(String.valueOf(ErrorCode.QUOTA_EXCEEDED.getCode())),
                response.getContentAsString());
        assertEquals(DEFAULT_TENANT, TenantContext.tenantId(), "拒绝路径同样要恢复原上下文");
    }

    @Test
    @DisplayName("配额实现缺失或自身抛异常均放行：商业约束不应使开放 API 返回 500")
    void aMissingOrBrokenGuardNeverBlocks() throws Exception {
        MockFilterChain withoutGuard = new MockFilterChain();
        filter(Optional.empty()).doFilter(request, response, withoutGuard);
        assertNotNull(withoutGuard.getRequest());
        verifyNoInteractions(guard);

        when(guard.acquireApiRequest(anyLong())).thenThrow(new IllegalStateException("boom"));
        MockFilterChain broken = new MockFilterChain();
        filter(Optional.of(guard)).doFilter(request, response, broken);
        assertNotNull(broken.getRequest(), "守卫自身抛异常时也要放行");
    }

    private OpenApiAuthFilter filter(Optional<TenantQuotaGuard> quotaGuard) {
        return new OpenApiAuthFilter(tokenService, new ObjectMapper(), quotaGuard);
    }
}