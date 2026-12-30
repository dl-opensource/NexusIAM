package com.nexusiam.common.web;

import com.nexusiam.common.tenant.TenantContext;
import jakarta.servlet.DispatcherType;
import jakarta.servlet.FilterChain;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.util.Optional;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.when;

/**
 * 嵌套调度（错误页转发）不得重解析租户。
 *
 * <p><b>违反该约束会破坏租户隔离，且不易察觉。</b>会话 Cookie 的名称为
 * {@code {前缀}_T{租户id}}，读侧与写侧各自按<b>当时</b>的 {@code TenantContext} 拼接。
 * Spring Boot 的错误页将 SAS 协议端点的失败（{@code response.sendError}）forward 到
 * {@code /error}，而 {@code /error} 的 URI 不含任何租户信号：在转发跳重新解析会使
 * 租户由业务租户降级为平台租户（0），<b>业务租户的会话 id 因此写入
 * {@code NEXUSIAM_SESSION_T0}</b>。浏览器同时持有 {@code _T2} 与 {@code _T0} 两个 Cookie，
 * 值为同一会话 id，形成跨租户共用通道。</p>
 */
class TenantResolveFilterNestedDispatchTest {

    private static final Long SUB_TENANT = 2L;

    private final TenantResolveFilter filter = new TenantResolveFilter(
            Optional.empty(), Optional.empty(), Optional.empty());

    @AfterEach
    void clearContext() {
        TenantContext.clear();
    }

    @Test
    @DisplayName("转发到错误页时沿用外层租户：cookie 读写的名字必须一致")
    void nestedForwardKeepsOuterTenant() throws Exception {
        TenantContext.set(TenantContext.Ctx.builder().tenantId(SUB_TENANT).tenantCode("acme").build());

        filter.doFilterInternal(request(DispatcherType.FORWARD), mock(HttpServletResponse.class),
                mock(FilterChain.class));

        assertThat(TenantContext.tenantId())
                .as("转发那一跳的 URI 不带租户信号，重新解析会把租户降级成平台租户")
                .isEqualTo(SUB_TENANT);
        assertThat(TenantContext.tenantCode()).isEqualTo("acme");
    }

    @Test
    @DisplayName("错误页重入（ERROR 调度）同样沿用外层租户")
    void errorDispatchKeepsOuterTenant() throws Exception {
        TenantContext.set(TenantContext.Ctx.builder().tenantId(SUB_TENANT).tenantCode("acme").build());

        filter.doFilterInternal(request(DispatcherType.ERROR), mock(HttpServletResponse.class),
                mock(FilterChain.class));

        assertThat(TenantContext.tenantId()).isEqualTo(SUB_TENANT);
    }

    @Test
    @DisplayName("初次请求照常解析租户：租户信号缺失时回落平台租户")
    void initialRequestStillResolves() throws Exception {
        HttpServletRequest request = request(DispatcherType.REQUEST);

        filter.doFilterInternal(request, mock(HttpServletResponse.class), mock(FilterChain.class));

        // 三个目录都拿不到租户信号 → 回落平台租户，这是设计意图
        assertThat(TenantContext.tenantId()).isEqualTo(TenantContext.PLATFORM_TENANT_ID);
    }

    private HttpServletRequest request(DispatcherType type) {
        HttpServletRequest request = mock(HttpServletRequest.class);
        when(request.getDispatcherType()).thenReturn(type);
        when(request.getRequestURI()).thenReturn("/error");
        when(request.getHeader(org.mockito.ArgumentMatchers.anyString())).thenReturn(null);
        when(request.getRemoteAddr()).thenReturn("127.0.0.1");
        return request;
    }
}
