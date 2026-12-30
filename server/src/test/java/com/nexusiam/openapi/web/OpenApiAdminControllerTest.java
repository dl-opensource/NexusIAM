package com.nexusiam.openapi.web;

import com.nexusiam.app.dto.AppQuery;
import com.nexusiam.app.entity.AppEntity;
import com.nexusiam.app.service.AppService;
import com.nexusiam.app.vo.AppListVO;
import com.nexusiam.common.api.PageResult;
import com.nexusiam.common.api.R;
import com.nexusiam.common.tenant.TenantContext;
import com.nexusiam.identity.principal.UserPrincipal;
import com.nexusiam.openapi.catalog.FactoryApiCatalog;
import com.nexusiam.openapi.dto.OpenApiGrantSaveRequest;
import com.nexusiam.openapi.service.OpenApiCustomService;
import com.nexusiam.openapi.service.OpenApiDocBuilder;
import com.nexusiam.openapi.service.OpenApiGrantService;
import com.nexusiam.openapi.vo.OpenApiAppGrantVO;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.core.context.SecurityContextHolder;

import java.util.List;
import java.util.Map;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyList;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

/**
 * 开放 API 管理端点必须按应用自身的租户读写授权，而非按当前登录上下文。
 *
 * <p>两条路径在此分叉：平台管理员可以用 {@code query.tenantId} 查看其他租户的应用
 * （{@code AppService.resolveTenantScope} 对其放行），但上下文租户仍为 0。
 * 授权码若跟随上下文，列表会显示为无任何授权，随后的保存又会把行写到
 * {@code tenant_id = 0}，应用真实租户下查不到该行，而控制台表现为保存成功、
 * 列表为空、调用 403。该类保存成功但未生效的故障难以自查，因为每一步都返回 200。</p>
 */
class OpenApiAdminControllerTest {

    private static final long PLATFORM = TenantContext.PLATFORM_TENANT_ID;
    private static final long ACME = 7L;
    private static final long BETA = 8L;
    private static final long ACME_APP = 100L;
    private static final long BETA_APP = 200L;

    private AppService appService;
    private OpenApiGrantService grantService;
    private OpenApiAdminController controller;

    @BeforeEach
    void setUp() {
        appService = mock(AppService.class);
        grantService = mock(OpenApiGrantService.class);
        controller = new OpenApiAdminController(mock(FactoryApiCatalog.class), grantService,
                mock(OpenApiCustomService.class), mock(OpenApiDocBuilder.class), appService);
        asPlatformAdmin();
    }

    @AfterEach
    void tearDown() {
        SecurityContextHolder.clearContext();
        TenantContext.clear();
    }

    @Test
    @DisplayName("平台管理员跨租户列应用时，授权码按每一行自身的 tenant_id 取")
    void appsReadGrantsFromEachRowsOwnTenant() {
        when(appService.page(any())).thenReturn(PageResult.of(
                List.of(app(ACME_APP, ACME), app(BETA_APP, BETA)), 2, 1, 20));
        when(grantService.codesByApp(ACME)).thenReturn(Map.of(ACME_APP, List.of("directory:user:read")));
        when(grantService.codesByApp(BETA)).thenReturn(Map.of(BETA_APP, List.of("user:read")));

        R<PageResult<OpenApiAppGrantVO>> result = controller.apps(queryOf(ACME));

        assertEquals(List.of("directory:user:read"),
                result.getData().getRecords().get(0).getPermissionCodes(),
                "用上下文租户查询会将该行显示为无任何授权");
        assertEquals(List.of("user:read"), result.getData().getRecords().get(1).getPermissionCodes());
        verify(grantService, never()).codesByApp(PLATFORM);
    }

    @Test
    @DisplayName("保存授权写到应用自身的 tenant_id：写到上下文 0 时调用方查不到该行")
    void saveGrantsWritesUnderTheAppsTenant() {
        when(appService.require(ACME_APP)).thenReturn(entity(ACME_APP, ACME));
        when(grantService.replace(eq(ACME), eq(ACME_APP), anyList(), anyString()))
                .thenReturn(List.of("directory:user:read"));

        controller.saveGrants(ACME_APP, requestOf(List.of("directory:user:read")));

        verify(grantService).replace(ACME, ACME_APP, List.of("directory:user:read"), "root");
        verify(grantService, never()).replace(eq(PLATFORM), any(), anyList(), anyString());
    }

    @Test
    @DisplayName("单独查询授权同样按应用租户：否则抽屉中打开任何应用都为空")
    void grantsAreReadUnderTheAppsTenant() {
        when(appService.require(ACME_APP)).thenReturn(entity(ACME_APP, ACME));
        when(grantService.codesOf(ACME, ACME_APP)).thenReturn(new java.util.LinkedHashSet<>(
                List.of("directory:user:read")));

        List<String> codes = controller.grants(ACME_APP).getData();

        assertEquals(List.of("directory:user:read"), codes);
        verify(grantService, never()).codesOf(eq(PLATFORM), any());
    }

    @Test
    @DisplayName("应用列表为空时不查询任何一组授权，避免无意义查询")
    void anEmptyPageQueriesNoGrants() {
        when(appService.page(any())).thenReturn(PageResult.of(List.of(), 0, 1, 20));

        R<PageResult<OpenApiAppGrantVO>> result = controller.apps(null);

        assertTrue(result.getData().getRecords().isEmpty());
        verify(grantService, never()).codesByApp(any());
    }

    private static void asPlatformAdmin() {
        TenantContext.set(TenantContext.Ctx.builder().tenantId(PLATFORM).platformAdmin(true).build());
        UserPrincipal principal = UserPrincipal.builder()
                .id(1L)
                .tenantId(PLATFORM)
                .username("root")
                .platformAdmin(true)
                .permissionCodes(List.of("openapi:read", "openapi:write"))
                .build();
        SecurityContextHolder.getContext().setAuthentication(
                new UsernamePasswordAuthenticationToken(principal, null, principal.getAuthorities()));
    }

    private static AppQuery queryOf(Long tenantId) {
        AppQuery query = new AppQuery();
        query.setTenantId(tenantId);
        return query;
    }

    private static AppListVO app(long id, long tenantId) {
        AppListVO vo = new AppListVO();
        vo.setId(id);
        vo.setTenantId(tenantId);
        vo.setCode("app-" + id);
        vo.setName("应用 " + id);
        vo.setProtocol("OIDC");
        vo.setStatus("ACTIVE");
        return vo;
    }

    private static AppEntity entity(long id, long tenantId) {
        AppEntity entity = new AppEntity();
        entity.setId(id);
        entity.setTenantId(tenantId);
        return entity;
    }

    private static OpenApiGrantSaveRequest requestOf(List<String> codes) {
        OpenApiGrantSaveRequest request = new OpenApiGrantSaveRequest();
        request.setPermissionCodes(codes);
        return request;
    }
}
