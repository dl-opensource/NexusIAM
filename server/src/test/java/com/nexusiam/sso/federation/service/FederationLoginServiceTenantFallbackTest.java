package com.nexusiam.sso.federation.service;

import com.nexusiam.audit.AuditService;
import com.nexusiam.auth.LoginOrchestrator;
import com.nexusiam.authz.spi.AuthorizationQueryPort;
import com.nexusiam.common.api.BizException;
import com.nexusiam.common.api.ErrorCode;
import com.nexusiam.common.event.IdentityEventPublisher;
import com.nexusiam.common.tenant.TenantContext;
import com.nexusiam.common.tenant.TenantResolver;
import com.nexusiam.device.DeviceService;
import com.nexusiam.identity.service.OrgService;
import com.nexusiam.identity.service.PasswordService;
import com.nexusiam.identity.service.UserService;
import com.nexusiam.identity.spi.UserDirectoryPort;
import com.nexusiam.sso.federation.provider.ProviderRegistry;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.util.List;
import java.util.Optional;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.ArgumentMatchers.anyLong;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

/**
 * 出站联邦端点在<b>没有显式租户参数</b>时的租户来源（纯 Mockito，无 Spring / 无 DB）。
 *
 * <p>覆盖 {@code providers(tenantCode)} 这一条最短路径：它只经过 {@code resolveTenant} 与
 * {@code idpService.publicProviders}，没有重定向、没有 state、没有上游 HTTP，
 * 因此断言可以直接落在「最终用哪个租户编码去取按钮列表」上。</p>
 *
 * <p>该路径需要单独覆盖的原因：登录页发出 {@code GET /sso/upstream/providers} 时，
 * 品牌快照尚未返回，前端<b>无法得知</b>自己的租户编码，所以这个请求天然不带 {@code tenant} 参数。
 * 在 {@code /t/{code}} 这种路径式租户入口下，如果这里不回落 {@code TenantContext}，
 * 就会渲染出<b>默认租户</b>的第三方登录按钮；用户点击后 state 记录把他绑定到错误的租户，
 * 界面上不报错、日志里不留痕。</p>
 */
class FederationLoginServiceTenantFallbackTest {

    private static final Long CONTEXT_TENANT_ID = 42L;
    private static final String CONTEXT_TENANT_CODE = "acme";
    private static final String DEFAULT_TENANT_CODE = "default";

    private UpstreamIdpService idpService;
    private TenantResolver tenantResolver;
    private FederationLoginService service;

    /**
     * 全部依赖都给类型化 mock（不给 null）：将来谁调整了字段声明顺序，
     * 这里会直接编译失败，而不是静默错位之后在别的测试里以 NPE 的形式冒出来。
     */
    @BeforeEach
    void setUp() {
        idpService = mock(UpstreamIdpService.class);
        UserLinkService userLinkService = mock(UserLinkService.class);
        FederationStateService stateService = mock(FederationStateService.class);
        FederationRedirectGuard redirectGuard = mock(FederationRedirectGuard.class);
        ProviderRegistry providerRegistry = mock(ProviderRegistry.class);
        tenantResolver = mock(TenantResolver.class);
        UserDirectoryPort userDirectory = mock(UserDirectoryPort.class);
        UserService userService = mock(UserService.class);
        OrgService orgService = mock(OrgService.class);
        PasswordService passwordService = mock(PasswordService.class);
        DeviceService deviceService = mock(DeviceService.class);
        LoginOrchestrator loginOrchestrator = mock(LoginOrchestrator.class);
        AuthorizationQueryPort authorizationQueryPort = mock(AuthorizationQueryPort.class);
        AuditService auditService = mock(AuditService.class);
        FederationAnonymousRateLimiter anonymousRateLimiter = mock(FederationAnonymousRateLimiter.class);
        service = new FederationLoginService(idpService, userLinkService, stateService, redirectGuard,
                providerRegistry, tenantResolver, userDirectory, userService, orgService, passwordService,
                deviceService, loginOrchestrator, authorizationQueryPort, auditService,
                mock(IdentityEventPublisher.class), anonymousRateLimiter);

        when(idpService.publicProviders(anyString())).thenReturn(List.of());
        when(tenantResolver.resolveByCode(CONTEXT_TENANT_CODE))
                .thenReturn(Optional.of(tenant(CONTEXT_TENANT_ID, CONTEXT_TENANT_CODE, "ACTIVE")));
        when(tenantResolver.resolveById(CONTEXT_TENANT_ID))
                .thenReturn(Optional.of(tenant(CONTEXT_TENANT_ID, CONTEXT_TENANT_CODE, "ACTIVE")));
        when(tenantResolver.resolveDefault())
                .thenReturn(Optional.of(tenant(7L, DEFAULT_TENANT_CODE, "ACTIVE")));
    }

    @AfterEach
    void tearDown() {
        TenantContext.clear();
    }

    @Test
    @DisplayName("显式 tenant 参数优先：查询参数是唯一能在上游授权页整页跳转里活下来的载体")
    void explicitTenantCodeWins() {
        TenantContext.set(ctx(99L, "somewhere-else"));

        service.providers(CONTEXT_TENANT_CODE);

        verify(idpService).publicProviders(CONTEXT_TENANT_CODE);
        verify(tenantResolver).resolveByCode(CONTEXT_TENANT_CODE);
        // 显式指名了就不该再去问上下文或默认租户：两者给出不同答案时必须以参数为准
        verify(tenantResolver, never()).resolveById(anyLong());
        verify(tenantResolver, never()).resolveDefault();
    }

    @Test
    @DisplayName("没有 tenant 参数时用上下文里的租户——路径式入口的第三方按钮靠这一层")
    void blankTenantCodeFallsBackToTheContextTenant() {
        TenantContext.set(ctx(CONTEXT_TENANT_ID, CONTEXT_TENANT_CODE));

        service.providers(null);

        verify(tenantResolver).resolveById(CONTEXT_TENANT_ID);
        verify(idpService).publicProviders(CONTEXT_TENANT_CODE);
        verify(tenantResolver, never()).resolveDefault();
    }

    @Test
    @DisplayName("空白字符串等同于没传：前端拿不到品牌快照时发的就是空值")
    void blankStringIsTreatedAsAbsent() {
        TenantContext.set(ctx(CONTEXT_TENANT_ID, CONTEXT_TENANT_CODE));

        service.providers("   ");

        verify(idpService).publicProviders(CONTEXT_TENANT_CODE);
        verify(tenantResolver, never()).resolveByCode(anyString());
    }

    @Test
    @DisplayName("上下文是平台级（tenant_id = 0）时回落默认租户，而不是拿 0 去查")
    void platformLevelContextFallsBackToDefaultTenant() {
        TenantContext.set(ctx(TenantContext.PLATFORM_TENANT_ID, null));

        service.providers(null);

        verify(tenantResolver).resolveDefault();
        verify(idpService).publicProviders(DEFAULT_TENANT_CODE);
        // tenant_id = 0 是平台级伪租户，nxi_tenant 里没有它这一行，拿 0 去查永远查不到。
        // 缺少这个守卫时端点也不会失败——resolveById(0) 落空之后 `.or(resolveDefault)` 仍能兜底，
        // 但那是靠兜底链掩盖一次注定失败的查询，并额外占用一条 15s 负缓存。
        verify(tenantResolver, never()).resolveById(anyLong());
    }

    @Test
    @DisplayName("没有上下文时同样回落默认租户")
    void missingContextFallsBackToDefaultTenant() {
        TenantContext.clear();

        service.providers(null);

        verify(idpService).publicProviders(DEFAULT_TENANT_CODE);
    }

    @Test
    @DisplayName("显式指名却不存在的租户必须拒绝，不能静默换成默认租户的按钮")
    void unknownExplicitCodeIsRejectedWithoutFallingBack() {
        when(tenantResolver.resolveByCode("nope")).thenReturn(Optional.empty());
        TenantContext.set(ctx(CONTEXT_TENANT_ID, CONTEXT_TENANT_CODE));

        BizException ex = assertThrows(BizException.class, () -> service.providers("nope"));

        assertEquals(ErrorCode.TENANT_NOT_FOUND.getCode(), ex.getCode());
        assertTrue(ex.getMessage().contains("nope"),
                () -> "错误信息要带上被指名的编码，否则调用方分不清是自己拼错了还是服务端没这个租户。实际：" + ex.getMessage());
        // 关键在「不回落」：静默换成默认租户的按钮列表比报错更糟——用户会以为自己在 acme 登录
        verify(tenantResolver, never()).resolveDefault();
        verify(tenantResolver, never()).resolveById(anyLong());
        verify(idpService, never()).publicProviders(anyString());
    }

    private static TenantContext.Ctx ctx(Long tenantId, String tenantCode) {
        return TenantContext.Ctx.builder().tenantId(tenantId).tenantCode(tenantCode).build();
    }

    private static TenantResolver.TenantInfo tenant(Long id, String code, String status) {
        return new TenantResolver.TenantInfo(id, code, code, status, false);
    }
}
