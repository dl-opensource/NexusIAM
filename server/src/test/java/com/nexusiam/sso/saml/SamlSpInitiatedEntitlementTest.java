package com.nexusiam.sso.saml;

import com.nexusiam.app.entity.AppEntity;
import com.nexusiam.app.service.AppService;
import com.nexusiam.audit.AuditService;
import com.nexusiam.auth.LoginOrchestrator;
import com.nexusiam.authz.support.AppAccessGuard;
import com.nexusiam.common.api.BizException;
import com.nexusiam.common.api.ErrorCode;
import com.nexusiam.common.tenant.TenantContext;
import com.nexusiam.common.tenant.TenantResolver;
import com.nexusiam.identity.principal.UserPrincipal;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.springframework.mock.web.MockHttpServletRequest;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.verifyNoInteractions;
import static org.mockito.Mockito.when;

/**
 * SP-Initiated 那一步「这个 SP 背后是哪个应用、该主体能否进入」的单元测试。
 *
 * <p>只校验「SP 是否注册、要不要强制重新认证」时授权模式不会被读取。
 * 此外还有一个跨租户缺口：{@code nxi_app.saml_sp_id} 是没有外键约束的普通列，
 * 而 {@code SecurityUtils.requireSameTenant} 对平台管理员直接放行，因此「B 租户的应用指向
 * A 租户的 SP」可能已存在于库中（保存期会拒，存量脏行仍在）。不拦截时 A 租户的用户从这个 SP 进来，
 * 会按 B 租户应用的 {@code authorization_mode} 与 B 租户的授权行判定，依据跨了租户。</p>
 *
 * <p>正常路径要在测试里构造一个能通过签名与时效校验的 AuthnRequest 才能走到这几道闸门，
 * 成本远高于被测逻辑本身，所以这里直接调 {@code requirePrincipalOfSpTenant} 与
 * {@code requireAppEntitled}（均为包内可见）。</p>
 */
class SamlSpInitiatedEntitlementTest {

    private static final Long TENANT_ID = 7L;
    private static final Long OTHER_TENANT_ID = 9L;
    private static final Long APP_ID = 31L;
    private static final String APP_CODE = "salesforce";
    private static final Long SP_ID = 12L;
    private static final String SP_ENTITY_ID = "https://sp.example.com/saml";
    private static final Long USER_ID = 88L;

    private static final AppAccessGuard.Verdict ALLOW = new AppAccessGuard.Verdict(true, null, null);

    private AppService appService;
    private AppAccessGuard appAccessGuard;
    private SamlIdpService service;
    private MockHttpServletRequest request;

    @BeforeEach
    void setUp() {
        appService = mock(AppService.class);
        appAccessGuard = mock(AppAccessGuard.class);
        service = new SamlIdpService(mock(SamlSpService.class), mock(SamlSigningKeyResolver.class),
                new SamlIdpEndpoints(), mock(TenantResolver.class), mock(AuditService.class),
                mock(LoginOrchestrator.class), appService, appAccessGuard);
        TenantContext.clear();
        request = new MockHttpServletRequest("POST", "/saml2/sso");
    }

    @AfterEach
    void tearDown() {
        TenantContext.clear();
    }

    @Test
    @DisplayName("库里残留的跨租户引用：先拒绝，连授权模式都不判——拿别家的配置判定本租户的流量，依据已经越界")
    void anAppOfAnotherTenantIsRejectedBeforeAnyVerdict() {
        when(appService.findBySamlSpId(TENANT_ID, SP_ID)).thenReturn(app(OTHER_TENANT_ID, "ALL"));

        BizException error = assertThrows(BizException.class,
                () -> service.requireAppEntitled(sp(), principal(), request));

        assertEquals(ErrorCode.TENANT_FORBIDDEN.getCode(), error.getCode(),
                "这是配置错误而不是「无访问权限」：直接说明两侧不属于同一租户，"
                        + "比让用户看到一条 EXPLICIT 拒绝去翻「应用授权」更有用");
        assertTrue(error.getMessage().contains(APP_CODE), error.getMessage());
        verifyNoInteractions(appAccessGuard);
    }

    @Test
    @DisplayName("同租户：把应用自己的 tenantId / appId / code / 模式交给 guard，PEP 来源是 SAML")
    void theVerdictReceivesTheAppIdentityAndTheSamlPepSource() {
        when(appService.findBySamlSpId(TENANT_ID, SP_ID)).thenReturn(app(TENANT_ID, "EXPLICIT"));
        when(appAccessGuard.check(any(), any(), any(), any(), any(), any(), any())).thenReturn(ALLOW);

        service.requireAppEntitled(sp(), principal(), request);

        verify(appAccessGuard).check(eq(TENANT_ID), eq(APP_ID), eq(APP_CODE), eq("EXPLICIT"),
                any(UserPrincipal.class), any(), eq(AppAccessGuard.PEP_SAML));
    }

    @Test
    @DisplayName("SP 没有被任何应用引用：不判授权模式，老部署只登记 SP 也不该被挡住")
    void aSpWithoutAnyAppIsNotJudged() {
        when(appService.findBySamlSpId(TENANT_ID, SP_ID)).thenReturn(null);

        service.requireAppEntitled(sp(), principal(), request);

        verifyNoInteractions(appAccessGuard);
    }

    @Test
    @DisplayName("反查按 SP 注册行的租户收窄，不按请求上下文：上下文为其他租户时，不得以该租户查询应用")
    void theLookupIsScopedByTheSpTenantNotTheRequestContext() {
        TenantContext.set(TenantContext.Ctx.builder().tenantId(OTHER_TENANT_ID).build());
        when(appService.findBySamlSpId(TENANT_ID, SP_ID)).thenReturn(app(TENANT_ID, "ALL"));
        when(appAccessGuard.check(any(), any(), any(), any(), any(), any(), any())).thenReturn(ALLOW);

        service.requireAppEntitled(sp(), principal(), request);

        verify(appService).findBySamlSpId(TENANT_ID, SP_ID);
        verify(appService, never()).findBySamlSpId(OTHER_TENANT_ID, SP_ID);
    }

    @Test
    @DisplayName("拒绝guard ：翻成 BizException，码与文案原样带走——SAML 会把 FORBIDDEN 映射成 Status=Requester")
    void aDeniedVerdictBecomesABizExceptionWithTheGuardErrorCodeAndMessage() {
        String message = "你没有访问应用 salesforce 的权限：该应用的授权模式为 EXPLICIT，"
                + "需要在「应用授权」中把用户、用户组、角色或组织授予这个应用";
        when(appService.findBySamlSpId(TENANT_ID, SP_ID)).thenReturn(app(TENANT_ID, "EXPLICIT"));
        when(appAccessGuard.check(any(), any(), any(), any(), any(), any(), any()))
                .thenReturn(new AppAccessGuard.Verdict(false, ErrorCode.FORBIDDEN, message));

        BizException error = assertThrows(BizException.class,
                () -> service.requireAppEntitled(sp(), principal(), request));

        assertEquals(ErrorCode.FORBIDDEN.getCode(), error.getCode());
        assertEquals(message, error.getMessage(),
                "四条入口必须说出同一句话：SAML 自己再编一套文案，运维就得靠猜才知道是同一件事");
    }

    // ============================== 租户等值（主体 vs SP） ==============================

    @Test
    @DisplayName("主体属于别的租户：拒绝签发断言——Issuer 与签名都对得上，subject 却是另一家的数据")
    void aPrincipalOfAnotherTenantIsRejected() {
        BizException error = assertThrows(BizException.class,
                () -> service.requirePrincipalOfSpTenant(sp(), principalOf(OTHER_TENANT_ID, false)));

        assertEquals(ErrorCode.TENANT_FORBIDDEN.getCode(), error.getCode());
        assertFalse(error.getMessage().contains(String.valueOf(TENANT_ID)),
                "失败 Response 会投到别家 SP 的 ACS，没有理由把任何一侧的租户 id 告诉它");
    }

    @Test
    @DisplayName("同租户：放行，交给后面的授权模式判定")
    void aPrincipalOfTheSameTenantPasses() {
        service.requirePrincipalOfSpTenant(sp(), principal());
    }

    @Test
    @DisplayName("平台管理员：跨租户放行（与 requireSameTenant 一致），但显式授权下仍要有授权行")
    void aPlatformAdminIsAllowedAcrossTenants() {
        service.requirePrincipalOfSpTenant(sp(), principalOf(TenantContext.PLATFORM_TENANT_ID, true));
    }

    @Test
    @DisplayName("主体没有租户：跳过等值断言而不是拒绝——没有租户的主体不构成跨租户攻击")
    void aPrincipalWithoutTenantIsSkipped() {
        service.requirePrincipalOfSpTenant(sp(), principalOf(null, false));
    }

    // ============================== 夹具 ==============================

    private static SamlSpEntity sp() {
        return SamlSpEntity.builder()
                .id(SP_ID)
                .tenantId(TENANT_ID)
                .entityId(SP_ENTITY_ID)
                .name("Salesforce")
                .acsUrl("https://sp.example.com/saml/acs")
                .acsBinding(SamlSpEntity.BINDING_POST)
                .status(SamlSpEntity.STATUS_ACTIVE)
                .build();
    }

    private static AppEntity app(Long tenantId, String authorizationMode) {
        return AppEntity.builder()
                .id(APP_ID)
                .tenantId(tenantId)
                .code(APP_CODE)
                .name("Salesforce")
                .protocol("SAML2")
                .status(AppService.STATUS_ACTIVE)
                .samlSpId(SP_ID)
                .authorizationMode(authorizationMode)
                .build();
    }

    private static UserPrincipal principal() {
        return principalOf(TENANT_ID, false);
    }

    private static UserPrincipal principalOf(Long tenantId, boolean platformAdmin) {
        return UserPrincipal.builder()
                .id(USER_ID)
                .tenantId(tenantId)
                .username("alice")
                .principalType(UserPrincipal.TYPE_USER)
                .platformAdmin(platformAdmin)
                .status("ACTIVE")
                .build();
    }
}
