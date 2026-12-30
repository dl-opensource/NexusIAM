package com.nexusiam.sso.cas.service;

import com.nexusiam.app.entity.AppEntity;
import com.nexusiam.app.mapper.AppMapper;
import com.nexusiam.audit.AuditEvent;
import com.nexusiam.audit.AuditResult;
import com.nexusiam.audit.AuditService;
import com.nexusiam.auth.LoginOrchestrator;
import com.nexusiam.authz.support.AppAccessGuard;
import com.nexusiam.common.api.ErrorCode;
import com.nexusiam.common.tenant.TenantContext;
import com.nexusiam.identity.principal.UserPrincipal;
import com.nexusiam.identity.spi.UserDirectoryPort;
import com.nexusiam.sso.cas.entity.CasServiceRecord;
import com.nexusiam.sso.cas.support.CasErrorCodes;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.mockito.ArgumentCaptor;
import org.springframework.mock.web.MockHttpServletRequest;
import org.springframework.mock.web.MockHttpServletResponse;
import org.springframework.mock.web.MockHttpSession;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.core.context.SecurityContextHolder;

import java.util.List;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.ArgumentMatchers.isNull;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.verifyNoInteractions;
import static org.mockito.Mockito.when;

/**
 * {@code /cas/login} 上的「应用授权模式」判定（纯 Mockito + {@code MockHttpServletRequest}）。
 *
 * <p>只校验「service 命中注册表、关联应用在启用状态」这两层时，管理员把应用改成
 * EXPLICIT 并只授给某几个人之后，<b>其余所有人仍然能取得 ST</b>：票据一旦签发，
 * 下游应用只看到一个合法的 CAS 身份，协议层无法识别越权。</p>
 *
 * <p>固定两点：① 判定必须在 {@code ensureTgt} 之前（先签发 TGT 再拒绝，等于把一张单点登录
 * 凭证交给了不应取得它的主体）；② 拒绝走 HTML 页而不是重定向——CAS 端点没有 JSON 错误通道，
 * 而 302 到未校验地址就是开放重定向。</p>
 */
class CasLoginAppAccessTest {

    private static final long TENANT_ID = 7L;
    private static final Long SERVICE_RECORD_ID = 21L;
    private static final Long APP_ID = 31L;
    private static final String APP_CODE = "portal";
    private static final String APP_TENANT_CODE = "acme";
    private static final String SERVICE = "https://app.example.com/cas/callback";
    private static final String SESSION_ID = "session-abc123";
    private static final String GRANT_DENIED = "你没有访问应用 portal 的权限："
            + "该应用的授权模式为 EXPLICIT，需要在「应用授权」中把用户、用户组、角色或组织授予这个应用";

    private static final AppAccessGuard.Verdict ALLOW = new AppAccessGuard.Verdict(true, null, null);

    private CasServiceRegistry registry;
    private CasTicketStore ticketStore;
    private CasBackChannelClient backChannelClient;
    private ProtocolBridgeService bridgeService;
    private LoginOrchestrator loginOrchestrator;
    private UserDirectoryPort userDirectory;
    private AppMapper appMapper;
    private AuditService auditService;
    private AppAccessGuard appAccessGuard;
    private CasProtocolService service;

    private MockHttpServletRequest request;
    private MockHttpServletResponse response;

    @BeforeEach
    void setUp() {
        registry = mock(CasServiceRegistry.class);
        ticketStore = mock(CasTicketStore.class);
        backChannelClient = mock(CasBackChannelClient.class);
        bridgeService = mock(ProtocolBridgeService.class);
        loginOrchestrator = mock(LoginOrchestrator.class);
        userDirectory = mock(UserDirectoryPort.class);
        appMapper = mock(AppMapper.class);
        auditService = mock(AuditService.class);
        appAccessGuard = mock(AppAccessGuard.class);
        when(appAccessGuard.check(any(), any(), any(), any(), any(), any(), any())).thenReturn(ALLOW);
        service = new CasProtocolService(registry, ticketStore, backChannelClient, bridgeService,
                loginOrchestrator, userDirectory, appMapper, auditService, appAccessGuard);

        TenantContext.clear();
        SecurityContextHolder.clearContext();
        TenantContext.Ctx ctx = TenantContext.Ctx.builder().tenantId(TENANT_ID).build();
        ctx.setTenantCode(APP_TENANT_CODE);
        TenantContext.set(ctx);
        SecurityContextHolder.getContext().setAuthentication(new UsernamePasswordAuthenticationToken(
                principal(), null, List.of()));

        request = new MockHttpServletRequest("GET", "/cas/login");
        request.setRequestURI("/cas/login");
        request.setServerName("idp.example.com");
        request.setParameter("service", SERVICE);
        request.setSession(new MockHttpSession());
        response = new MockHttpServletResponse();
    }

    @AfterEach
    void tearDown() {
        SecurityContextHolder.clearContext();
        TenantContext.clear();
    }

    @Test
    @DisplayName("拒绝授权模式：渲染 HTML 拒绝页并写审计，TGT 与 ST 一张都没签")
    void aDeniedAppGetsAnHtmlPageAndNoTicket() {
        stubMatchedService();
        stubLinkedApp("EXPLICIT");
        when(appAccessGuard.check(any(), any(), any(), any(), any(), any(), any()))
                .thenReturn(new AppAccessGuard.Verdict(false, ErrorCode.FORBIDDEN, GRANT_DENIED));

        CasProtocolService.Response result = service.login(request, response);

        assertEquals(CasProtocolService.Response.Kind.HTML, result.kind(),
                "CAS 端点没有 JSON 错误通道；这里也不能 302——回跳目标必须先是注册表里的地址，"
                        + "而这条分支根本没有要回跳的目标");
        assertTrue(result.body().contains("ACCESS_DENIED"), result.body());
        assertTrue(result.body().contains("portal"), "拒绝页要把是哪个应用说清楚: " + result.body());
        verify(ticketStore, never()).saveTgt(any(), any());
        verify(ticketStore, never()).saveSt(any());
        verifyNoInteractions(loginOrchestrator);

        ArgumentCaptor<AuditEvent> captor = ArgumentCaptor.forClass(AuditEvent.class);
        verify(auditService).record(captor.capture());
        AuditEvent event = captor.getValue();
        assertEquals("cas.login_denied", event.getEventType());
        assertEquals(AuditResult.DENIED, event.getResult());
        assertEquals(CasErrorCodes.ACCESS_DENIED, event.getErrorCode(),
                "不能复用 UNAUTHORIZED_SERVICE：服务本身是登记的、启用的，"
                        + "用那个码会把运维引到服务注册表上去查一个并不存在的问题");
        assertEquals(APP_ID, event.getAppId());
    }

    @Test
    @DisplayName("判定用的是应用自己的 tenantId / appId / code，PEP 来源是 CAS")
    void theVerdictReceivesTheAppIdentityAndTheCasPepSource() {
        stubMatchedService();
        stubLinkedApp("EXPLICIT");
        stubHappyTicketPath();

        service.login(request, response);

        verify(appAccessGuard).check(eq(TENANT_ID), eq(APP_ID), eq(APP_CODE), eq("EXPLICIT"),
                any(UserPrincipal.class), any(), eq(AppAccessGuard.PEP_CAS));
    }

    @Test
    @DisplayName("判定通过后照常签票，ST 落进回跳地址")
    void anAllowedAppStillGetsATicket() {
        stubMatchedService();
        stubLinkedApp("ALL");
        stubHappyTicketPath();

        CasProtocolService.Response result = service.login(request, response);

        assertEquals(CasProtocolService.Response.Kind.REDIRECT, result.kind());
        assertTrue(result.location().contains("ticket=ST-test"), result.location());
    }

    @Test
    @DisplayName("CAS 服务没关联任何应用：不判授权模式（老部署只登记了服务、没建应用）")
    void anUnlinkedServiceIsNotJudged() {
        stubMatchedService();
        when(appMapper.selectList(any())).thenReturn(List.of());
        stubHappyTicketPath();

        service.login(request, response);

        verify(appAccessGuard).check(eq(TENANT_ID), isNull(), isNull(), isNull(),
                any(UserPrincipal.class), any(), eq(AppAccessGuard.PEP_CAS));
    }

    // ============================== 夹具 ==============================

    private void stubMatchedService() {
        CasServiceRecord record = CasServiceRecord.builder()
                .id(SERVICE_RECORD_ID)
                .tenantId(TENANT_ID)
                .name("Portal")
                .serviceUrlPattern("^https://app\\.example\\.com/cas/callback$")
                .protocolVersion("CAS3")
                .status(CasServiceRegistry.STATUS_ACTIVE)
                .build();
        when(registry.match(TENANT_ID, SERVICE))
                .thenReturn(new CasServiceRegistry.Match(record, record.getServiceUrlPattern(), 1, null));
    }

    private void stubLinkedApp(String authorizationMode) {
        when(appMapper.selectList(any())).thenReturn(List.of(AppEntity.builder()
                .id(APP_ID)
                .tenantId(TENANT_ID)
                .code(APP_CODE)
                .status("ACTIVE")
                .authorizationMode(authorizationMode)
                .build()));
    }

    private void stubHappyTicketPath() {
        when(ticketStore.tgtOfSession(any())).thenReturn(null);
        when(ticketStore.findTgt(any())).thenReturn(null);
        when(ticketStore.newTgt()).thenReturn("TGT-test");
        when(ticketStore.newSt()).thenReturn("ST-test");
    }

    private static UserPrincipal principal() {
        return UserPrincipal.builder()
                .id(88L)
                .tenantId(TENANT_ID)
                .tenantCode(APP_TENANT_CODE)
                .username("alice")
                .principalType(UserPrincipal.TYPE_USER)
                .status("ACTIVE")
                .build();
    }
}
