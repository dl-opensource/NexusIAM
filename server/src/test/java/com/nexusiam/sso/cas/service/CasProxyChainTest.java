package com.nexusiam.sso.cas.service;

import com.nexusiam.app.mapper.AppMapper;
import com.nexusiam.audit.AuditService;
import com.nexusiam.auth.LoginOrchestrator;
import com.nexusiam.authz.support.AppAccessGuard;
import com.nexusiam.common.tenant.TenantContext;
import com.nexusiam.identity.principal.UserPrincipal;
import com.nexusiam.identity.spi.UserDirectoryPort;
import com.nexusiam.sso.cas.entity.CasServiceRecord;
import com.nexusiam.sso.cas.support.CasErrorCodes;
import com.nexusiam.sso.cas.support.CasProtocolVersion;
import com.nexusiam.sso.cas.support.CasTicketPayload;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.mockito.ArgumentCaptor;
import org.springframework.mock.web.MockHttpServletRequest;

import java.util.ArrayList;
import java.util.List;
import java.util.Map;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

/**
 * 代理链在 PGT 发放时的累积（纯 Mockito，{@code /cas/proxyValidate} 入口）。
 *
 * <p>CAS 的代理链是「这张票据经过哪些代理」的逐跳记录：代理 A 用自己的 pgtUrl 换到 PGT，
 * 再用它签出 PT 给 B；B 校验这张 PT 时若也带 pgtUrl，新 PGT 的链必须是 <b>A 的链 + B 自己</b>。
 * 只写 {@code List.of(pgtUrl)} 会每跳丢弃上游，再下一跳的服务看到的 {@code <cas:proxies>}
 * 永远只有一跳，基于代理链的准入判断（「只允许经某个可信代理转来」）静默失效：不报错，只是少了一跳。</p>
 *
 * <p>同时固定两条边界：① 链长上限，否则下游要面对无界长的 proxies 列表；
 * ② 校验响应里回显的是<b>被校验票据自己的</b>链，不是刚发出去那张 PGT 的链——
 * 两者差一跳，混用会让调用方把自己也算进上游。</p>
 */
class CasProxyChainTest {

    private static final long TENANT_ID = 7L;
    private static final Long SERVICE_RECORD_ID = 21L;
    private static final Long APP_ID = 31L;
    private static final Long USER_ID = 88L;
    private static final String SERVICE = "https://app.example.com/cas/callback";
    private static final String PT = "PT-test";
    private static final String TGT = "TGT-root";
    private static final String PROXY_A = "https://proxy-a.example.net/pgtCallback";
    private static final String PROXY_B = "https://proxy-b.example.net/pgtCallback";
    /** 与 CasProtocolService.MAX_PROXY_CHAIN_DEPTH 一致：链每发放一次 PGT 增长一跳。 */
    private static final int MAX_DEPTH = 5;

    private CasServiceRegistry registry;
    private CasTicketStore ticketStore;
    private CasBackChannelClient backChannelClient;
    private UserDirectoryPort userDirectory;
    private CasProtocolService service;
    private CasServiceRecord record;

    @BeforeEach
    void setUp() {
        registry = mock(CasServiceRegistry.class);
        ticketStore = mock(CasTicketStore.class);
        backChannelClient = mock(CasBackChannelClient.class);
        ProtocolBridgeService bridgeService = mock(ProtocolBridgeService.class);
        LoginOrchestrator loginOrchestrator = mock(LoginOrchestrator.class);
        userDirectory = mock(UserDirectoryPort.class);
        AppMapper appMapper = mock(AppMapper.class);
        AuditService auditService = mock(AuditService.class);
        AppAccessGuard appAccessGuard = mock(AppAccessGuard.class);
        service = new CasProtocolService(registry, ticketStore, backChannelClient, bridgeService,
                loginOrchestrator, userDirectory, appMapper, auditService, appAccessGuard);

        TenantContext.clear();
        TenantContext.set(TenantContext.Ctx.builder().tenantId(TENANT_ID).tenantCode("acme").build());

        record = CasServiceRecord.builder()
                .id(SERVICE_RECORD_ID)
                .tenantId(TENANT_ID)
                .name("Portal")
                .serviceUrlPattern("^https://app\\.example\\.com/cas/callback$")
                .protocolVersion("CAS3")
                .status(CasServiceRegistry.STATUS_ACTIVE)
                .build();
        when(registry.findById(TENANT_ID, SERVICE_RECORD_ID)).thenReturn(record);
        when(registry.protocolVersion(record)).thenReturn(CasProtocolVersion.V3_0);
        // 白名单为空即跳过属性桥接，本测试只关心代理链
        when(registry.attributeWhitelist(record)).thenReturn(Map.of());
        when(userDirectory.loadFullPrincipal(TENANT_ID, USER_ID)).thenReturn(principal());
        when(backChannelClient.checkProxyCallbackUrl(eq(record), any()))
                .thenReturn(CasBackChannelClient.Decision.ok());
        when(backChannelClient.deliverProxyGrantingTicket(any(), any(), any())).thenReturn(true);
        when(ticketStore.newPgt()).thenReturn("PGT-new");
        when(ticketStore.newPgtIou()).thenReturn("PGTIOU-new");
    }

    @AfterEach
    void tearDown() {
        TenantContext.clear();
    }

    @Test
    @DisplayName("多跳：新 PGT 的链是「上游链 + 本跳 pgtUrl」，上游一跳都不丢")
    void upstreamChainIsPreservedAndAppended() {
        stubProxyTicket(List.of(PROXY_A));

        CasProtocolService.Response result = service.validate(request(PROXY_B),
                CasProtocolService.ValidateMode.PROXY_XML);

        assertEquals(CasProtocolService.Response.Kind.XML, result.kind());
        CasTicketPayload saved = captureSavedPgt();
        assertEquals(List.of(PROXY_A, PROXY_B), saved.getProxies(),
                "顺序也是语义：proxies 按经过的先后排列，重排会让下游的「第一跳是谁」判断出错");
        assertEquals(TGT, saved.getParent(), "PGT 挂在 TGT 上，不是挂在这张被消费的 PT 上");
        assertEquals(CasTicketPayload.TYPE_PGT, saved.getType());
    }

    @Test
    @DisplayName("回显的是被校验票据自己的链，不含本跳——两者差一跳，混用会把自己算进上游")
    void responseEchoesTheValidatedTicketsOwnChain() {
        stubProxyTicket(List.of(PROXY_A));

        CasProtocolService.Response result = service.validate(request(PROXY_B),
                CasProtocolService.ValidateMode.PROXY_XML);

        assertTrue(result.body().contains(PROXY_A), result.body());
        assertFalse(result.body().contains(PROXY_B),
                "本跳 pgtUrl 只属于新 PGT 的链，不该出现在这张 PT 的校验响应里: " + result.body());
        assertTrue(result.body().contains("PGTIOU-new"), "新 PGT 的 pgtIou 必须回显: " + result.body());
    }

    @Test
    @DisplayName("首跳：没有上游时链里只有本跳 pgtUrl")
    void firstHopHasOnlyItsOwnCallback() {
        stubProxyTicket(null);

        service.validate(request(PROXY_B), CasProtocolService.ValidateMode.PROXY_XML);

        assertEquals(List.of(PROXY_B), captureSavedPgt().getProxies());
    }

    @Test
    @DisplayName("恰好到上限（4 跳上游 + 本跳 = 5）仍然发放")
    void chainExactlyAtLimitIsAccepted() {
        stubProxyTicket(upstream(MAX_DEPTH - 1));

        service.validate(request(PROXY_B), CasProtocolService.ValidateMode.PROXY_XML);

        List<String> chain = captureSavedPgt().getProxies();
        assertEquals(MAX_DEPTH, chain.size());
        assertEquals(PROXY_B, chain.get(chain.size() - 1), "本跳永远排在最后");
    }

    @Test
    @DisplayName("超过上限：拒绝回调，PGT 一张都不发，也不向 pgtUrl 投递")
    void chainBeyondLimitIsRejectedWithoutIssuingPgt() {
        stubProxyTicket(upstream(MAX_DEPTH));

        CasProtocolService.Response result = service.validate(request(PROXY_B),
                CasProtocolService.ValidateMode.PROXY_XML);

        assertTrue(result.body().contains(CasErrorCodes.INVALID_PROXY_CALLBACK), result.body());
        verify(ticketStore, never()).savePgt(any());
        verify(backChannelClient, never()).deliverProxyGrantingTicket(any(), any(), any());
    }

    // ============================== 夹具 ==============================

    private void stubProxyTicket(List<String> upstreamProxies) {
        when(ticketStore.consumePt(PT)).thenReturn(CasTicketPayload.builder()
                .type(CasTicketPayload.TYPE_PT)
                .ticket(PT)
                .tenantId(TENANT_ID)
                .userId(USER_ID)
                .username("alice")
                .principalType(UserPrincipal.TYPE_USER)
                .service(SERVICE)
                .serviceRecordId(SERVICE_RECORD_ID)
                .appId(APP_ID)
                .sessionId("session-abc123")
                .parent(TGT)
                .proxies(upstreamProxies)
                .build());
    }

    private CasTicketPayload captureSavedPgt() {
        ArgumentCaptor<CasTicketPayload> captor = ArgumentCaptor.forClass(CasTicketPayload.class);
        verify(ticketStore).savePgt(captor.capture());
        return captor.getValue();
    }

    private static MockHttpServletRequest request(String pgtUrl) {
        MockHttpServletRequest request = new MockHttpServletRequest("GET", "/cas/proxyValidate");
        request.setRequestURI("/cas/proxyValidate");
        request.setServerName("idp.example.com");
        request.setParameter("service", SERVICE);
        request.setParameter("ticket", PT);
        request.setParameter("pgtUrl", pgtUrl);
        return request;
    }

    private static List<String> upstream(int hops) {
        List<String> chain = new ArrayList<>();
        for (int i = 0; i < hops; i++) {
            chain.add("https://proxy-" + i + ".example.net/pgtCallback");
        }
        return chain;
    }

    private static UserPrincipal principal() {
        return UserPrincipal.builder()
                .id(USER_ID)
                .tenantId(TENANT_ID)
                .tenantCode("acme")
                .username("alice")
                .principalType(UserPrincipal.TYPE_USER)
                .status("ACTIVE")
                .build();
    }
}