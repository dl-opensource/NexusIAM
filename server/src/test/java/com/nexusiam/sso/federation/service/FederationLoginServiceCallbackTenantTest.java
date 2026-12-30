package com.nexusiam.sso.federation.service;

import com.nexusiam.audit.AuditService;
import com.nexusiam.auth.LoginOrchestrator;
import com.nexusiam.authz.spi.AuthorizationQueryPort;
import com.nexusiam.common.api.BizException;
import com.nexusiam.common.api.ErrorCode;
import com.nexusiam.common.event.IdentityEventPublisher;
import com.nexusiam.common.tenant.TenantResolver;
import com.nexusiam.device.DeviceService;
import com.nexusiam.identity.service.OrgService;
import com.nexusiam.identity.service.PasswordService;
import com.nexusiam.identity.service.UserService;
import com.nexusiam.identity.spi.UserDirectoryPort;
import com.nexusiam.sso.federation.provider.ProviderRegistry;
import com.nexusiam.sso.federation.service.FederationStateService.StateRecord;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.time.Duration;
import java.time.LocalDateTime;
import java.util.Optional;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.ArgumentMatchers.anyLong;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

/**
 * ACS 路径里的租户段与 state 记录的租户不一致时必须立即中止（纯 Mockito，无 Spring / 无 DB）。
 *
 * <p>这一族用例覆盖 {@code nxi_upstream_idp.code} 只在租户内唯一（
 * {@code uk_idp_code = (tenant_id, code, deleted)}）带来的后果：两个租户各有一条 {@code corp-saml}
 * 时，从 code 推导出来的 ACS、entityID、{@code Destination}/{@code Recipient}/{@code Audience}
 * 会完全相同，一份签给 A 的断言投到 B 的 ACS 时无法判定异常。</p>
 *
 * <p>ACS 带上租户段之后，投错租户时 {@code Destination} 比对在验签阶段就失败；本类测的是
 * 应用层的第二道约束——它必须<b>在取身份源记录之前</b>生效，否则一条投错的断言会先读出对方租户的
 * 配置。</p>
 *
 * <p>限流那两条单独固定顺序：计数必须排在 {@code consumeState} 之前。反过来的话，
 * 攻击者每次触发限流被拒都会消耗一个受害者刚发出的 state，使限流器成为
 * 拒绝他人登录的手段；而计数排在验签之前才是其本来目的——使开销最高的 RSA 不构成攻击成本。</p>
 */
class FederationLoginServiceCallbackTenantTest {

    private static final String IDP_CODE = "corp-saml";
    private static final String STATE = "state-1";
    private static final Long RECORD_TENANT_ID = 8L;
    private static final String RECORD_TENANT_CODE = "beta";
    private static final String OTHER_TENANT_CODE = "acme";
    private static final Long OTHER_TENANT_ID = 9L;

    private FederationStateService stateService;
    private UpstreamIdpService idpService;
    private TenantResolver tenantResolver;
    private AuditService auditService;
    private FederationAnonymousRateLimiter anonymousRateLimiter;
    private FederationLoginService service;
    private HttpServletRequest http;
    private HttpServletResponse response;

    @BeforeEach
    void setUp() {
        stateService = mock(FederationStateService.class);
        idpService = mock(UpstreamIdpService.class);
        tenantResolver = mock(TenantResolver.class);
        auditService = mock(AuditService.class);
        anonymousRateLimiter = mock(FederationAnonymousRateLimiter.class);
        service = new FederationLoginService(idpService, mock(UserLinkService.class), stateService,
                mock(FederationRedirectGuard.class), mock(ProviderRegistry.class), tenantResolver,
                mock(UserDirectoryPort.class), mock(UserService.class), mock(OrgService.class),
                mock(PasswordService.class),
                mock(DeviceService.class), mock(LoginOrchestrator.class),
                mock(AuthorizationQueryPort.class), auditService, mock(IdentityEventPublisher.class),
                anonymousRateLimiter);

        http = mock(HttpServletRequest.class);
        response = mock(HttpServletResponse.class);

        when(stateService.consumeState(STATE)).thenReturn(StateRecord.builder()
                .tenantId(RECORD_TENANT_ID)
                .idpId(11L)
                .idpCode(IDP_CODE)
                .idpType(UpstreamIdpService.TYPE_SAML)
                .redirect("/dashboard")
                .nonce("nonce-1")
                .issuedAt(LocalDateTime.now())
                .build());
        when(tenantResolver.resolveByCode(RECORD_TENANT_CODE))
                .thenReturn(Optional.of(tenant(RECORD_TENANT_ID, RECORD_TENANT_CODE)));
        when(tenantResolver.resolveByCode(OTHER_TENANT_CODE))
                .thenReturn(Optional.of(tenant(OTHER_TENANT_ID, OTHER_TENANT_CODE)));
        when(tenantResolver.resolveById(RECORD_TENANT_ID))
                .thenReturn(Optional.of(tenant(RECORD_TENANT_ID, RECORD_TENANT_CODE)));
    }

    @Test
    @DisplayName("断言投到别的租户家门口：400 + 可读说明，且一次身份源记录都不取")
    void assertionPostedToAnotherTenantIsRefusedBeforeAnyLookup() {
        FederationOutcome outcome = service.callback(IDP_CODE, OTHER_TENANT_CODE, null, STATE, null,
                null, null, null, http, response);

        assertEquals(400, outcome.status());
        assertTrue(outcome.body().contains("回调地址不属于发起登录的租户"), outcome.body());
        verify(stateService).consumeState(STATE);
        // 关键：不一致时不能再去读那个租户下的配置，否则这条端点成了一条按 code 探测别租户记录的通道
        verify(idpService, never()).requireActiveByCode(anyLong(), anyString());
        verify(auditService).record(org.mockito.ArgumentMatchers.any());
    }

    @Test
    @DisplayName("路径租户与 state 一致时不拦：校验只针对投错，不能把正常登录一起挡死")
    void sameTenantPassesTheCheckAndReachesTheIdpLookup() {
        when(idpService.requireActiveByCode(RECORD_TENANT_ID, IDP_CODE))
                .thenThrow(new BizException(ErrorCode.UPSTREAM_IDP_FAILED, "没有可用的 SAML 身份源"));

        FederationOutcome outcome = service.callback(IDP_CODE, RECORD_TENANT_CODE, null, STATE, null,
                null, null, null, http, response);

        assertEquals(400, outcome.status());
        assertTrue(outcome.body().contains("没有可用的 SAML 身份源"),
                "一致时必须走到取记录这一步，实际回的是：" + outcome.body());
    }

    @Test
    @DisplayName("ACS 计数排在 state 消费之前：触发限流被拒不应消耗受害者的 state")
    void rateLimitedAcsDoesNotConsumeTheState() {
        org.mockito.Mockito.doThrow(new FederationRateLimitedException(Duration.ofSeconds(30), 60))
                .when(anonymousRateLimiter).acquireAssertionConsumer(anyString());

        FederationOutcome outcome = service.callback(IDP_CODE, OTHER_TENANT_CODE, null, STATE, null,
                "PHNhbWxwOlJlc3BvbnNlLz4=", null, null, http, response);

        assertEquals(429, outcome.status());
        assertTrue(outcome.body().contains("断言提交得过于频繁"), outcome.body());
        verify(stateService, never()).consumeState(anyString());
        verify(idpService, never()).requireActiveByCode(anyLong(), anyString());
    }

    @Test
    @DisplayName("发起登录被限流时不给 400：状态码必须是 429，否则运维会当成配置错误去查身份源")
    void rateLimitedAuthorizeReturns429() {
        org.mockito.Mockito.doThrow(new FederationRateLimitedException(Duration.ofSeconds(15), 60))
                .when(anonymousRateLimiter).acquireAuthorize(anyString());

        FederationOutcome outcome = service.authorize(RECORD_TENANT_CODE, IDP_CODE, "/dashboard", http);

        assertEquals(429, outcome.status());
        assertTrue(outcome.body().contains("发起登录得过于频繁"), outcome.body());
        // 一次 state 都不该写进 Redis：写入本身就是这条链路上要被限掉的开销
        verify(stateService, never()).issueState(anyString(), org.mockito.ArgumentMatchers.any());
        verify(idpService, never()).requireActiveByCode(anyLong(), anyString());
    }

    private static TenantResolver.TenantInfo tenant(Long id, String code) {
        return new TenantResolver.TenantInfo(id, code, code, "ACTIVE", true);
    }
}
