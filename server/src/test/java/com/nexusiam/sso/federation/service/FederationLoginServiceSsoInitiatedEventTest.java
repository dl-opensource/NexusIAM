package com.nexusiam.sso.federation.service;

import com.nexusiam.audit.AuditEvent;
import com.nexusiam.audit.AuditService;
import com.nexusiam.auth.LoginOrchestrator;
import com.nexusiam.authz.spi.AuthorizationQueryPort;
import com.nexusiam.common.event.IdentityEvent;
import com.nexusiam.common.event.IdentityEventPublisher;
import com.nexusiam.common.event.IdentityEvents;
import com.nexusiam.common.tenant.TenantResolver;
import com.nexusiam.device.DeviceService;
import com.nexusiam.identity.service.OrgService;
import com.nexusiam.identity.service.PasswordService;
import com.nexusiam.identity.service.UserService;
import com.nexusiam.identity.spi.UserDirectoryPort;
import com.nexusiam.sso.federation.entity.UpstreamIdpEntity;
import com.nexusiam.sso.federation.provider.AuthorizePlan;
import com.nexusiam.sso.federation.provider.ProviderAdapter;
import com.nexusiam.sso.federation.provider.ProviderRegistry;
import jakarta.servlet.http.HttpServletRequest;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.mockito.ArgumentCaptor;

import java.util.Optional;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyLong;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

/**
 * 发起上游登录必须发出词汇表里的 {@code sso.initiated}。
 *
 * <p>不能用自造的事件名（如 {@code sso.upstream_authorize}）记审计：
 * 审计与身份事件是两套出口，订阅方按 {@link IdentityEvents} 订事件，
 * 自造的名字既订不到、也永远进不了 {@code GET /api/v1/webhooks/events} 的可订阅清单。
 * 它还是 68 条词汇表里唯一一条没有任何发布方的事件。</p>
 *
 * <p>这里钉两件事：审计记录的 {@code event_type} 与发布出去的领域事件，
 * 都必须等于 {@link IdentityEvents#SSO_INITIATED}。</p>
 */
class FederationLoginServiceSsoInitiatedEventTest {

    private static final long TENANT_ID = 42L;
    private static final String TENANT_CODE = "acme";
    private static final String IDP_CODE = "wecom";

    private UpstreamIdpService idpService;
    private AuditService auditService;
    private IdentityEventPublisher eventPublisher;
    private FederationLoginService service;

    @BeforeEach
    void setUp() {
        idpService = mock(UpstreamIdpService.class);
        FederationStateService stateService = mock(FederationStateService.class);
        FederationRedirectGuard redirectGuard = mock(FederationRedirectGuard.class);
        ProviderRegistry providerRegistry = mock(ProviderRegistry.class);
        TenantResolver tenantResolver = mock(TenantResolver.class);
        auditService = mock(AuditService.class);
        eventPublisher = mock(IdentityEventPublisher.class);

        service = new FederationLoginService(idpService, mock(UserLinkService.class), stateService,
                redirectGuard, providerRegistry, tenantResolver, mock(UserDirectoryPort.class),
                mock(UserService.class), mock(OrgService.class), mock(PasswordService.class),
                mock(DeviceService.class), mock(LoginOrchestrator.class),
                mock(AuthorizationQueryPort.class), auditService, eventPublisher,
                mock(FederationAnonymousRateLimiter.class));

        UpstreamIdpEntity idp = new UpstreamIdpEntity();
        idp.setId(9L);
        idp.setCode(IDP_CODE);
        idp.setName("企业微信");
        idp.setType("WECOM");

        ProviderAdapter adapter = mock(ProviderAdapter.class);
        when(tenantResolver.resolveByCode(TENANT_CODE))
                .thenReturn(Optional.of(new TenantResolver.TenantInfo(
                        TENANT_ID, TENANT_CODE, "Acme", "ACTIVE", false)));
        when(idpService.requireActiveByCode(TENANT_ID, IDP_CODE)).thenReturn(idp);
        when(idpService.callbackUri(IDP_CODE)).thenReturn("https://idp.example.com/connect");
        when(providerRegistry.require("WECOM")).thenReturn(adapter);
        when(adapter.planAuthorize(any(), anyString(), anyString(), anyString()))
                .thenReturn(AuthorizePlan.of("https://idp.example.com/authorize"));
        when(redirectGuard.validate(anyString(), any())).thenReturn("/console");

        HttpServletRequest http = mock(HttpServletRequest.class);
        when(http.getHeader(anyString())).thenReturn(null);
        this.http = http;
    }

    private HttpServletRequest http;

    @Test
    @DisplayName("发起上游登录：审计事件类型与发布的身份事件都取 sso.initiated")
    void authorizePublishesSsoInitiated() {
        service.authorize(TENANT_CODE, IDP_CODE, "/console", http);

        ArgumentCaptor<AuditEvent> auditCaptor = ArgumentCaptor.forClass(AuditEvent.class);
        verify(auditService).record(auditCaptor.capture());
        assertThat(auditCaptor.getValue().getEventType()).isEqualTo(IdentityEvents.SSO_INITIATED);

        ArgumentCaptor<IdentityEvent> eventCaptor = ArgumentCaptor.forClass(IdentityEvent.class);
        verify(eventPublisher).publish(eventCaptor.capture());
        assertThat(eventCaptor.getValue().getEventType()).isEqualTo(IdentityEvents.SSO_INITIATED);
        assertThat(eventCaptor.getValue().getTenantId()).isEqualTo(TENANT_ID);
        assertThat(eventCaptor.getValue().getPayload()).containsEntry("idpCode", IDP_CODE);
    }

    @Test
    @DisplayName("自造的事件名不再出现：词汇表里没有的事件名订阅方订不到")
    void noAdHocEventName() {
        service.authorize(TENANT_CODE, IDP_CODE, "/console", http);

        ArgumentCaptor<AuditEvent> auditCaptor = ArgumentCaptor.forClass(AuditEvent.class);
        verify(auditService).record(auditCaptor.capture());
        assertThat(auditCaptor.getValue().getEventType()).isNotEqualTo("sso.upstream_authorize");
    }

    @Test
    @DisplayName("发起失败时不发事件：没有真正跳出去就不该有 sso.initiated")
    void noEventWhenAuthorizeFails() {
        when(idpService.requireActiveByCode(anyLong(), anyString()))
                .thenThrow(new com.nexusiam.common.api.BizException(
                        com.nexusiam.common.api.ErrorCode.UPSTREAM_IDP_FAILED, "上游 IdP 不存在"));

        service.authorize(TENANT_CODE, IDP_CODE, "/console", http);

        verify(eventPublisher, org.mockito.Mockito.never()).publish(any(IdentityEvent.class));
    }
}
