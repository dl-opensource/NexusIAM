package com.nexusiam.auth.oidc;

import com.fasterxml.jackson.databind.ObjectMapper;
import com.nexusiam.app.entity.AppEntity;
import com.nexusiam.app.mapper.AppMapper;
import com.nexusiam.audit.AuditCategory;
import com.nexusiam.audit.AuditEvent;
import com.nexusiam.audit.AuditService;
import com.nexusiam.auth.oidc.entity.OidcTokenEventEntity;
import com.nexusiam.auth.oidc.entity.OidcTokenRecordEntity;
import com.nexusiam.auth.oidc.mapper.OidcTokenEventMapper;
import com.nexusiam.auth.oidc.mapper.OidcTokenRecordMapper;
import com.nexusiam.common.event.IdentityEventPublisher;
import com.nexusiam.common.event.IdentityEvents;
import com.nexusiam.identity.entity.UserEntity;
import com.nexusiam.identity.mapper.UserMapper;
import com.nexusiam.identity.principal.UserPrincipal;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.mockito.ArgumentCaptor;
import org.springframework.beans.factory.ObjectProvider;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.oauth2.core.AuthorizationGrantType;
import org.springframework.security.oauth2.core.ClientAuthenticationMethod;
import org.springframework.security.oauth2.core.OAuth2AccessToken;
import org.springframework.security.oauth2.server.authorization.OAuth2Authorization;
import org.springframework.security.oauth2.server.authorization.client.RegisteredClient;
import org.springframework.security.oauth2.server.authorization.client.RegisteredClientRepository;

import java.time.Instant;
import java.time.LocalDateTime;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.verifyNoInteractions;
import static org.mockito.Mockito.when;

/**
 * 台账与流水写入的归属解析、合并规则与失败隔离（纯 Mockito，无 Spring 上下文/DB）。
 *
 * <p>断言三件事：</p>
 * <ol>
 *   <li><b>令牌明文绝不落库。</b>台账只存 SHA-256，而 {@code oauth2_authorization} 存明文是因为
 *       SAS 需要按值反查。若为了便于排障把原值写进台账或流水，
 *       等于把一份仍然有效的 Bearer 令牌复制进另一张没有同等保护的表。</li>
 *   <li><b>协议端点上租户与操作人必须显式传入。</b>{@code TenantResolveFilter} 对 {@code /oauth2/**}
 *       只置 bypass 标志、仍然会解析出一个默认租户，而 {@code AuditService.enrich} 在
 *       tenantId 为空时从 {@code TenantContext} 兜底：不显式设置时全部令牌审计都会记到默认租户的
 *       哈希链上；{@code actor_id} 不显式设置时 {@code BaselineService} 的累加器永远是 null。</li>
 *   <li><b>观测绝不影响协议。</b>写库抛异常时既不冒泡、也不留下部分写入的台账。</li>
 * </ol>
 */
class OidcTokenRecordServiceTest {

    private static final Long TENANT = 7L;
    private static final Long USER_ID = 42L;
    private static final Long APP_ID = 900L;
    private static final String CLIENT_ID = "sample-oidc-app";
    private static final String REGISTERED_CLIENT_ID = "5a19cea99cf1403eb0564c4c07bae62f";
    private static final String AUTHORIZATION_ID = "auth-1";
    private static final String ACCESS_TOKEN = "access-token-plain-value";

    private OidcTokenRecordMapper recordMapper;
    private OidcTokenEventMapper eventMapper;
    private AppMapper appMapper;
    private UserMapper userMapper;
    private AuditService auditService;
    private IdentityEventPublisher eventPublisher;
    private OidcTokenProperties properties;
    private OidcTokenRecordService service;

    @BeforeEach
    @SuppressWarnings("unchecked")
    void setUp() {
        recordMapper = mock(OidcTokenRecordMapper.class);
        eventMapper = mock(OidcTokenEventMapper.class);
        appMapper = mock(AppMapper.class);
        userMapper = mock(UserMapper.class);
        auditService = mock(AuditService.class);
        eventPublisher = mock(IdentityEventPublisher.class);
        properties = mock(OidcTokenProperties.class);
        when(properties.isEnabled()).thenReturn(true);
        ObjectProvider<RegisteredClientRepository> provider = mock(ObjectProvider.class);
        RegisteredClientRepository repository = mock(RegisteredClientRepository.class);
        when(provider.getIfAvailable()).thenReturn(repository);
        service = new OidcTokenRecordService(recordMapper, eventMapper, appMapper, userMapper,
                auditService, eventPublisher, properties, new ObjectMapper(), provider);
    }

    // ============================== 令牌明文绝不落库 ==============================

    @Test
    @DisplayName("快照里只有 SHA-256，令牌明文一个字符都不留")
    void snapshotCarriesHashesNotTokenValues() {
        OidcTokenRecordService.TokenSnapshot snapshot =
                OidcTokenRecordService.snapshotOf(userAuthorization(ACCESS_TOKEN));

        assertEquals(64, snapshot.accessTokenHash().length(), "SHA-256 十六进制固定 64 位");
        assertTrue(snapshot.accessTokenHash().matches("^[0-9a-f]{64}$"));
        assertFalse(snapshot.accessTokenHash().contains(ACCESS_TOKEN));
        // 整个快照转成字符串也不能漏出明文——这是最粗但最有效的一道网
        assertFalse(snapshot.toString().contains(ACCESS_TOKEN), "快照的任何字段都不该带着令牌原值");
    }

    @Test
    @DisplayName("落库的台账行与流水行里都不含令牌明文")
    void persistedRowsNeverCarryTheTokenValue() {
        givenApp();

        service.observe(null, snapshot(), issuedOutcome(), context(), userPrincipal());

        OidcTokenRecordEntity record = capturedRecord();
        assertEquals(64, record.getAccessTokenHash().length());
        assertFalse(String.valueOf(record.getAccessTokenHash()).contains(ACCESS_TOKEN));
        OidcTokenEventEntity event = capturedEvent();
        assertNotNull(event.getDetail());
        assertFalse(event.getDetail().contains(ACCESS_TOKEN), "流水明细里只能有协议元数据");
    }

    // ============================== 归属解析 ==============================

    @Test
    @DisplayName("用户态授权：租户与用户直接取自主体，不查用户表")
    void userSubjectIsResolvedFromThePrincipal() {
        givenApp();

        service.observe(null, snapshot(), issuedOutcome(), context(), userPrincipal());

        OidcTokenRecordEntity record = capturedRecord();
        assertEquals(TENANT, record.getTenantId());
        assertEquals(USER_ID, record.getUserId());
        assertEquals("zhangsan", record.getPrincipalName());
        assertEquals(APP_ID, record.getAppId(), "应用归属仍要按 client_id 查一次，为了拿到 appId 与应用名");
        verifyNoInteractions(userMapper);
    }

    @Test
    @DisplayName("client_credentials：user_id 必须为空，principal_name 是 client_id 而不是用户名")
    void machineGrantHasNoUser() {
        givenApp();
        // SAS 用客户端认证令牌的 getName() 填 principal_name，也就是 client_id 本身
        OAuth2Authorization authorization = OAuth2Authorization.withRegisteredClient(registeredClient())
                .id(AUTHORIZATION_ID)
                .principalName(CLIENT_ID)
                .authorizationGrantType(AuthorizationGrantType.CLIENT_CREDENTIALS)
                .accessToken(bearer(ACCESS_TOKEN))
                .build();

        service.observe(null, OidcTokenRecordService.snapshotOf(authorization), issuedOutcome(), context(),
                OidcTokenRecordService.principalOf(authorization));

        OidcTokenRecordEntity record = capturedRecord();
        assertNull(record.getUserId(), "机器对机器没有用户，把 client_id 当成用户名去查会张冠李戴");
        assertEquals(CLIENT_ID, record.getPrincipalName());
        assertEquals(TENANT, record.getTenantId(), "租户改由应用反推");
        verifyNoInteractions(userMapper);
    }

    @Test
    @DisplayName("内置客户端没有应用行时落到平台租户 0，但记录照写不误")
    void clientWithoutAnAppFallsBackToThePlatformTenant() {
        when(appMapper.selectOne(any())).thenReturn(null);

        service.observe(null, snapshot(), issuedOutcome(), context(), null);

        OidcTokenRecordEntity record = capturedRecord();
        assertEquals(0L, record.getTenantId(),
                "内置的 nexusiam-console 由 DataBootstrap 直接写进注册客户端表，没有 nxi_app 行");
        assertNull(record.getAppId());
        assertEquals(OidcTokenStatus.ACTIVE, record.getStatus());
    }

    @Test
    @DisplayName("同意类事件按登录名反查用户，机器授权那条路绝不反查")
    void consentEventsResolveTheUserByName() {
        givenApp();
        UserEntity user = new UserEntity();
        user.setId(USER_ID);
        when(userMapper.selectOne(any())).thenReturn(user);

        service.record(OidcTokenRecordService.EventDraft.consentOf(OidcTokenPhases.CONSENT_GRANTED,
                "SUCCESS", REGISTERED_CLIENT_ID, "zhangsan", null), context());

        assertEquals(USER_ID, capturedEvent().getUserId());
    }

    // ============================== 合并规则 ==============================

    @Test
    @DisplayName("终态不回退：已吊销的行不会被后来的 save 合并回 ACTIVE")
    void terminalStatusNeverRegresses() {
        givenApp();
        OidcTokenRecordEntity existing = new OidcTokenRecordEntity();
        existing.setId(1L);
        existing.setAuthorizationId(AUTHORIZATION_ID);
        existing.setStatus(OidcTokenStatus.REVOKED);
        existing.setRevokeSource(OidcRevokeSource.CONSOLE);
        existing.setRevokedAt(LocalDateTime.now());
        existing.setRevokedReason("账号失陷");
        when(recordMapper.selectByAuthorizationId(AUTHORIZATION_ID)).thenReturn(existing);

        service.observe(existing, snapshot(), issuedOutcome(), context(), userPrincipal());

        OidcTokenRecordEntity merged = capturedUpdatedRecord();
        assertEquals(OidcTokenStatus.REVOKED, merged.getStatus(), "管理员先吊销、SAS 随后又 save 一次，回退就等于把吊销抹掉");
        assertEquals(OidcRevokeSource.CONSOLE, merged.getRevokeSource());
        assertEquals("账号失陷", merged.getRevokedReason());
    }

    @Test
    @DisplayName("首跳赢、末跳赢：会话与 trace 保留第一次的，令牌哈希取最新的")
    void firstHopWinsForContextAndLastHopWinsForTokens() {
        givenApp();
        OidcTokenRecordEntity existing = new OidcTokenRecordEntity();
        existing.setId(1L);
        existing.setAuthorizationId(AUTHORIZATION_ID);
        existing.setStatus(OidcTokenStatus.CODE_ISSUED);
        existing.setSessionId("session-from-authorize");
        existing.setIp("10.0.0.9");
        existing.setTraceId("trace-from-authorize");
        existing.setTokenIssuedAt(LocalDateTime.now().minusHours(1));
        existing.setAccessTokenHash("f".repeat(64));
        when(recordMapper.selectByAuthorizationId(AUTHORIZATION_ID)).thenReturn(existing);

        service.observe(existing, snapshot(), issuedOutcome(), context(), userPrincipal());

        OidcTokenRecordEntity merged = capturedUpdatedRecord();
        // 授权端点上是用户浏览器与会话，令牌端点上是应用后端；记录后者会使授权发起方归属错误
        assertEquals("session-from-authorize", merged.getSessionId());
        assertEquals("10.0.0.9", merged.getIp());
        assertEquals("trace-from-authorize", merged.getTraceId());
        assertEquals(existing.getTokenIssuedAt(), merged.getTokenIssuedAt(), "首次签发时间不该被刷新覆盖");
        assertNotEquals("f".repeat(64), merged.getAccessTokenHash(),
                "令牌轮换之后必须能按新值定位到这一行，否则 /userinfo 查不到刚换出来的那一个");
    }

    @Test
    @DisplayName("刷新只累加计数，不把首次签发时间冲掉")
    void refreshAccumulatesWithoutRewritingHistory() {
        givenApp();
        OidcTokenRecordEntity existing = new OidcTokenRecordEntity();
        existing.setId(1L);
        existing.setAuthorizationId(AUTHORIZATION_ID);
        existing.setStatus(OidcTokenStatus.ACTIVE);
        existing.setRefreshCount(3);
        when(recordMapper.selectByAuthorizationId(AUTHORIZATION_ID)).thenReturn(existing);

        service.observe(existing, snapshot(), new OidcTokenPhaseClassifier.SaveOutcome(OidcTokenPhases.TOKEN_REFRESHED,
                "SUCCESS", OidcTokenStatus.ACTIVE, null, 1, true, false), context(), userPrincipal());

        assertEquals(4, capturedUpdatedRecord().getRefreshCount());
    }

    // ============================== 审计与事件 ==============================

    @Test
    @DisplayName("用户态签发进审计，且租户与操作人一律显式给，不交给 enrich 去猜")
    void userSubjectIssuanceIsAuditedWithExplicitTenantAndActor() {
        givenApp();

        service.observe(null, snapshot(), issuedOutcome(), context(), userPrincipal());

        AuditEvent event = capturedAudit();
        assertEquals(AuditCategory.TOKEN, event.getCategory());
        assertEquals(OidcTokenRecordService.EVENT_TOKEN_ISSUED, event.getEventType());
        assertEquals(TENANT, event.getTenantId(), "协议端点上 TenantContext 是默认租户，交给 enrich 会记错租户");
        assertEquals(UserPrincipal.TYPE_USER, event.getActorType());
        assertEquals(String.valueOf(USER_ID), event.getActorId(),
                "actor_id 是 VARCHAR(64)，不显式给就是 null，BaselineService 的累加器永远取不到");
        assertEquals("zhangsan", event.getActorName());
        verify(eventPublisher).publish(IdentityEvents.TOKEN_ISSUED, TENANT);
    }

    @Test
    @DisplayName("机器对机器的签发不进审计哈希链——量与人工登录成正比才对")
    void machineGrantIsNotAudited() {
        givenApp();

        service.observe(null, snapshot(), issuedOutcome(), context(), null);

        verifyNoInteractions(auditService);
        verifyNoInteractions(eventPublisher);
        verify(recordMapper).insert(any(OidcTokenRecordEntity.class));
    }

    // ============================== /userinfo 拦截判据 ==============================

    @Test
    @DisplayName("台账里没有这一行时放行：令牌早于本功能签发，不能当成已吊销")
    void unknownTokenIsNotTreatedAsRevoked() {
        when(recordMapper.selectByAccessTokenHash(anyString())).thenReturn(null);

        assertNull(service.revokedRecordOf(ACCESS_TOKEN));
    }

    @Test
    @DisplayName("状态是 REVOKED 但来源是 SAS 自我保护时不拦")
    void providerDefenseDoesNotEnforceAtUserinfo() {
        OidcTokenRecordEntity record = new OidcTokenRecordEntity();
        record.setStatus(OidcTokenStatus.REVOKED);
        record.setRevokeSource(OidcRevokeSource.PROVIDER_DEFENSE);
        when(recordMapper.selectByAccessTokenHash(anyString())).thenReturn(record);

        assertNull(service.revokedRecordOf(ACCESS_TOKEN),
                "毒码保护是形状推导出来的判断，参与拦截就意味着一次误判会直接拒绝活令牌");
    }

    @Test
    @DisplayName("管理员吊销过、状态也是 REVOKED，才拦")
    void deliberateRevocationIsEnforced() {
        OidcTokenRecordEntity record = new OidcTokenRecordEntity();
        record.setAuthorizationId(AUTHORIZATION_ID);
        record.setStatus(OidcTokenStatus.REVOKED);
        record.setRevokeSource(OidcRevokeSource.CONSOLE);
        when(recordMapper.selectByAccessTokenHash(anyString())).thenReturn(record);

        assertEquals(AUTHORIZATION_ID, service.revokedRecordOf(ACCESS_TOKEN).getAuthorizationId());
    }

    // ============================== 失败隔离 ==============================

    @Test
    @DisplayName("写库抛异常时不冒泡：丢掉一条记录是事故，让令牌签发失败是更大的事故")
    void persistenceFailureNeverEscapes() {
        givenApp();
        when(recordMapper.insert(any(OidcTokenRecordEntity.class)))
                .thenThrow(new IllegalStateException("库炸了"));

        service.observe(null, snapshot(), issuedOutcome(), context(), userPrincipal());

        verify(recordMapper).insert(any(OidcTokenRecordEntity.class));
    }

    @Test
    @DisplayName("总闸关掉时一次库都不查、一行都不写")
    void disabledMeansNoWorkAtAll() {
        when(properties.isEnabled()).thenReturn(false);

        service.observe(null, snapshot(), issuedOutcome(), context(), userPrincipal());
        service.record(OidcTokenRecordService.EventDraft.of(OidcTokenPhases.INTROSPECTED, "SUCCESS"), context());
        assertNull(service.loadExisting(AUTHORIZATION_ID));

        verifyNoInteractions(recordMapper, eventMapper, appMapper, auditService);
    }

    // ============================== 夹具 ==============================

    /**
     * 从真实授权对象抽快照，而不是手搓一个 record。
     *
     * <p>这样哈希是 {@code CodecUtils.sha256Hex} 真算出来的、{@code grantType} 是
     * {@code AuthorizationGrantType.getValue()} 真取出来的——手搓夹具等于把「抽取逻辑对不对」
     * 这一半的验证也一起搓没了。</p>
     */
    private static OidcTokenRecordService.TokenSnapshot snapshot() {
        return OidcTokenRecordService.snapshotOf(userAuthorization(ACCESS_TOKEN));
    }

    private void givenApp() {
        AppEntity app = new AppEntity();
        app.setId(APP_ID);
        app.setTenantId(TENANT);
        app.setClientId(CLIENT_ID);
        app.setName("示例应用");
        when(appMapper.selectOne(any())).thenReturn(app);
    }

    private static OidcTokenPhaseClassifier.SaveOutcome issuedOutcome() {
        return new OidcTokenPhaseClassifier.SaveOutcome(OidcTokenPhases.TOKEN_ISSUED, "SUCCESS",
                OidcTokenStatus.ACTIVE, null, 0, true, true);
    }

    private static OidcRequestContext context() {
        return new OidcRequestContext("/oauth2/token", CLIENT_ID, "authorization_code", "openid profile",
                "10.0.0.1", "JUnit", "session-1", "trace-1");
    }

    private static UserPrincipal userPrincipal() {
        return UserPrincipal.builder()
                .id(USER_ID).tenantId(TENANT).username("zhangsan").displayName("张三")
                .principalType(UserPrincipal.TYPE_USER).sessionId("session-1")
                .build();
    }

    private static OAuth2Authorization userAuthorization(String accessTokenValue) {
        return OAuth2Authorization.withRegisteredClient(registeredClient())
                .id(AUTHORIZATION_ID)
                .principalName("zhangsan")
                .authorizationGrantType(AuthorizationGrantType.AUTHORIZATION_CODE)
                .attribute(java.security.Principal.class.getName(),
                        new UsernamePasswordAuthenticationToken(userPrincipal(), null))
                .accessToken(bearer(accessTokenValue))
                .build();
    }

    private static OAuth2AccessToken bearer(String value) {
        return new OAuth2AccessToken(OAuth2AccessToken.TokenType.BEARER, value,
                Instant.parse("2026-09-17T02:00:00Z"), Instant.parse("2026-09-17T03:00:00Z"));
    }

    /**
     * {@code RegisteredClient.build()} 会断言授权类型与认证方式非空、授权码模式必须有回调地址，
     * 少一项就直接抛 {@code IllegalArgumentException}——这份夹具因此不能只给 id 与 client_id。
     */
    private static RegisteredClient registeredClient() {
        return RegisteredClient.withId(REGISTERED_CLIENT_ID)
                .clientId(CLIENT_ID)
                .clientName("示例应用")
                .clientAuthenticationMethod(ClientAuthenticationMethod.CLIENT_SECRET_BASIC)
                .authorizationGrantType(AuthorizationGrantType.AUTHORIZATION_CODE)
                .authorizationGrantType(AuthorizationGrantType.CLIENT_CREDENTIALS)
                .redirectUri("https://app.example.com/callback")
                .scope("openid")
                .build();
    }

    private OidcTokenRecordEntity capturedRecord() {
        ArgumentCaptor<OidcTokenRecordEntity> captor = ArgumentCaptor.forClass(OidcTokenRecordEntity.class);
        verify(recordMapper).insert(captor.capture());
        return captor.getValue();
    }

    private OidcTokenRecordEntity capturedUpdatedRecord() {
        ArgumentCaptor<OidcTokenRecordEntity> captor = ArgumentCaptor.forClass(OidcTokenRecordEntity.class);
        verify(recordMapper).updateById(captor.capture());
        return captor.getValue();
    }

    private OidcTokenEventEntity capturedEvent() {
        ArgumentCaptor<OidcTokenEventEntity> captor = ArgumentCaptor.forClass(OidcTokenEventEntity.class);
        verify(eventMapper).insert(captor.capture());
        return captor.getValue();
    }

    private AuditEvent capturedAudit() {
        ArgumentCaptor<AuditEvent> captor = ArgumentCaptor.forClass(AuditEvent.class);
        verify(auditService).record(captor.capture());
        return captor.getValue();
    }

    @Test
    @DisplayName("主体属性缺失时 principalOf 返回 null，不抛")
    void principalOfToleratesAMissingAttribute() {
        OAuth2Authorization authorization = OAuth2Authorization.withRegisteredClient(registeredClient())
                .id(AUTHORIZATION_ID)
                .principalName(CLIENT_ID)
                .authorizationGrantType(AuthorizationGrantType.CLIENT_CREDENTIALS)
                .build();

        assertNull(OidcTokenRecordService.principalOf(authorization));
        assertNull(OidcTokenRecordService.principalOf(null));
    }
}
