package com.nexusiam.session.impl;

import com.baomidou.mybatisplus.core.MybatisConfiguration;
import com.baomidou.mybatisplus.core.metadata.TableInfoHelper;
import com.nexusiam.audit.AuditService;
import com.nexusiam.auth.oidc.OidcSubjectResolver;
import com.nexusiam.common.api.BizException;
import com.nexusiam.common.api.ErrorCode;
import com.nexusiam.common.event.IdentityEventPublisher;
import com.nexusiam.common.tenant.AppTenantDirectory;
import com.nexusiam.common.tenant.TenantFederationDirectory;
import com.nexusiam.device.DeviceService;
import com.nexusiam.notify.spi.NotificationPort;
import com.nexusiam.risk.impl.GeoLocationService;
import com.nexusiam.session.impl.entity.SessionEntity;
import com.nexusiam.session.impl.entity.SessionPolicyEntity;
import com.nexusiam.session.impl.mapper.SessionMapper;
import com.nexusiam.session.impl.mapper.SessionPolicyMapper;
import com.nexusiam.session.spi.SessionPort;
import com.nexusiam.session.spi.TokenRevocationPort;
import com.nimbusds.jose.jwk.source.JWKSource;
import com.nimbusds.jose.proc.SecurityContext;
import org.apache.ibatis.builder.MapperBuilderAssistant;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.ObjectProvider;
import org.springframework.jdbc.core.JdbcTemplate;

import java.time.Duration;
import java.time.LocalDateTime;
import java.util.List;
import java.util.Optional;
import java.util.Set;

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
 * 会话策略的四个字段必须真正到达决策点（纯 Mockito，无 Spring 上下文/DB）。
 *
 * <p>本类覆盖一类特定缺陷：字段在界面上可配、在库里落库、在「生效策略试算」中可见，
 * 但运行时读取的是 {@code nexusiam.session.*} 的全局配置。此时管理员关闭劫持检测、
 * 把单点登出改为前端通道、把记住我改为 30 天，界面显示配置成功而运行行为不变。
 * 该状态比字段不存在更危险：字段不存在时管理员知道需要修改配置文件。</p>
 *
 * <p>记住我是三态而不是两态，三条用例分别覆盖：{@code null}（配置档，沿用倍率）、
 * {@code 0}（本作用域显式不提供）、{@code >0}（固定天数）。把 null 折叠成 0 会使所有
 * 未命中任何策略的部署失去记住我能力，属于核心功能回归。</p>
 */
class SessionPolicyEnforcementTest {

    private static final Long TENANT = 7L;
    private static final Long USER_ID = 42L;
    private static final String SESSION_ID = "session-enforcement";
    private static final String ORIGINAL_IP = "10.20.30.40";
    private static final String ROAMING_IP = "172.16.99.8";

    private SessionMapper sessionMapper;
    private SessionRedisStore redisStore;
    private SessionPolicyService policyService;
    private SingleLogoutService singleLogoutService;
    private SessionProperties properties;
    private SessionService service;
    private ObjectProvider<AppTenantDirectory> appTenantDirectory;
    private ObjectProvider<TenantFederationDirectory> federationDirectory;

    /** LambdaUpdateWrapper 即时解析列名，脱离 Spring/MyBatis 时需手工初始化表元数据缓存。 */
    @BeforeAll
    static void initMybatisPlusTableInfo() {
        MapperBuilderAssistant assistant = new MapperBuilderAssistant(new MybatisConfiguration(), "");
        TableInfoHelper.initTableInfo(assistant, SessionEntity.class);
    }

    @BeforeEach
    @SuppressWarnings("unchecked")
    void setUp() {
        sessionMapper = mock(SessionMapper.class);
        redisStore = mock(SessionRedisStore.class);
        policyService = mock(SessionPolicyService.class);
        singleLogoutService = mock(SingleLogoutService.class);
        // 使用真实例：记住我倍率与空闲下限的兜底都读取它，mock 只会返回全 0，
        // 断言将退化为验证 Mockito 的默认返回值
        properties = new SessionProperties();
        appTenantDirectory = mock(ObjectProvider.class);
        federationDirectory = mock(ObjectProvider.class);
        GeoLocationService geoLocationService = mock(GeoLocationService.class);
        when(geoLocationService.resolve(any(), any())).thenReturn(GeoLocationService.GeoInfo.builder().build());
        service = new SessionService(properties, sessionMapper, redisStore, policyService, singleLogoutService,
                mock(DeviceService.class), geoLocationService, mock(AuditService.class),
                mock(IdentityEventPublisher.class), Optional.<NotificationPort>empty(),
                Optional.<TokenRevocationPort>empty(), Runnable::run, mock(ObjectProvider.class),
                appTenantDirectory, federationDirectory);
    }

    // ============================== 记住我：三态 ==============================

    @Test
    @DisplayName("记住我天数 > 0：绝对时长按天数计算，不再乘全局倍率")
    void rememberMeDaysOverridesTheGlobalMultiplier() {
        stubPolicy(policy().rememberMeDays(30).build());

        SessionPort.SessionInfo info = service.register(registerRequest(true));

        assertEquals(30L * 1440, minutesBetween(info.getLoginAt(), info.getAbsoluteExpireAt()));
        // 空闲窗口仍抬到全局下限：记住我延长的是绝对时长，不是空闲超时
        assertEquals(properties.getRememberMeIdleTimeoutMinutes(),
                minutesBetween(info.getLoginAt(), info.getIdleExpireAt()));
    }

    @Test
    @DisplayName("记住我天数 = 0：勾选后也不延长，绝对与空闲都按普通会话处理")
    void zeroDaysMeansThisScopeDoesNotOfferRememberMe() {
        stubPolicy(policy().rememberMeDays(0).build());

        SessionPort.SessionInfo info = service.register(registerRequest(true));

        assertEquals(480, minutesBetween(info.getLoginAt(), info.getAbsoluteExpireAt()));
        assertEquals(30, minutesBetween(info.getLoginAt(), info.getIdleExpireAt()));
    }

    @Test
    @DisplayName("配置档没有记住我天数（null）：沿用全局倍率，既有部署的时长不变")
    void configTierKeepsTheMultiplierBehaviour() {
        stubPolicy(policy().rememberMeDays(null).build());

        SessionPort.SessionInfo info = service.register(registerRequest(true));

        assertEquals(480L * properties.getRememberMeMultiplier(),
                minutesBetween(info.getLoginAt(), info.getAbsoluteExpireAt()));
        assertEquals(properties.getRememberMeIdleTimeoutMinutes(),
                minutesBetween(info.getLoginAt(), info.getIdleExpireAt()));
    }

    @Test
    @DisplayName("未勾选记住我：天数配置再大也不影响普通会话")
    void rememberMeDaysOnlyAppliesWhenTheUserOptedIn() {
        stubPolicy(policy().rememberMeDays(30).build());

        SessionPort.SessionInfo info = service.register(registerRequest(false));

        assertEquals(480, minutesBetween(info.getLoginAt(), info.getAbsoluteExpireAt()));
    }

    // ============================== 劫持检测 ==============================

    @Test
    @DisplayName("策略关掉劫持检测：IP 跨网段且指纹变化也不判定可疑、不下线")
    void policyCanDisableHijackDetection() {
        stubPolicy(policy().hijackDetection(false).build());
        when(redisStore.find(SESSION_ID)).thenReturn(activeSession());

        SessionPort.SessionInfo info = service.touch(SESSION_ID, ROAMING_IP, "fp-new");

        assertFalse(info.isHijackSuspected());
        verify(redisStore, never()).markHijack(any());
    }

    @Test
    @DisplayName("策略开启劫持检测：同样的突变立刻判定可疑并强制终止会话")
    void policyCanEnableHijackDetection() {
        stubPolicy(policy().hijackDetection(true).build());
        when(redisStore.find(SESSION_ID)).thenReturn(activeSession());

        BizException thrown = assertThrows(BizException.class,
                () -> service.touch(SESSION_ID, ROAMING_IP, "fp-new"));

        assertEquals(ErrorCode.SESSION_REVOKED, thrown.getErrorCode());
        verify(redisStore).markHijack(SESSION_ID);
    }

    @Test
    @DisplayName("全局配置开启、策略关闭：以策略为准，即界面显示与实际行为不一致的情形")
    void policyWinsOverTheGlobalSwitch() {
        properties.setHijackDetection(true);
        stubPolicy(policy().hijackDetection(false).build());
        when(redisStore.find(SESSION_ID)).thenReturn(activeSession());

        assertFalse(service.touch(SESSION_ID, ROAMING_IP, "fp-new").isHijackSuspected());
    }

    // ============================== 单点登出 ==============================

    @Test
    @DisplayName("策略关掉单点登出：处置动作不再向各应用扇出，会话本身照常终止")
    void policyCanDisableSingleLogoutFanOut() {
        stubPolicy(policy().sloEnabled(false).build());
        when(sessionMapper.selectById(SESSION_ID)).thenReturn(activeSession());

        service.revoke(SESSION_ID, SessionEntity.REASON_ADMIN);

        verifyNoInteractions(singleLogoutService);
        assertEquals(SessionEntity.STATUS_REVOKED, sessionMapper.selectById(SESSION_ID).getStatus());
    }

    @Test
    @DisplayName("策略开启单点登出：处置动作照常扇出")
    void policyCanEnableSingleLogoutFanOut() {
        properties.setSloEnabled(false);
        stubPolicy(policy().sloEnabled(true).build());
        when(sessionMapper.selectById(SESSION_ID)).thenReturn(activeSession());
        when(singleLogoutService.resolveTargets(eq(TENANT), eq(SESSION_ID), any())).thenReturn(List.of());

        service.revoke(SESSION_ID, SessionEntity.REASON_ADMIN);

        verify(singleLogoutService).logout(eq(TENANT), eq(SESSION_ID), eq("42"), eq(USER_ID), any());
    }

    @Test
    @DisplayName("登出模式取自命中策略，不是全局配置")
    void logoutModeComesFromTheResolvedPolicy() {
        properties.setSloMode(SingleLogoutService.MODE_BACK_CHANNEL);
        SessionPolicyService realPolicyService = mock(SessionPolicyService.class);
        when(realPolicyService.resolveForSession(any(), any(), any()))
                .thenReturn(policy().sloEnabled(true).sloMode(SingleLogoutService.MODE_FRONT_CHANNEL).build());
        JWKSource<SecurityContext> jwkSource = mock(JWKSource.class);
        SingleLogoutService logoutService = new SingleLogoutService(properties, redisStore,
                jwkSource, mock(JdbcTemplate.class),
                new OidcSubjectResolver(mock(ObjectProvider.class)), realPolicyService);

        // 空 target 清单会在签令牌之前返回，但 mode 已计算完成——因此只固定模式来源，不涉及密钥
        SingleLogoutService.SloResult result = logoutService.logout(TENANT, SESSION_ID, "42", USER_ID, List.of());

        assertEquals(SingleLogoutService.MODE_FRONT_CHANNEL, result.getMode());
    }

    // ============================== 会话建立之后的解析 ==============================

    @Test
    @DisplayName("会话登录过多个应用：取 appId 最小的那条，结果不随 Redis Set 的遍历顺序变")
    void sessionResolutionPicksTheSmallestAppIdDeterministically() {
        SessionPolicyMapper policyMapper = mock(SessionPolicyMapper.class);
        SessionPolicyService realService = new SessionPolicyService(policyMapper, properties,
                mock(IdentityEventPublisher.class), Optional.empty());
        SessionPolicyEntity appPolicy = new SessionPolicyEntity();
        appPolicy.setId(88L);
        appPolicy.setTenantId(TENANT);
        appPolicy.setName("应用级策略");
        appPolicy.setScopeType(SessionPolicyEntity.SCOPE_APP);
        appPolicy.setScopeId(3L);
        appPolicy.setStatus(SessionPolicyEntity.STATUS_ACTIVE);
        when(policyMapper.findActiveScoped(TENANT, SessionPolicyEntity.SCOPE_APP, 3L, null)).thenReturn(appPolicy);

        assertEquals(Long.valueOf(88L),
                realService.resolveForSession(TENANT, List.of(9L, 3L, 5L), USER_ID).getPolicyId());
        assertEquals(Long.valueOf(88L),
                realService.resolveForSession(TENANT, List.of(5L, 9L, 3L), USER_ID).getPolicyId());
    }

    @Test
    @DisplayName("记住我天数超出 0-3650：保存期即拒绝，不留到换算分钟时 int 溢出")
    void rememberMeDaysIsBoundedAtSaveTime() {
        SessionPolicyService realService = new SessionPolicyService(mock(SessionPolicyMapper.class), properties,
                mock(IdentityEventPublisher.class), Optional.empty());
        SessionPolicyEntity form = new SessionPolicyEntity();
        form.setName("越界策略");
        form.setScopeType(SessionPolicyEntity.SCOPE_TENANT);
        form.setRememberMeDays(4000);

        BizException thrown = assertThrows(BizException.class, () -> realService.create(TENANT, form));

        assertEquals(ErrorCode.VALIDATION_FAILED, thrown.getErrorCode());
        assertTrue(thrown.getMessage().contains("3650"));
    }

    // ============================== 跨租户联邦会话时长 ==============================

    @Test
    @DisplayName("联邦登录的会话寿命被联邦 TTL 收紧，空闲窗口一并压进去")
    void aFederatedLoginIsBoundedByTheFederationTtl() {
        stubPolicy(policy().build());
        stubFederation(9L, 600);

        SessionPort.SessionInfo info = service.register(registerRequest(false, 31L));

        assertEquals(10, minutesBetween(info.getLoginAt(), info.getAbsoluteExpireAt()));
        assertEquals(10, minutesBetween(info.getLoginAt(), info.getIdleExpireAt()),
                "空闲窗口不压进去的话，30 分钟空闲之后的每一次续期都会把「联邦会话 10 分钟」架空");
    }

    @Test
    @DisplayName("联邦 TTL 只收紧不放宽：比策略更长时按策略走")
    void theFederationTtlOnlyShrinksNeverExtends() {
        stubPolicy(policy().build());
        stubFederation(9L, 7 * 24 * 3600);

        SessionPort.SessionInfo info = service.register(registerRequest(false, 31L));

        assertEquals(480, minutesBetween(info.getLoginAt(), info.getAbsoluteExpireAt()));
    }

    @Test
    @DisplayName("记住我不能突破联邦 TTL：勾选记住我的联邦登录同样受上限约束")
    void rememberMeCannotOutliveTheFederationTtl() {
        stubPolicy(policy().rememberMeDays(30).build());
        stubFederation(9L, 3600);

        SessionPort.SessionInfo info = service.register(registerRequest(true, 31L));

        assertEquals(60, minutesBetween(info.getLoginAt(), info.getAbsoluteExpireAt()));
        assertEquals(60, minutesBetween(info.getLoginAt(), info.getIdleExpireAt()));
    }

    @Test
    @DisplayName("同租户登录一次都不查联邦，会话时长完全按策略")
    void aSameTenantLoginKeepsThePolicyLifetime() {
        stubPolicy(policy().build());
        AppTenantDirectory apps = mock(AppTenantDirectory.class);
        when(apps.tenantIdOfApp(31L)).thenReturn(Optional.of(TENANT));
        when(appTenantDirectory.getIfAvailable()).thenReturn(apps);
        TenantFederationDirectory federations = mock(TenantFederationDirectory.class);
        when(federationDirectory.getIfAvailable()).thenReturn(federations);

        SessionPort.SessionInfo info = service.register(registerRequest(false, 31L));

        assertEquals(480, minutesBetween(info.getLoginAt(), info.getAbsoluteExpireAt()));
        // 端口本身需被查询一次可用性，但联邦授权不应被查询
        verifyNoInteractions(federations);
    }

    @Test
    @DisplayName("没有联邦授权时不收紧：放行与否由授权端点判，这里不是授权判定点")
    void withoutAFederationGrantTheLifetimeIsUntouched() {
        stubPolicy(policy().build());
        AppTenantDirectory apps = mock(AppTenantDirectory.class);
        when(apps.tenantIdOfApp(31L)).thenReturn(Optional.of(9L));
        when(appTenantDirectory.getIfAvailable()).thenReturn(apps);
        when(federationDirectory.getIfAvailable()).thenReturn(mock(TenantFederationDirectory.class));

        SessionPort.SessionInfo info = service.register(registerRequest(false, 31L));

        assertEquals(480, minutesBetween(info.getLoginAt(), info.getAbsoluteExpireAt()));
    }

    /** 应用属于另一个租户，且两个租户之间有一条带 TTL 的联邦授权。 */
    @SuppressWarnings("unchecked")
    private void stubFederation(Long appTenant, int ttlSeconds) {
        AppTenantDirectory apps = mock(AppTenantDirectory.class);
        when(apps.tenantIdOfApp(31L)).thenReturn(Optional.of(appTenant));
        when(appTenantDirectory.getIfAvailable()).thenReturn(apps);
        TenantFederationDirectory federations = mock(TenantFederationDirectory.class);
        when(federations.active(TENANT, appTenant)).thenReturn(Optional.of(
                new TenantFederationDirectory.FederationRef(Set.of(), Set.of(), ttlSeconds)));
        when(federationDirectory.getIfAvailable()).thenReturn(federations);
    }

    // ============================== 夹具 ==============================

    private void stubPolicy(SessionPolicyService.EffectivePolicy policy) {
        when(policyService.resolveEffective(any(), any(), any())).thenReturn(policy);
        when(policyService.resolveForSession(any(), any(), any())).thenReturn(policy);
    }

    /** 480/30/不限并发，四个被测字段由各用例自己覆盖。 */
    private static SessionPolicyService.EffectivePolicy.EffectivePolicyBuilder policy() {
        return SessionPolicyService.EffectivePolicy.builder()
                .policyId(1L)
                .name("被命中的策略")
                .scopeType(SessionPolicyEntity.SCOPE_TENANT)
                .absoluteTimeoutMinutes(480)
                .idleTimeoutMinutes(30)
                .maxConcurrentSessions(0)
                .concurrentStrategy(ConcurrencyPolicy.STRATEGY_KICK_OLDEST)
                .hijackDetection(true)
                .sloEnabled(true)
                .sloMode(SingleLogoutService.MODE_BACK_CHANNEL)
                .source("TENANT:" + TENANT);
    }

    private static SessionPort.RegisterRequest registerRequest(boolean rememberMe) {
        return registerRequest(rememberMe, null);
    }

    private static SessionPort.RegisterRequest registerRequest(boolean rememberMe, Long appId) {
        return SessionPort.RegisterRequest.builder()
                .appId(appId)
                .tenantId(TENANT)
                .userId(USER_ID)
                .principalName("zhangsan")
                .httpSessionId(SESSION_ID)
                .ip(ORIGINAL_IP)
                .userAgent("Mozilla/5.0")
                .deviceFingerprint("fp-original")
                .authMethod("PASSWORD")
                .rememberMe(rememberMe)
                .build();
    }

    /** 库里那条会话的指纹必须是派生后的值：touch 会再派生一次，与原始串比较永远不相等。 */
    private static SessionEntity activeSession() {
        LocalDateTime now = LocalDateTime.now();
        SessionEntity entity = new SessionEntity();
        entity.setId(SESSION_ID);
        entity.setTenantId(TENANT);
        entity.setUserId(USER_ID);
        entity.setPrincipalName("zhangsan");
        entity.setPrincipalType(SessionEntity.PRINCIPAL_USER);
        entity.setSessionType(SessionEntity.TYPE_WEB);
        entity.setIp(ORIGINAL_IP);
        entity.setDeviceFp(DeviceService.deriveFingerprint("fp-original", "Mozilla/5.0", ORIGINAL_IP));
        entity.setUserAgent("Mozilla/5.0");
        entity.setHijackSuspected(0);
        entity.setLoginAt(now.minusMinutes(5));
        entity.setLastAccessAt(now.minusMinutes(1));
        entity.setAbsoluteExpireAt(now.plusMinutes(480));
        entity.setIdleExpireAt(now.plusMinutes(30));
        entity.setStatus(SessionEntity.STATUS_ACTIVE);
        return entity;
    }

    private static long minutesBetween(LocalDateTime from, LocalDateTime to) {
        return Duration.between(from, to).toMinutes();
    }
}