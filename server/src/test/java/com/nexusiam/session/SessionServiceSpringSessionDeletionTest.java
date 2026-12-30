package com.nexusiam.session;

import com.baomidou.mybatisplus.core.MybatisConfiguration;
import com.baomidou.mybatisplus.core.metadata.TableInfoHelper;
import com.nexusiam.audit.AuditService;
import com.nexusiam.common.api.BizException;
import com.nexusiam.common.event.IdentityEventPublisher;
import com.nexusiam.device.DeviceService;
import com.nexusiam.notify.spi.NotificationPort;
import com.nexusiam.risk.impl.GeoLocationService;
import com.nexusiam.session.impl.SessionPolicyService;
import com.nexusiam.session.impl.SessionProperties;
import com.nexusiam.session.impl.SessionRedisStore;
import com.nexusiam.session.impl.SessionService;
import com.nexusiam.session.impl.SingleLogoutService;
import com.nexusiam.session.impl.entity.SessionEntity;
import com.nexusiam.session.impl.mapper.SessionMapper;
import com.nexusiam.session.spi.TokenRevocationPort;
import org.apache.ibatis.builder.MapperBuilderAssistant;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.ObjectProvider;
import org.springframework.session.Session;
import org.springframework.session.SessionRepository;

import java.time.LocalDateTime;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Optional;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyInt;
import static org.mockito.Mockito.doReturn;
import static org.mockito.Mockito.doThrow;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

/**
 * 会话终止必须删除浏览器真正持有的那条 Spring Session（纯 Mockito，无 Spring 上下文/DB/Redis）。
 *
 * <p>本类维护的键是 {@code nexusiam:session:<id>}，Spring Session 的键是
 * {@code nexusiam:session:sessions:<id>}：只清前者时，会话行写着 REVOKED，浏览器下一次请求
 * 仍被 {@code SessionRepositoryFilter} 判定为已登录，强制下线、改密下线与劫持处置均不产生实际效果。</p>
 */
class SessionServiceSpringSessionDeletionTest {

    private static final Long TENANT = 1L;
    private static final Long USER_ID = 42L;
    private static final String KEPT = "session-kept";
    private static final String OTHER = "session-other";
    private static final String REDIS_ONLY = "session-redis-only";

    private SessionMapper sessionMapper;
    private SessionRedisStore redisStore;
    private SessionRepository<Session> springSessions;
    private ObjectProvider<SessionRepository<? extends Session>> repositoryProvider;
    private SessionService service;

    /** LambdaQueryWrapper / LambdaUpdateWrapper 即时解析列名，脱离 Spring/MyBatis 时需手工初始化表元数据缓存。 */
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
        springSessions = mock(SessionRepository.class);
        repositoryProvider = mock(ObjectProvider.class);
        // getIfAvailable 的返回类型是通配符捕获，when/thenReturn 过不了泛型检查，doReturn 不做这层校验
        doReturn(springSessions).when(repositoryProvider).getIfAvailable();
        SessionPolicyService policyService = mock(SessionPolicyService.class);
        // 本类固定 Spring Session 的删除行为，单点登出保持关闭
        when(policyService.resolveForSession(any(), any(), any()))
                .thenReturn(SessionPolicyService.EffectivePolicy.builder().sloEnabled(false).build());
        service = new SessionService(mock(SessionProperties.class), sessionMapper, redisStore,
                policyService, mock(SingleLogoutService.class), mock(DeviceService.class),
                mock(GeoLocationService.class), mock(AuditService.class), mock(IdentityEventPublisher.class),
                Optional.<NotificationPort>empty(), Optional.<TokenRevocationPort>empty(), Runnable::run,
                repositoryProvider, mock(ObjectProvider.class), mock(ObjectProvider.class));
    }

    @Test
    @DisplayName("管理员强制下线：会话行改终态之外，还要删掉 Spring Session")
    void forceLogoutDeletesTheSpringSession() {
        SessionEntity entity = session(OTHER);
        when(sessionMapper.selectById(OTHER)).thenReturn(entity);

        service.revoke(OTHER, SessionEntity.REASON_ADMIN);

        verify(springSessions).deleteById(OTHER);
        assertThat(entity.getStatus()).isEqualTo(SessionEntity.STATUS_REVOKED);
        verify(redisStore).remove(OTHER);
    }

    @Test
    @DisplayName("批量下线：其它会话的 Spring Session 全删，发起改密的那条必须留着")
    void bulkDisposalDeletesOtherSpringSessionsButKeepsTheCurrentOne() {
        when(sessionMapper.selectList(any())).thenReturn(List.of(session(KEPT), session(OTHER)));
        when(redisStore.sessionIdsOf(TENANT, USER_ID))
                .thenReturn(new LinkedHashSet<>(List.of(KEPT, OTHER, REDIS_ONLY)));

        service.revokeAllOfUser(TENANT, USER_ID, SessionEntity.REASON_PASSWORD_CHANGED, KEPT);

        verify(springSessions).deleteById(OTHER);
        // 只存在于 Redis 索引里的那条（库里已不是 ACTIVE）同样持有浏览器会话
        verify(springSessions).deleteById(REDIS_ONLY);
        verify(springSessions, never()).deleteById(KEPT);
    }

    @Test
    @DisplayName("空闲/绝对超时：markExpired 这条路径也要删 Spring Session")
    void idleTimeoutDeletesTheSpringSession() {
        SessionEntity entity = session(OTHER);
        entity.setAbsoluteExpireAt(LocalDateTime.now().minusMinutes(1));
        entity.setIdleExpireAt(LocalDateTime.now().plusMinutes(30));
        when(sessionMapper.selectById(OTHER)).thenReturn(entity);

        assertThatThrownBy(() -> service.touch(OTHER, "10.0.0.1", "fp"))
                .isInstanceOf(BizException.class);

        verify(springSessions).deleteById(OTHER);
        assertThat(entity.getStatus()).isEqualTo(SessionEntity.STATUS_EXPIRED);
    }

    @Test
    @DisplayName("定时清理过期会话：逐条删掉对应的 Spring Session")
    void staleSweepDeletesTheSpringSessions() {
        Map<String, Object> row = Map.of("id", OTHER, "tenant_id", TENANT, "user_id", USER_ID);
        when(sessionMapper.selectStaleIds(any(), anyInt())).thenReturn(List.of(row));

        service.expireStaleSessions();

        verify(springSessions).deleteById(OTHER);
        verify(redisStore).remove(OTHER);
    }

    @Test
    @DisplayName("库里和缓存都查不到这条会话时，仍然清掉浏览器侧的 Spring Session")
    void unknownSessionStillClearsTheBrowserSide() {
        service.revoke(OTHER, SessionEntity.REASON_ADMIN);

        verify(springSessions).deleteById(OTHER);
        verify(redisStore).remove(OTHER);
    }

    @Test
    @DisplayName("删除 Spring Session 失败不回滚已经生效的吊销")
    void deleteFailureDoesNotUndoTheRevocation() {
        SessionEntity entity = session(OTHER);
        when(sessionMapper.selectById(OTHER)).thenReturn(entity);
        doThrow(new IllegalStateException("Redis 抖了一下")).when(springSessions).deleteById(OTHER);

        service.revoke(OTHER, SessionEntity.REASON_HIJACK);

        assertThat(entity.getStatus()).isEqualTo(SessionEntity.STATUS_REVOKED);
        assertThat(entity.getLogoutReason()).isEqualTo(SessionEntity.REASON_HIJACK);
        verify(redisStore).remove(OTHER);
    }

    @Test
    @DisplayName("SessionRepository 不在场（未启用 Spring Session）时吊销照常完成")
    void absentRepositoryStillRevokes() {
        when(repositoryProvider.getIfAvailable()).thenReturn(null);
        SessionEntity entity = session(OTHER);
        when(sessionMapper.selectById(OTHER)).thenReturn(entity);

        service.revoke(OTHER, SessionEntity.REASON_ADMIN);

        assertThat(entity.getStatus()).isEqualTo(SessionEntity.STATUS_REVOKED);
        verify(redisStore).remove(OTHER);
    }

    private static SessionEntity session(String id) {
        SessionEntity entity = new SessionEntity();
        entity.setId(id);
        entity.setTenantId(TENANT);
        entity.setUserId(USER_ID);
        entity.setPrincipalName("synced.user");
        entity.setPrincipalType(SessionEntity.PRINCIPAL_USER);
        entity.setStatus(SessionEntity.STATUS_ACTIVE);
        return entity;
    }
}