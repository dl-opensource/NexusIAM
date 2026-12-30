package com.nexusiam.authz;

import com.baomidou.mybatisplus.core.MybatisConfiguration;
import com.baomidou.mybatisplus.core.metadata.TableInfoHelper;
import com.nexusiam.audit.AuditService;
import com.nexusiam.authz.entity.SubjectRoleEntity;
import com.nexusiam.authz.mapper.SubjectRoleMapper;
import com.nexusiam.authz.service.RoleService;
import com.nexusiam.authz.service.SubjectRoleService;
import com.nexusiam.authz.support.AuthzCache;
import com.nexusiam.authz.support.AuthzCacheInvalidator;
import com.nexusiam.authz.support.SubjectScopeResolver;
import com.nexusiam.common.event.IdentityEvent;
import com.nexusiam.common.event.IdentityEventPublisher;
import com.nexusiam.identity.spi.UserDirectoryPort;
import com.nexusiam.session.impl.RedisLockSupport;
import org.apache.ibatis.builder.MapperBuilderAssistant;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.mockito.ArgumentCaptor;
import org.mockito.ArgumentMatchers;
import org.springframework.beans.factory.ObjectProvider;
import org.springframework.scheduling.annotation.Scheduled;
import org.springframework.transaction.annotation.Transactional;

import java.lang.reflect.Method;
import java.time.Duration;
import java.time.LocalDateTime;
import java.util.List;
import java.util.function.Supplier;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.ArgumentMatchers.isNull;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

/**
 * 到期授权自动回收的多节点互斥（纯 Mockito，无 Spring 上下文/DB/Redis）。
 *
 * <p>这条链路的重复执行会打到真实用户身上：每回收一条绑定就同步发一次 ROLE_REVOKED 事件，
 * 而 {@code WebhookEventListener} 是普通 {@code @EventListener}，在发布线程上直接出网。
 * N 个副本同时扫到同一批过期绑定，下游就会收到 N 份"你的权限已被回收"。</p>
 */
class SubjectRoleServiceExpiryLockTest {

    private static final String EXPECTED_LOCK = "authz:subject-role-expire";
    private static final Long TENANT = 7L;

    private SubjectRoleMapper subjectRoleMapper;
    private AuthzCache authzCache;
    private IdentityEventPublisher eventPublisher;
    private RedisLockSupport lockSupport;
    private SubjectRoleService service;

    /** LambdaUpdateWrapper.set() 会即时解析列名，脱离 Spring/MyBatis 时需手工初始化表元数据缓存。 */
    @BeforeAll
    static void initMybatisPlusTableInfo() {
        MapperBuilderAssistant assistant = new MapperBuilderAssistant(new MybatisConfiguration(), "");
        TableInfoHelper.initTableInfo(assistant, SubjectRoleEntity.class);
    }

    @BeforeEach
    @SuppressWarnings("unchecked")
    void setUp() {
        subjectRoleMapper = mock(SubjectRoleMapper.class);
        authzCache = mock(AuthzCache.class);
        eventPublisher = mock(IdentityEventPublisher.class);
        lockSupport = mock(RedisLockSupport.class);
        ObjectProvider<UserDirectoryPort> directoryPort = mock(ObjectProvider.class);
        service = new SubjectRoleService(subjectRoleMapper, mock(RoleService.class),
                mock(SubjectScopeResolver.class), new AuthzCacheInvalidator(authzCache),
                mock(AuditService.class), eventPublisher,
                directoryPort, lockSupport);
    }

    @Test
    @DisplayName("抢到锁：照常回收，并且回收几条就发几条事件")
    void revokeRunsWhenLockIsAcquired() {
        grantLock();
        when(subjectRoleMapper.selectExpired(any(LocalDateTime.class))).thenReturn(List.of(expiredBinding()));
        when(subjectRoleMapper.update(any(), any())).thenReturn(1);

        int revoked = service.revokeExpiredGrants();

        assertEquals(1, revoked);
        verify(subjectRoleMapper).update(any(), any());
        verify(authzCache).evictSubject(TENANT, "USER", 42L);
        verify(eventPublisher).publish(any(IdentityEvent.class));
    }

    @Test
    @DisplayName("没抢到锁：连扫描都不做，更不能发事件——那正是下游会收到重复通知的地方")
    void revokeIsSkippedWhenAnotherNodeHoldsTheLock() {
        int revoked = service.revokeExpiredGrants();

        assertEquals(0, revoked);
        verify(subjectRoleMapper, never()).selectExpired(any(LocalDateTime.class));
        verify(subjectRoleMapper, never()).update(any(), any());
        verify(eventPublisher, never()).publish(any(IdentityEvent.class));
    }

    @Test
    @DisplayName("锁名固定为 authz:subject-role-expire，TTL 不短于「扫全表 + 逐条同步发通知」的耗时")
    void lockNameAndTtlAreTheIntendedOnes() {
        service.revokeExpiredGrants();

        ArgumentCaptor<String> name = ArgumentCaptor.forClass(String.class);
        ArgumentCaptor<Duration> ttl = ArgumentCaptor.forClass(Duration.class);
        verify(lockSupport).callWithLock(name.capture(), ttl.capture(),
                ArgumentMatchers.<Supplier<Integer>>any(), isNull());
        assertEquals(EXPECTED_LOCK, name.getValue());
        assertTrue(ttl.getValue().toMinutes() >= 5,
                "扫描不带 LIMIT，TTL 短于单轮耗时会让锁在半途过期，另一个节点重新发一遍事件：" + ttl.getValue());
    }

    @Test
    @DisplayName("扫描间隔走 ${属性:默认值} 占位，运维改配置即可调频，不用重新构建")
    void scheduleIsRetunableWithoutRebuild() throws Exception {
        Scheduled scheduled = scheduledMethod().getAnnotation(Scheduled.class);

        assertEquals("${nexusiam.authz.subject-role.expire-scan-ms:300000}", scheduled.fixedDelayString());
    }

    @Test
    @DisplayName("@Scheduled 与 @Transactional 必须留在同一个方法上")
    void scheduledMethodKeepsItsTransaction() throws Exception {
        Method method = scheduledMethod();

        assertNotNull(method.getAnnotation(Transactional.class),
                "锁若被拆到外壳方法再自调用本方法，走的是 this 而不是代理，事务会静默失效");
    }

    private Method scheduledMethod() throws NoSuchMethodException {
        return SubjectRoleService.class.getDeclaredMethod("revokeExpiredGrants");
    }

    /** 让锁"抢到"：真的把 Supplier 跑掉并回传它的结果，否则用例绿了也没证明任务体会被执行。 */
    private void grantLock() {
        when(lockSupport.callWithLock(anyString(), any(Duration.class),
                ArgumentMatchers.<Supplier<Integer>>any(), isNull()))
                .thenAnswer(invocation -> ((Supplier<Integer>) invocation.getArgument(2)).get());
    }

    private static SubjectRoleEntity expiredBinding() {
        return SubjectRoleEntity.builder()
                .id(9001L)
                .tenantId(TENANT)
                .subjectType("USER")
                .subjectId(42L)
                .roleId(100L)
                .status(SubjectRoleService.STATUS_ACTIVE)
                .effectiveAt(LocalDateTime.now().minusDays(30))
                .expireAt(LocalDateTime.now().minusHours(1))
                .build();
    }
}
