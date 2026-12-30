package com.nexusiam.identity.task;

import com.nexusiam.audit.AuditEvent;
import com.nexusiam.audit.AuditService;
import com.nexusiam.common.event.IdentityEvent;
import com.nexusiam.common.event.IdentityEventPublisher;
import com.nexusiam.common.tenant.TenantContext;
import com.nexusiam.identity.entity.TenantEntity;
import com.nexusiam.identity.mapper.TenantMapper;
import com.nexusiam.identity.service.TenantResolverImpl;
import com.nexusiam.identity.service.TenantService;
import com.nexusiam.session.impl.RedisLockSupport;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.mockito.ArgumentCaptor;
import org.springframework.data.redis.core.StringRedisTemplate;
import org.springframework.data.redis.core.ValueOperations;
import org.springframework.test.util.ReflectionTestUtils;

import java.time.Duration;
import java.time.LocalDateTime;
import java.util.List;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.times;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

/**
 * 租户到期提醒的去重与判读，以及到期时对租户状态的收尾（{@link TenantExpiryTask}，纯 Mockito）。
 *
 * <p>该任务执行三项动作：剩余天数命中阈值时发一条提醒，越过到期时刻时记一条事件，
 * 并将租户置为「已挂起」。前两项必须<b>只发生一次</b>：剩余天数是连续量，最后一天内
 * {@code DAYS.between} 恒为 0，任务每小时执行一次会命中 24 次，
 * 同一租户一天产生 24 条「即将到期」记录会使提醒失去作用。第三项必须<b>每次都可重试</b>，
 * 它决定列表该行显示「活跃」还是「已挂起」，遗漏一次后无法补偿。
 *
 * <p>去重依赖 Redis 的 SETNX 标记，键含租户、到期时刻与阈值三部分。因此本类同时固定
 * 「标记已存在时不重复记录」与「setIfAbsent 抛异常时按已提醒处理」：Redis 异常期间
 * 少发一条提醒优于每次调度向审计链写入同一条记录。状态变更不受该标记约束，
 * 两者是方向相反的失败策略，由 {@link #aBrokenRedisStillSuspendsTheTenant()} 固定。
 */
class TenantExpiryTaskTest {

    private static final long TENANT_ID = 42L;

    private TenantMapper tenantMapper;
    private AuditService auditService;
    private IdentityEventPublisher eventPublisher;
    private TenantResolverImpl tenantResolver;
    private ValueOperations<String, String> ops;
    private TenantExpiryTask task;

    @BeforeEach
    @SuppressWarnings("unchecked")
    void setUp() {
        tenantMapper = mock(TenantMapper.class);
        auditService = mock(AuditService.class);
        eventPublisher = mock(IdentityEventPublisher.class);
        tenantResolver = mock(TenantResolverImpl.class);

        RedisLockSupport lockSupport = mock(RedisLockSupport.class);
        // 取得锁才执行：实际执行 Runnable，否则每条测试断言的都是空方法
        when(lockSupport.runWithLock(anyString(), any(Duration.class), any(Runnable.class)))
                .thenAnswer(invocation -> {
                    invocation.getArgument(2, Runnable.class).run();
                    return true;
                });

        StringRedisTemplate redis = mock(StringRedisTemplate.class);
        ops = mock(ValueOperations.class);
        when(redis.opsForValue()).thenReturn(ops);
        when(ops.setIfAbsent(anyString(), anyString(), any(Duration.class))).thenReturn(true);

        task = new TenantExpiryTask(tenantMapper, auditService, eventPublisher, lockSupport, redis, tenantResolver);
        ReflectionTestUtils.setField(task, "warnDays", "7,3,1,0");
    }

    @Test
    @DisplayName("剩余 3 天：记一条 tenant.expiring，detail 带上实际剩余天数")
    void warnsWhenTheRemainingDaysHitANode() {
        givenTenants(tenant(LocalDateTime.now().plusDays(3).plusHours(1)));

        task.checkTenantExpiry();

        AuditEvent event = capturedAudit();
        assertEquals("tenant.expiring", event.getEventType());
        assertEquals("TENANT", event.getTargetType());
        assertEquals(String.valueOf(TENANT_ID), event.getTargetId());
        assertEquals(TenantContext.PLATFORM_TENANT_ID, event.getTenantId(),
                "提醒要落平台链：写进目标租户，等于把「你的服务要停了」藏进那个即将没人能登录的租户里");
        assertEquals(3L, event.getDetail().get("daysRemaining"),
                () -> "剩余天数按实际算，不按阈值算：过期后才补跑的提醒要说真话。实际："
                        + event.getDetail().get("daysRemaining"));

        ArgumentCaptor<IdentityEvent> published = ArgumentCaptor.forClass(IdentityEvent.class);
        verify(eventPublisher).publish(published.capture());
        assertEquals("tenant.expiring", published.getValue().getEventType(),
                "Webhook 与告警都靠这个事件，没有它，提醒只存在于审计表里没人看");
        assertEquals(TENANT_ID, published.getValue().getTenantId());
    }

    @Test
    @DisplayName("同一个节点重复执行：标记已存在，不再重复记")
    void theSameNodeIsNotRecordedTwice() {
        givenTenants(tenant(LocalDateTime.now().plusDays(3).plusHours(1)));
        when(ops.setIfAbsent(anyString(), anyString(), any(Duration.class))).thenReturn(false);

        task.checkTenantExpiry();

        verify(auditService, never()).record(any(AuditEvent.class));
        verify(eventPublisher, never()).publish(any(IdentityEvent.class));
    }

    @Test
    @DisplayName("剩余 10 天：还没到节点，什么都不记")
    void noWarningLongBeforeExpiry() {
        givenTenants(tenant(LocalDateTime.now().plusDays(10)));

        task.checkTenantExpiry();

        verify(auditService, never()).record(any(AuditEvent.class));
    }

    @Test
    @DisplayName("已到期：置为已挂起 + 记一条 tenant.expired，且不带 daysRemaining")
    void recordsTheMomentOfExpiry() {
        givenTenants(tenant(LocalDateTime.now().minusMinutes(5)));

        task.checkTenantExpiry();

        verify(tenantMapper).updateById(org.mockito.ArgumentMatchers.<TenantEntity>argThat(patch ->
                patch != null && TenantService.STATUS_SUSPENDED.equals(patch.getStatus())
                        && TENANT_ID == patch.getId()));
        verify(tenantResolver).evictAll();

        AuditEvent expiring = capturedAudit("tenant.expired");
        assertNull(expiring.getDetail().get("daysRemaining"),
                "越过到期时刻不是「还剩 N 天」，负数会让人以为还能续命");
        assertEquals(Boolean.TRUE, expiring.getDetail().get("autoSuspended"),
                "到期与自动挂起是同一刻发生的两件事，告警聚合要能把它们对上一行");
    }

    @Test
    @DisplayName("自动挂起会单独留一条 tenant.status_changed，并带 auto=true 与原因")
    void suspendingIsAuditedSeparately() {
        givenTenants(tenant(LocalDateTime.now().minusMinutes(5)));

        task.checkTenantExpiry();

        AuditEvent changed = capturedAudit("tenant.status_changed");
        assertEquals("ACTIVE", changed.getDetail().get("from"));
        assertEquals("SUSPENDED", changed.getDetail().get("to"));
        assertEquals("到期自动挂起", changed.getDetail().get("reason"));
        assertEquals(Boolean.TRUE, changed.getDetail().get("auto"),
                "自动改的状态必须能和人手动改的区分开，否则审计里就是一条「谁都没操作过的状态变更」");
        assertEquals(TenantContext.PLATFORM_TENANT_ID, changed.getTenantId(),
                "与其余租户管理动作同口径：平台审计员要在一张表里看到所有租户的状态变化");

        ArgumentCaptor<IdentityEvent> published = ArgumentCaptor.forClass(IdentityEvent.class);
        // 同一轮还会发 tenant.expired，所以不能用「恰好一次」
        verify(eventPublisher, org.mockito.Mockito.atLeastOnce()).publish(published.capture());
        assertTrue(published.getAllValues().stream()
                        .anyMatch(event -> "tenant.status_changed".equals(event.getEventType())),
                "状态变更要单独发一条事件，Webhook 那边才不用去 diff updated 的字段");
    }

    @Test
    @DisplayName("已到期后重复执行：状态变更与两条审计都不再发生")
    void theExpiryMomentIsRecordedOnce() {
        givenTenants(tenant(LocalDateTime.now().minusMinutes(5)));
        task.checkTenantExpiry();

        // 第二轮：库中该行已是 SUSPENDED，扫描条件（status=ACTIVE）不会选中它；
        // 再次扫描用于固定「即使被选中也不重复变更」这一防御
        TenantEntity suspended = tenant(LocalDateTime.now().minusMinutes(5));
        suspended.setStatus(TenantService.STATUS_SUSPENDED);
        givenTenants(suspended);
        task.checkTenantExpiry();

        verify(tenantMapper, times(1)).updateById(any(TenantEntity.class));
        verify(auditService, times(2)).record(any(AuditEvent.class));
    }

    @Test
    @DisplayName("Redis 标记写入失败：不重复发送，但状态照常变更，两者的失败方向相反")
    void aBrokenRedisStillSuspendsTheTenant() {
        givenTenants(tenant(LocalDateTime.now().minusMinutes(5)));
        when(ops.setIfAbsent(anyString(), anyString(), any(Duration.class)))
                .thenThrow(new RuntimeException("redis down"));

        task.checkTenantExpiry();

        verify(tenantMapper).updateById(any(TenantEntity.class));
        verify(tenantResolver).evictAll();
        verify(auditService, times(1)).record(any(AuditEvent.class));
        verify(auditService).record(org.mockito.ArgumentMatchers.argThat(
                event -> "tenant.status_changed".equals(event.getEventType())));
    }

    @Test
    @DisplayName("改状态写库失败：本轮连 tenant.expired 也不记，下一轮重试")
    void aFailedSuspendIsRetriedNextRound() {
        givenTenants(tenant(LocalDateTime.now().minusMinutes(5)));
        when(tenantMapper.updateById(any(TenantEntity.class))).thenThrow(new RuntimeException("db down"));

        task.checkTenantExpiry();

        verify(auditService, never()).record(any(AuditEvent.class));
        verify(eventPublisher, never()).publish(any(IdentityEvent.class));
    }

    @Test
    @DisplayName("没设到期时间的租户：不参与任何提醒")
    void aTenantWithoutExpiryIsIgnored() {
        givenTenants(tenant(null));

        task.checkTenantExpiry();

        verify(auditService, never()).record(any(AuditEvent.class));
    }

    private void givenTenants(TenantEntity... tenants) {
        when(tenantMapper.selectList(any())).thenReturn(List.of(tenants));
    }

    private AuditEvent capturedAudit() {
        ArgumentCaptor<AuditEvent> captor = ArgumentCaptor.forClass(AuditEvent.class);
        verify(auditService).record(captor.capture());
        return captor.getValue();
    }

    /** 按事件类型取本轮写下的那条：到期那一轮会同时写下 status_changed 与 expired 两条。 */
    private AuditEvent capturedAudit(String eventType) {
        ArgumentCaptor<AuditEvent> captor = ArgumentCaptor.forClass(AuditEvent.class);
        verify(auditService, org.mockito.Mockito.atLeastOnce()).record(captor.capture());
        return captor.getAllValues().stream()
                .filter(event -> eventType.equals(event.getEventType()))
                .findFirst()
                .orElseThrow(() -> new AssertionError("没有写下 " + eventType + " 审计"));
    }

    private static TenantEntity tenant(LocalDateTime expireAt) {
        TenantEntity entity = new TenantEntity();
        entity.setId(TENANT_ID);
        entity.setCode("acme");
        entity.setName("Acme 客户");
        entity.setStatus(TenantService.STATUS_ACTIVE);
        entity.setExpireAt(expireAt);
        return entity;
    }
}
