package com.nexusiam.governance.service;

import com.nexusiam.governance.mapper.TempPermissionMapper;
import com.nexusiam.session.impl.RedisLockSupport;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.mockito.ArgumentCaptor;
import org.springframework.scheduling.annotation.Scheduled;

import java.lang.reflect.Method;
import java.time.Duration;
import java.time.LocalDateTime;
import java.util.HashSet;
import java.util.List;
import java.util.Set;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyInt;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.times;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

/**
 * 临时权限三条定时链路的多节点互斥（纯 Mockito，无 Spring 上下文/DB）。
 *
 * <p><b>重点在"三把锁必须三个名字"。</b>{@code RedisLockSupport} 的语义是抢不到就跳过本轮，
 * 三条链路若共用一个锁名，先到的一条会把另外两条在每个节点上都判成"别人在跑"：
 * 到期回收可能长时间一次都没执行过，而"到点一定收回来"正是时限授权的全部价值——
 * 而且它不会报错，日志里只有 debug，是一个静默失效。</p>
 *
 * <p>到期提醒那条链路重复执行的后果是用户可见的：同一张工单给同一个人发两封"权限即将到期"。</p>
 */
class TempPermissionSchedulerLockTest {

    private static final String EXPECTED_EXPIRE = "governance:temp-permission-expire";
    private static final String EXPECTED_REMIND = "governance:temp-permission-remind";
    private static final String EXPECTED_RECONCILE = "governance:temp-permission-reconcile";

    private TempPermissionMapper mapper;
    private TempPermissionService tempPermissionService;
    private RedisLockSupport lockSupport;
    private TempPermissionScheduler scheduler;

    @BeforeEach
    void setUp() {
        mapper = mock(TempPermissionMapper.class);
        tempPermissionService = mock(TempPermissionService.class);
        lockSupport = mock(RedisLockSupport.class);
        scheduler = new TempPermissionScheduler(mapper, tempPermissionService, lockSupport);
    }

    // ============================== 到期回收 ==============================

    @Test
    @DisplayName("到期回收：抢到锁才扫描到期工单")
    void expireScanRunsOnlyWhenLockIsAcquired() {
        grantLock();

        scheduler.expireDueTickets();

        verify(mapper).selectExpiredActive(any(LocalDateTime.class), anyInt());
    }

    @Test
    @DisplayName("到期回收：没抢到锁时连扫描都不做，一张工单都不会被回收")
    void expireScanIsSkippedWhenAnotherNodeHoldsTheLock() {
        scheduler.expireDueTickets();

        verify(mapper, never()).selectExpiredActive(any(LocalDateTime.class), anyInt());
    }

    // ============================== 到期提醒 ==============================

    @Test
    @DisplayName("到期提醒：抢到锁才扫描临期工单")
    void remindScanRunsOnlyWhenLockIsAcquired() {
        grantLock();

        scheduler.remindExpiringSoon();

        verify(mapper).selectExpiringSoon(any(LocalDateTime.class), any(LocalDateTime.class), anyInt());
    }

    @Test
    @DisplayName("到期提醒：没抢到锁时不扫描，用户不会收到第二封「权限即将到期」")
    void remindScanIsSkippedWhenAnotherNodeHoldsTheLock() {
        scheduler.remindExpiringSoon();

        verify(mapper, never()).selectExpiringSoon(any(LocalDateTime.class), any(LocalDateTime.class), anyInt());
    }

    // ============================== 状态对账 ==============================

    @Test
    @DisplayName("状态对账：抢到锁才做两路扫描（超时 PENDING 与卡住的 APPROVED）")
    void reconcileScanRunsOnlyWhenLockIsAcquired() {
        grantLock();

        scheduler.reconcileTickets();

        verify(mapper).selectStalePending(any(LocalDateTime.class), anyInt());
        verify(tempPermissionService).listStuckApproved(any(LocalDateTime.class), anyInt());
    }

    @Test
    @DisplayName("状态对账：没抢到锁时两路扫描都不做")
    void reconcileScanIsSkippedWhenAnotherNodeHoldsTheLock() {
        scheduler.reconcileTickets();

        verify(mapper, never()).selectStalePending(any(LocalDateTime.class), anyInt());
        verify(tempPermissionService, never()).listStuckApproved(any(LocalDateTime.class), anyInt());
    }

    // ============================== 三把锁互不相同 ==============================

    @Test
    @DisplayName("三条链路各自一把锁、名字两两不同：共用一个会让其中两条静默地永远不执行")
    void theThreeChainsUseThreeDistinctLockNames() {
        scheduler.expireDueTickets();
        scheduler.remindExpiringSoon();
        scheduler.reconcileTickets();

        List<String> names = capturedLockNames();
        assertEquals(3, names.size());
        assertEquals(3, new HashSet<>(names).size(),
                "锁名重合会让后两条链路在每个节点上都判定为「别人在跑」而整轮空转");
        assertEquals(Set.of(EXPECTED_EXPIRE, EXPECTED_REMIND, EXPECTED_RECONCILE), new HashSet<>(names));
    }

    @Test
    @DisplayName("三把锁的 TTL 都不短于「batch-size 张工单串行发通知」的耗时")
    void allThreeLockTtlsOutlastTheWork() {
        scheduler.expireDueTickets();
        scheduler.remindExpiringSoon();
        scheduler.reconcileTickets();

        ArgumentCaptor<Duration> ttl = ArgumentCaptor.forClass(Duration.class);
        verify(lockSupport, times(3)).runWithLock(anyString(), ttl.capture(), any(Runnable.class));
        for (Duration value : ttl.getAllValues()) {
            assertTrue(value.toMinutes() >= 10,
                    "GovNotifier 是同步的，单轮最多 batch-size(默认200) 张工单，TTL 太短会在处置途中过期：" + value);
        }
    }

    @Test
    @DisplayName("三条链路的扫描间隔各走各的 ${属性:默认值} 占位，互不牵连")
    void eachChainHasItsOwnScheduleProperty() throws Exception {
        assertEquals("${nexusiam.governance.temp-permission.expire-scan-ms:60000}",
                scheduleOf("expireDueTickets").fixedDelayString());
        assertEquals("${nexusiam.governance.temp-permission.remind-scan-ms:300000}",
                scheduleOf("remindExpiringSoon").fixedDelayString());
        assertEquals("${nexusiam.governance.temp-permission.reconcile-scan-ms:300000}",
                scheduleOf("reconcileTickets").fixedDelayString());
    }

    // ============================== 夹具 ==============================

    /** 让锁"抢到"：真的把 Runnable 跑掉，否则用例绿了也没证明扫描会执行。 */
    private void grantLock() {
        when(lockSupport.runWithLock(anyString(), any(Duration.class), any(Runnable.class)))
                .thenAnswer(invocation -> {
                    ((Runnable) invocation.getArgument(2)).run();
                    return true;
                });
    }

    private List<String> capturedLockNames() {
        ArgumentCaptor<String> name = ArgumentCaptor.forClass(String.class);
        verify(lockSupport, times(3)).runWithLock(name.capture(), any(Duration.class), any(Runnable.class));
        return name.getAllValues();
    }

    private static Scheduled scheduleOf(String method) throws NoSuchMethodException {
        Method declared = TempPermissionScheduler.class.getDeclaredMethod(method);
        return declared.getAnnotation(Scheduled.class);
    }
}
