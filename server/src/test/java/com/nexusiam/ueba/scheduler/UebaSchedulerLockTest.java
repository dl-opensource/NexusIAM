package com.nexusiam.ueba.scheduler;

import com.nexusiam.session.impl.RedisLockSupport;
import com.nexusiam.ueba.dto.DetectionRunRequest;
import com.nexusiam.ueba.service.AnomalyDetectionService;
import com.nexusiam.ueba.service.BaselineService;
import com.nexusiam.ueba.support.UebaProperties;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.mockito.ArgumentCaptor;
import org.springframework.scheduling.annotation.Scheduled;

import java.lang.reflect.Method;
import java.time.Duration;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

/**
 * UEBA 夜间计算的多节点互斥（纯 Mockito，无 Spring 上下文/DB）。
 *
 * <p>这条链路重复执行是用户可见的：基线重建本身幂等，但 {@code detectAllTenants} 会为同一批
 * 行为在每个副本上各产生一份 findings 与告警，安全运营当晚看到的是成对的重复告警，
 * 而告警数量本身就是判断异常是否成片的依据，翻倍即污染该判断依据。</p>
 *
 * <p>TTL 是九个任务里最长的：单轮要对每个租户回溯最多 {@code max-scan-records-per-tenant}
 * （默认 50000）条审计重建基线，再执行一次全租户批量检测。任务一天只有一次，
 * 锁保留几个小时不产生异常终止节点长期占锁的代价；反之 TTL 一旦短于真实耗时，
 * 锁会在计算途中过期，另一个节点重新开始执行，当晚的告警即成对出现。</p>
 */
class UebaSchedulerLockTest {

    private static final String EXPECTED_LOCK = "ueba:nightly-compute";

    private BaselineService baselineService;
    private AnomalyDetectionService detectionService;
    private UebaProperties properties;
    private RedisLockSupport lockSupport;
    private UebaScheduler scheduler;

    @BeforeEach
    void setUp() {
        baselineService = mock(BaselineService.class);
        detectionService = mock(AnomalyDetectionService.class);
        // 真实 POJO 而不是 mock：enabled 默认 true 正是 application.yml 里那一行的值，
        // mock 出来 enabled=false，夜间计算会在第一道校验就返回，用例绿了也什么都没证明
        properties = new UebaProperties();
        lockSupport = mock(RedisLockSupport.class);
        scheduler = new UebaScheduler(baselineService, detectionService, properties, lockSupport);
    }

    @Test
    @DisplayName("抢到锁：先重建基线再批量检测，两阶段都跑")
    void nightlyComputeRunsWhenLockIsAcquired() {
        grantLock();

        scheduler.nightlyCompute();

        verify(baselineService).rebuildAll();
        verify(detectionService).detectAllTenants(any(DetectionRunRequest.class));
    }

    @Test
    @DisplayName("未取得锁：基线与检测都不执行，当晚的告警不会成对出现")
    void nightlyComputeIsSkippedWhenAnotherNodeHoldsTheLock() {
        scheduler.nightlyCompute();

        verify(baselineService, never()).rebuildAll();
        verify(detectionService, never()).detectAllTenants(any(DetectionRunRequest.class));
    }

    @Test
    @DisplayName("UEBA 关闭时连锁都不去抢：开关校验留在锁外面，不给 Redis 添无谓的键")
    void disabledUebaDoesNotAttemptTheLock() {
        properties.setEnabled(false);

        scheduler.nightlyCompute();

        verify(lockSupport, never()).runWithLock(anyString(), any(Duration.class), any(Runnable.class));
        verify(baselineService, never()).rebuildAll();
    }

    @Test
    @DisplayName("锁名固定为 ueba:nightly-compute，TTL 长到能盖住一整晚的全租户计算")
    void lockNameAndTtlAreTheIntendedOnes() {
        scheduler.nightlyCompute();

        ArgumentCaptor<String> name = ArgumentCaptor.forClass(String.class);
        ArgumentCaptor<Duration> ttl = ArgumentCaptor.forClass(Duration.class);
        verify(lockSupport).runWithLock(name.capture(), ttl.capture(), any(Runnable.class));
        assertEquals(EXPECTED_LOCK, name.getValue());
        assertTrue(ttl.getValue().toHours() >= 2,
                "每租户最多回溯 5 万条审计再执行一次全租户检测，TTL 短于真实耗时会使锁在途中过期：" + ttl.getValue());
    }

    @Test
    @DisplayName("cron 走 ${属性:默认值} 占位，运维改配置即可调点，不用重新构建")
    void scheduleIsRetunableWithoutRebuild() throws Exception {
        Method method = UebaScheduler.class.getDeclaredMethod("nightlyCompute");
        Scheduled scheduled = method.getAnnotation(Scheduled.class);

        assertEquals("${nexusiam.ueba.compute-cron:0 15 2 * * ?}", scheduled.cron());
    }

    /** 让锁"抢到"：真的把 Runnable 跑掉，否则用例绿了也没证明两个阶段会执行。 */
    private void grantLock() {
        when(lockSupport.runWithLock(anyString(), any(Duration.class), any(Runnable.class)))
                .thenAnswer(invocation -> {
                    ((Runnable) invocation.getArgument(2)).run();
                    return true;
                });
    }
}
