package com.nexusiam.governance.service;

import com.nexusiam.authz.service.AppGrantService;
import com.nexusiam.authz.service.RoleService;
import com.nexusiam.authz.service.SubjectRoleService;
import com.nexusiam.common.event.IdentityEventPublisher;
import com.nexusiam.governance.mapper.GovAccessReviewItemMapper;
import com.nexusiam.governance.mapper.GovAccessReviewMapper;
import com.nexusiam.governance.mapper.GovDirectoryMapper;
import com.nexusiam.governance.support.GovAudit;
import com.nexusiam.session.impl.RedisLockSupport;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.mockito.ArgumentCaptor;
import org.springframework.scheduling.annotation.Scheduled;

import java.lang.reflect.Method;
import java.time.Duration;
import java.time.LocalDateTime;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyInt;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

/**
 * 访问审查超期处置的多节点互斥，以及"运维手动补跑不能被锁挡住"（纯 Mockito，无 Spring 上下文/DB）。
 *
 * <p>这是九个定时任务里副作用最重的一个：一次处置要把活动下全部未决策明细按默认动作落地，
 * {@code auto_revoke_on_timeout=1} 时是逐条真实回收授权，还要写审计、发通知。
 * 两个副本同时扫到同一个活动，回收会执行两遍、审计里会出现成对的
 * {@code access_review.timeout_processed}，被审查人也会收到两封"你的权限已被回收"。</p>
 *
 * <p>锁因此只挂在调度外壳上：{@code sweepOverdueReviews()} 同时是
 * {@code POST /overdue-sweep} 的实现，那个接口承诺的是"改完配置立刻补跑"，
 * 一旦也被锁门禁，运维点一下就可能因为别的节点正好持锁而静默返回 0、什么都没做。</p>
 */
class AccessReviewSweepLockTest {

    private static final String EXPECTED_LOCK = "governance:access-review-overdue-sweep";
    private static final int OVERDUE_BATCH = 100;

    private GovAccessReviewMapper reviewMapper;
    private RedisLockSupport lockSupport;
    private AccessReviewService service;

    @BeforeEach
    void setUp() {
        reviewMapper = mock(GovAccessReviewMapper.class);
        lockSupport = mock(RedisLockSupport.class);
        service = new AccessReviewService(reviewMapper, mock(GovAccessReviewItemMapper.class),
                mock(GovDirectoryMapper.class), mock(GovDirectory.class), mock(GovNotifier.class),
                mock(GovAudit.class), mock(RoleService.class), mock(SubjectRoleService.class),
                mock(AppGrantService.class), lockSupport, mock(IdentityEventPublisher.class));
    }

    @Test
    @DisplayName("抢到锁：调度入口照常扫描超期活动")
    void scheduledSweepRunsWhenLockIsAcquired() {
        grantLock();

        service.sweepOverdueReviewsScheduled();

        verify(reviewMapper).selectOverdue(any(LocalDateTime.class), eq(OVERDUE_BATCH));
    }

    @Test
    @DisplayName("没抢到锁：连扫描都不做，一个活动都不会被处置")
    void scheduledSweepIsSkippedWhenAnotherNodeHoldsTheLock() {
        service.sweepOverdueReviewsScheduled();

        verify(reviewMapper, never()).selectOverdue(any(LocalDateTime.class), anyInt());
        verify(lockSupport).runWithLock(anyString(), any(Duration.class), any(Runnable.class));
    }

    @Test
    @DisplayName("运维手动补跑不进锁：POST /overdue-sweep 必须点了就真的跑")
    void manualSweepIsNotLockGated() {
        service.sweepOverdueReviews();

        verify(reviewMapper).selectOverdue(any(LocalDateTime.class), eq(OVERDUE_BATCH));
        verify(lockSupport, never()).runWithLock(anyString(), any(Duration.class), any(Runnable.class));
    }

    @Test
    @DisplayName("@Scheduled 挂在外壳上、不挂在手动补跑入口上")
    void scheduledAnnotationSitsOnTheShellOnly() throws Exception {
        assertNotNull(AccessReviewService.class.getDeclaredMethod("sweepOverdueReviewsScheduled")
                .getAnnotation(Scheduled.class));
        assertNull(AccessReviewService.class.getDeclaredMethod("sweepOverdueReviews")
                .getAnnotation(Scheduled.class),
                "挂回去就等于把手动补跑也门禁掉了，运维点一下可能静默返回 0");
    }

    @Test
    @DisplayName("锁名固定为 governance:access-review-overdue-sweep，TTL 不短于一次全量处置的耗时")
    void lockNameAndTtlAreTheIntendedOnes() {
        service.sweepOverdueReviewsScheduled();

        ArgumentCaptor<String> name = ArgumentCaptor.forClass(String.class);
        ArgumentCaptor<Duration> ttl = ArgumentCaptor.forClass(Duration.class);
        verify(lockSupport).runWithLock(name.capture(), ttl.capture(), any(Runnable.class));
        assertEquals(EXPECTED_LOCK, name.getValue());
        assertTrue(ttl.getValue().toMinutes() >= 15,
                "单轮最多 100 个活动、每个活动逐条回收授权并同步发通知，TTL 短于这个量级会在处置途中过期："
                        + ttl.getValue());
    }

    @Test
    @DisplayName("扫描间隔走 ${属性:默认值} 占位，运维改配置即可调频，不用重新构建")
    void scheduleIsRetunableWithoutRebuild() throws Exception {
        Method method = AccessReviewService.class.getDeclaredMethod("sweepOverdueReviewsScheduled");
        Scheduled scheduled = method.getAnnotation(Scheduled.class);

        assertEquals("${nexusiam.governance.access-review.overdue-scan-ms:900000}", scheduled.fixedDelayString());
    }

    /** 让锁"抢到"：真的把 Runnable 跑掉，否则用例绿了也没证明这一轮扫描会执行。 */
    private void grantLock() {
        when(lockSupport.runWithLock(anyString(), any(Duration.class), any(Runnable.class)))
                .thenAnswer(invocation -> {
                    ((Runnable) invocation.getArgument(2)).run();
                    return true;
                });
    }
}
