package com.nexusiam.governance.service;

import com.nexusiam.common.event.IdentityEventPublisher;
import com.nexusiam.governance.entity.GovApprovalTaskEntity;
import com.nexusiam.governance.mapper.GovApprovalFlowMapper;
import com.nexusiam.governance.mapper.GovApprovalRecordMapper;
import com.nexusiam.governance.mapper.GovApprovalTaskMapper;
import com.nexusiam.governance.mapper.GovApprovalTodoMapper;
import com.nexusiam.governance.support.GovAudit;
import com.nexusiam.governance.support.GovConstants;
import com.nexusiam.session.impl.RedisLockSupport;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.mockito.ArgumentCaptor;
import org.mockito.ArgumentMatchers;
import org.springframework.beans.factory.ObjectProvider;
import org.springframework.scheduling.annotation.Scheduled;

import java.lang.reflect.Method;
import java.time.Duration;
import java.time.LocalDateTime;
import java.util.List;
import java.util.function.Supplier;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyInt;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.ArgumentMatchers.isNull;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

/**
 * 审批超时扫描的多节点互斥（纯 Mockito，无 Spring 上下文/DB）。
 *
 * <p>超时处置是"写一条不可变审批记录 + 推进到下一节点 + 给申请人和审批人发通知"。
 * 两个副本同时扫到同一个实例，就会留下两条 {@code ACTION_TIMEOUT} 记录、
 * 把实例连推两级（{@code TIMEOUT_ESCALATE} 时直接跳过一个审批人），
 * 申请人也会收到两封"你的申请已被自动处置"。</p>
 */
class ApprovalTaskTimeoutLockTest {

    private static final String EXPECTED_LOCK = "governance:approval-timeout";
    private static final Long TASK_ID = 900L;
    private static final Long TENANT = 7L;

    private GovApprovalTaskMapper taskMapper;
    private RedisLockSupport lockSupport;
    private ApprovalTaskService service;

    @BeforeEach
    @SuppressWarnings("unchecked")
    void setUp() {
        taskMapper = mock(GovApprovalTaskMapper.class);
        lockSupport = mock(RedisLockSupport.class);
        service = new ApprovalTaskService(taskMapper, mock(GovApprovalTodoMapper.class),
                mock(GovApprovalRecordMapper.class), mock(GovApprovalFlowMapper.class),
                mock(ApprovalFlowService.class), mock(GovDirectory.class), mock(GovNotifier.class),
                mock(GovAudit.class), mock(IdentityEventPublisher.class), mock(ObjectProvider.class),
                lockSupport);
    }

    @Test
    @DisplayName("抢到锁：照常扫描，并逐个实例进入处置")
    void timeoutSweepRunsWhenLockIsAcquired() {
        grantLock();
        when(taskMapper.selectOverdue(any(LocalDateTime.class), anyInt())).thenReturn(List.of(overdueTask()));
        // selectById 返回 null，processTimeout 在第一道校验就返回 false：
        // 用例要证明的是"任务体被执行到了"，不是超时处置本身的分支逻辑
        when(taskMapper.selectById(any(Long.class))).thenReturn(null);

        service.handleTimeouts();

        verify(taskMapper).selectOverdue(any(LocalDateTime.class), anyInt());
        verify(taskMapper).selectById(TASK_ID);
    }

    @Test
    @DisplayName("没抢到锁：连扫描都不做，一个实例都不会被处置")
    void timeoutSweepIsSkippedWhenAnotherNodeHoldsTheLock() {
        int handled = service.handleTimeouts();

        assertEquals(0, handled);
        verify(taskMapper, never()).selectOverdue(any(LocalDateTime.class), anyInt());
        verify(taskMapper, never()).selectById(any(Long.class));
    }

    @Test
    @DisplayName("锁名固定为 governance:approval-timeout，TTL 不短于「200 个实例串行发通知」的耗时")
    void lockNameAndTtlAreTheIntendedOnes() {
        service.handleTimeouts();

        ArgumentCaptor<String> name = ArgumentCaptor.forClass(String.class);
        ArgumentCaptor<Duration> ttl = ArgumentCaptor.forClass(Duration.class);
        verify(lockSupport).callWithLock(name.capture(), ttl.capture(),
                ArgumentMatchers.<Supplier<Integer>>any(), isNull());
        assertEquals(EXPECTED_LOCK, name.getValue());
        assertTrue(ttl.getValue().toMinutes() >= 5,
                "GovNotifier 是同步的，TTL 短于单轮耗时会让锁在半途过期、下一个节点重新处置同一批实例："
                        + ttl.getValue());
    }

    @Test
    @DisplayName("扫描间隔走 ${属性:默认值} 占位，运维改配置即可调频，不用重新构建")
    void scheduleIsRetunableWithoutRebuild() throws Exception {
        Method method = ApprovalTaskService.class.getDeclaredMethod("handleTimeouts");
        Scheduled scheduled = method.getAnnotation(Scheduled.class);

        assertEquals("${nexusiam.governance.approval.timeout-scan-ms:60000}", scheduled.fixedDelayString());
    }

    /** 让锁"抢到"：真的把 Supplier 跑掉并回传它的结果，否则用例绿了也没证明任务体会被执行。 */
    private void grantLock() {
        when(lockSupport.callWithLock(anyString(), any(Duration.class),
                ArgumentMatchers.<Supplier<Integer>>any(), isNull()))
                .thenAnswer(invocation -> ((Supplier<Integer>) invocation.getArgument(2)).get());
    }

    private static GovApprovalTaskEntity overdueTask() {
        GovApprovalTaskEntity task = new GovApprovalTaskEntity();
        task.setId(TASK_ID);
        task.setTenantId(TENANT);
        task.setStatus(GovConstants.TASK_PENDING);
        task.setDueAt(LocalDateTime.now().minusHours(1));
        return task;
    }
}
