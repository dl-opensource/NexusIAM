package com.nexusiam.sync.engine;

import com.nexusiam.session.impl.RedisLockSupport;
import com.nexusiam.sync.SyncConstants;
import com.nexusiam.sync.entity.SyncPushDeliveryEntity;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;
import org.mockito.junit.jupiter.MockitoSettings;
import org.mockito.quality.Strictness;

import java.time.Duration;
import java.util.List;

import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyInt;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.Mockito.doThrow;
import static org.mockito.Mockito.lenient;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

/**
 * 出站推送重试调度器的两道闸：<b>本源正在跑同步时不推</b>、<b>单条异常不中断整批</b>。
 *
 * <p>第一道闸的断言落在「一次库都没写」上：全量同步与重试同时写外部系统的同一行，
 * 两边装配载荷的时刻不同，后落的那次会把先落的结果盖掉，而台账上两条都显示成功。
 * 因此这里选的是「不认领」——行保持原样，下一轮扫描再见。</p>
 */
@ExtendWith(MockitoExtension.class)
@MockitoSettings(strictness = Strictness.LENIENT)
class SyncPushRetryWorkerTest {

    private static final Long SOURCE_ID = 100L;

    @Mock
    private SyncPushRetryService retryService;
    @Mock
    private SyncLock syncLock;
    @Mock
    private RedisLockSupport lockSupport;

    private SyncPushRetryProperties properties;
    private SyncPushRetryWorker worker;

    @BeforeEach
    void setUp() {
        properties = new SyncPushRetryProperties();
        properties.setBatchSize(50);
        worker = new SyncPushRetryWorker(retryService, properties, syncLock, lockSupport);
        // 分布式锁默认拿到并真的执行任务体；拿不到锁的用例自己改
        lenient().when(lockSupport.runWithLock(anyString(), any(Duration.class), any(Runnable.class)))
                .thenAnswer(invocation -> {
                    invocation.getArgument(2, Runnable.class).run();
                    return true;
                });
    }

    @Test
    @DisplayName("本源正在跑同步：不认领、不推送，也不写台账，行留给下一轮")
    void lockedSourceIsNeitherClaimedNorPushed() {
        SyncPushDeliveryEntity delivery = delivery(1L);
        when(retryService.retryable(50)).thenReturn(List.of(delivery));
        when(syncLock.isLocked(SOURCE_ID)).thenReturn(true);

        worker.dispatch();

        verify(retryService, never()).claim(any());
        verify(retryService, never()).attempt(any());
    }

    @Test
    @DisplayName("本源空闲：认领成功后重推这一行")
    void freeSourceIsClaimedAndAttempted() {
        SyncPushDeliveryEntity delivery = delivery(1L);
        when(retryService.retryable(50)).thenReturn(List.of(delivery));
        when(syncLock.isLocked(SOURCE_ID)).thenReturn(false);
        when(retryService.claim(delivery)).thenReturn(true);

        worker.dispatch();

        verify(retryService).attempt(delivery);
    }

    @Test
    @DisplayName("认领失败（已被别的节点领走）：不重推，同一行不会被两个节点同时发出去")
    void lostClaimIsNotAttempted() {
        SyncPushDeliveryEntity delivery = delivery(1L);
        when(retryService.retryable(50)).thenReturn(List.of(delivery));
        when(syncLock.isLocked(SOURCE_ID)).thenReturn(false);
        when(retryService.claim(delivery)).thenReturn(false);

        worker.dispatch();

        verify(retryService, never()).attempt(any());
    }

    @Test
    @DisplayName("单条异常不中断整批：租约到期后那一行自愈，后面的行照常重推")
    void rowFailureDoesNotStopTheBatch() {
        SyncPushDeliveryEntity first = delivery(1L);
        SyncPushDeliveryEntity second = delivery(2L);
        when(retryService.retryable(50)).thenReturn(List.of(first, second));
        when(syncLock.isLocked(SOURCE_ID)).thenReturn(false);
        when(retryService.claim(any())).thenReturn(true);
        doThrow(new IllegalStateException("对端超时")).when(retryService).attempt(first);

        worker.dispatch();

        verify(retryService).attempt(second);
    }

    @Test
    @DisplayName("别的节点持有调度锁：本轮连队列都不扫")
    void lockNotAcquiredScansNothing() {
        when(lockSupport.runWithLock(anyString(), any(Duration.class), any(Runnable.class)))
                .thenReturn(false);

        worker.dispatch();

        verify(retryService, never()).retryable(anyInt());
    }

    private static SyncPushDeliveryEntity delivery(Long id) {
        return SyncPushDeliveryEntity.builder()
                .id(id)
                .tenantId(1L)
                .idSourceId(SOURCE_ID)
                .objectType(SyncConstants.OBJECT_USER)
                .status(SyncPushRetryService.STATUS_FAILED)
                .attempts(1)
                .build();
    }
}