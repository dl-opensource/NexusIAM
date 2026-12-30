package com.nexusiam.sync.engine;

import com.nexusiam.session.impl.RedisLockSupport;
import com.nexusiam.sync.entity.SyncPushDeliveryEntity;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.scheduling.annotation.Scheduled;
import org.springframework.stereotype.Component;

import java.time.Duration;
import java.util.List;

/**
 * 出站推送重试的调度器：按固定节奏把到期的 {@code PENDING / FAILED} 记录重推给外部系统。
 *
 * <p><b>分布式锁只是省流量的，正确性靠租约。</b>单轮最多 {@code batchSize} 条，
 * 单条最坏耗时是连接 + 读超时，一轮最坏能跑很久；把锁 TTL 拉到覆盖最坏情况，
 * 等于一个崩溃的节点把队列堵住同样的时间。因此这里用 10 分钟的短锁，锁过期后另一个节点进来也无妨
 * —— {@link SyncPushRetryService#claim} 的条件更新会把同一条记录挡在 {@code locked_until} 之外。</p>
 *
 * <p>与 {@code AppProvisioningWorker} 多一道闸：本源正在跑同步时不推。全量同步与重试同时写
 * 同一个外部系统的同一行，两边装配载荷的时刻不同，后落的那次会把先落的结果盖掉，
 * 而台账上两条都显示成功。</p>
 */
@Slf4j
@Component
@RequiredArgsConstructor
public class SyncPushRetryWorker {

    private static final String LOCK_DISPATCH = "sync-push-retry:dispatch";

    private static final Duration LOCK_TTL = Duration.ofMinutes(10);

    private final SyncPushRetryService retryService;
    private final SyncPushRetryProperties properties;
    private final SyncLock syncLock;
    private final RedisLockSupport lockSupport;

    @Scheduled(fixedDelayString = "${nexusiam.sync-push-retry.retry-scan-ms:15000}",
            initialDelayString = "${nexusiam.sync-push-retry.retry-initial-delay-ms:30000}")
    public void dispatch() {
        boolean executed = lockSupport.runWithLock(LOCK_DISPATCH, LOCK_TTL, () -> {
            List<SyncPushDeliveryEntity> batch = retryService.retryable(properties.getBatchSize());
            if (batch.isEmpty()) {
                return;
            }
            for (SyncPushDeliveryEntity delivery : batch) {
                try {
                    /*
                     * 本源正在跑同步：选「不认领」而不是「认领后再释放」。行保持原样、
                     * next_retry_at 与 status 都不动，下一轮扫描再见；认领再释放要多写两次库，
                     * 而且两种写法都挡不住「刚判完没锁、同步就抢到了锁」这个窗口，
                     * 那就选写库更少的那一种。
                     */
                    if (syncLock.isLocked(delivery.getIdSourceId())) {
                        continue;
                    }
                    if (!retryService.claim(delivery)) {
                        continue;
                    }
                    retryService.attempt(delivery);
                } catch (Exception e) {
                    /*
                     * 单条异常不能中断整批：租约已经领走，异常时这行仍是 PENDING/FAILED 且
                     * locked_until 在未来，租约到期后会被下一轮重新领取——不需要在这里补写状态。
                     */
                    log.warn("出站推送投递 {} 执行异常: {}", delivery.getId(), e.getMessage());
                }
            }
        });
        if (!executed) {
            log.debug("其他节点正在重推同步出站记录，本次跳过");
        }
    }
}