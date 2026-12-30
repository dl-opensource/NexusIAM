package com.nexusiam.app.provisioning;

import com.nexusiam.app.provisioning.entity.AppProvisioningDeliveryEntity;
import com.nexusiam.session.impl.RedisLockSupport;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.scheduling.annotation.Scheduled;
import org.springframework.stereotype.Component;

import java.time.Duration;
import java.util.List;

/**
 * 开通投递的调度器：按固定节奏把到期的 {@code PENDING / FAILED} 记录发给下游。
 *
 * <p><b>分布式锁只用于减少重复出站，正确性由租约保证。</b>单轮最多 {@code batchSize} 条，
 * 单条最坏耗时是连接 + 读超时（默认 5 + 60 秒），一轮最坏耗时超过半小时；锁 TTL 覆盖
 * 最坏情况时，一个异常终止的节点会阻塞队列同样长的时间。因此这里用 10 分钟的短锁，
 * 锁过期后允许另一个节点进入：{@link AppProvisioningService#claim} 的条件更新
 * 按 {@code locked_until} 排除同一条记录，同一行不会被两个节点同时投递。</p>
 *
 * <p>三条出站链路（本链路、{@code WebhookRetryScheduler}、{@code SyncPushRetryWorker}）现在
 * 共用 {@link com.nexusiam.common.retry.OutboundRetryPolicy} 的退避与租约口径，都是租约式认领，
 * 都没有「领取即丢」的窗口：租约到期后那一行回到可见状态，节点异常终止后可自行恢复。差别只在台账形状——
 * 本表在同一行累加 {@code attempts}，webhook 每次尝试新插一行，因此它额外要求
 * 「插入新行 + 作废旧行」原子完成。</p>
 */
@Slf4j
@Component
@RequiredArgsConstructor
public class AppProvisioningWorker {

    private static final String LOCK_DISPATCH = "app-provisioning:dispatch";

    private static final Duration LOCK_TTL = Duration.ofMinutes(10);

    private final AppProvisioningService provisioningService;
    private final AppProvisioningProperties properties;
    private final RedisLockSupport lockSupport;

    @Scheduled(fixedDelayString = "${nexusiam.app-provisioning.retry-scan-ms:15000}",
            initialDelayString = "${nexusiam.app-provisioning.retry-initial-delay-ms:30000}")
    public void dispatch() {
        boolean executed = lockSupport.runWithLock(LOCK_DISPATCH, LOCK_TTL, () -> {
            List<AppProvisioningDeliveryEntity> batch =
                    provisioningService.retryable(properties.getBatchSize());
            if (batch.isEmpty()) {
                return;
            }
            for (AppProvisioningDeliveryEntity delivery : batch) {
                try {
                    if (!provisioningService.claim(delivery)) {
                        continue;
                    }
                    provisioningService.attempt(delivery);
                } catch (Exception e) {
                    /*
                     * 单条异常不能中断整批：租约已经领走，异常时这行仍是 PENDING/FAILED 且
                     * locked_until 在未来，租约到期后会被下一轮重新领取——不需要在这里补写状态。
                     */
                    log.warn("开通投递 {} 执行异常: {}", delivery.getId(), e.getMessage());
                }
            }
        });
        if (!executed) {
            log.debug("其他节点正在投递开通记录，本次跳过");
        }
    }
}
