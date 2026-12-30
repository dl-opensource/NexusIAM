package com.nexusiam.webhook;

import com.baomidou.mybatisplus.core.conditions.update.LambdaUpdateWrapper;
import com.nexusiam.common.retry.OutboundRetryPolicy;
import com.nexusiam.session.impl.RedisLockSupport;
import com.nexusiam.webhook.entity.WebhookDeliveryEntity;
import com.nexusiam.webhook.entity.WebhookEntity;
import com.nexusiam.webhook.mapper.WebhookDeliveryMapper;
import com.nexusiam.webhook.mapper.WebhookMapper;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.scheduling.annotation.Scheduled;
import org.springframework.stereotype.Component;

import java.time.Duration;
import java.time.LocalDateTime;
import java.util.List;

/**
 * 扫描到期的失败投递并按指数退避重放。订阅被停用时直接标记 SKIPPED。
 *
 * <p><b>多节点互斥采用锁与租约认领两层，只加锁不足。</b>单轮最多 {@code BATCH_SIZE} 条，
 * 每条的出站超时是 {@code connectTimeout + readTimeout}（默认各 10 秒），最坏情况一轮耗时
 * 16 分钟以上：TTL 短于该值时锁会在重放途中过期，另一个节点取得锁后会将同一批记录
 * 再次发送给对端。而将 TTL 延长到覆盖最坏情况，会使崩溃节点阻塞重试队列同样长的时间。
 * 这两项要求互相冲突，仅靠锁无法同时满足。</p>
 *
 * <p><b>认领依赖 {@code locked_until} 租约列</b>（口径与 {@code AppProvisioningService#claim} 一致）：
 * 命中该行时将租约推到 {@code now + lease}，命中 0 行表示其它节点正在发送，本轮跳过。
 * 租约有效期内其它节点无法领取，到期后自动回到可见状态。</p>
 *
 * <p><b>认领不得采用清空 next_retry_at 的方式，该方式存在丢重试的窗口</b>：领取之后、
 * 新投递记录落库之前进程终止，该行的重试即永久丢失。采用租约不存在该窗口，
 * 崩溃的行会在租约到期后重新可见。代价是作废旧行必须与插入新行原子完成
 * （见 {@code WebhookDispatcher#record}），否则租约到期时旧行仍可见，形成重复投递。</p>
 */
@Slf4j
@Component
@RequiredArgsConstructor
public class WebhookRetryScheduler {

    private static final int BATCH_SIZE = 50;

    private static final String LOCK_RETRY_SCAN = "webhook:retry-dispatch";

    /**
     * 覆盖绝大多数轮次（正常失败的投递属于连接被拒级别，几乎不耗时），
     * 但不覆盖 50 条全部达到读超时的最坏情况，该情况由领取条件更新处理，
     * 而不是将 TTL 延长到 20 分钟并同时延长崩溃恢复时间。
     */
    private static final Duration LOCK_TTL = Duration.ofMinutes(15);

    private final WebhookDispatcher webhookDispatcher;
    private final WebhookMapper webhookMapper;
    private final WebhookDeliveryMapper deliveryMapper;
    private final WebhookProperties properties;
    private final RedisLockSupport lockSupport;

    @Scheduled(fixedDelayString = "${nexusiam.webhook.retry-scan-ms:30000}",
            initialDelayString = "${nexusiam.webhook.retry-initial-delay-ms:30000}")
    public void retryFailed() {
        boolean executed = lockSupport.runWithLock(LOCK_RETRY_SCAN, LOCK_TTL, () -> {
            List<WebhookDeliveryEntity> pending = webhookDispatcher.retryable(BATCH_SIZE);
            if (pending.isEmpty()) {
                return;
            }
            for (WebhookDeliveryEntity delivery : pending) {
                try {
                    if (!claim(delivery)) {
                        continue;
                    }
                    WebhookEntity webhook = webhookMapper.selectById(delivery.getWebhookId());
                    if (webhook == null || webhook.getEnabled() == null || webhook.getEnabled() != 1) {
                        deliveryMapper.update(null, new LambdaUpdateWrapper<WebhookDeliveryEntity>()
                                .eq(WebhookDeliveryEntity::getId, delivery.getId())
                                .set(WebhookDeliveryEntity::getStatus, "SKIPPED")
                                .set(WebhookDeliveryEntity::getNextRetryAt, null)
                                .set(WebhookDeliveryEntity::getLockedUntil, null)
                                .set(WebhookDeliveryEntity::getErrorMessage, "订阅已停用，跳过重试"));
                        continue;
                    }
                    webhookDispatcher.retry(delivery);
                } catch (Exception e) {
                    log.warn("webhook delivery {} retry failed: {}", delivery.getId(), e.getMessage());
                }
            }
        });
        if (!executed) {
            log.debug("其他节点正在重放失败的 Webhook 投递，本次跳过");
        }
    }

    /**
     * 领取一条待重试记录：将 {@code locked_until} 推到租约到期时刻，命中 0 行表示已被其它节点领取。
     *
     * <p>条件包含 {@code status='FAILED'} 与 {@code next_retry_at IS NOT NULL} 两项，
     * 前者排除人工在控制台重放过、状态已推进的记录，后者排除已作废的记录。
     * 刻意不比较 {@code next_retry_at} 的具体值：DATETIME 精度与 JDBC 映射存在差异时，
     * 相等条件会使所有领取命中 0 行，重试静默停止。</p>
     *
     * <p>{@code next_retry_at} 原样保留，出站前不再写库；作废由
     * {@code WebhookDispatcher#retry} 与新记录落库在同一个事务中完成。</p>
     */
    private boolean claim(WebhookDeliveryEntity delivery) {
        LocalDateTime now = LocalDateTime.now();
        int rows = deliveryMapper.update(null, new LambdaUpdateWrapper<WebhookDeliveryEntity>()
                .eq(WebhookDeliveryEntity::getId, delivery.getId())
                .eq(WebhookDeliveryEntity::getStatus, "FAILED")
                .isNotNull(WebhookDeliveryEntity::getNextRetryAt)
                .and(w -> w.isNull(WebhookDeliveryEntity::getLockedUntil)
                        .or().lt(WebhookDeliveryEntity::getLockedUntil, now))
                .set(WebhookDeliveryEntity::getLockedUntil,
                        OutboundRetryPolicy.leaseUntil(now, properties.getClaimLeaseSeconds())));
        if (rows == 0) {
            log.debug("webhook delivery {} 已被其他节点领取，跳过", delivery.getId());
        }
        return rows > 0;
    }
}
