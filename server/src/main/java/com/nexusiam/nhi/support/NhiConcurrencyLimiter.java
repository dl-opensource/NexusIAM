package com.nexusiam.nhi.support;

import lombok.extern.slf4j.Slf4j;
import org.springframework.scheduling.annotation.Scheduled;
import org.springframework.stereotype.Component;

import java.util.Iterator;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;

/**
 * Agent 在途调用的并发闸门，{@code nxi_agent.max_concurrency} 的执行点。
 *
 * <p>与 {@link NhiRateLimiter} 同样刻意做成进程内而不是 Redis：认证是热路径，每次调用都访问一次
 * Redis 会使闸门本身成为瓶颈与新的单点，而集成测试把 Redis 换成了堆实现，没有跨进程计数可用。
 * 代价是多实例部署时每个节点各自计数在途数（实际上限 ≈ 配置值 × 节点数），
 * 对防滥用这一目标已足够，精确配额应由网关层承担。</p>
 *
 * <p>与限流器的滑动窗口不同，这里是「占位—归还」的计数：占位在可用性判定里完成，归还由
 * {@code MachineCredentialFilter} 的 finally 回调驱动，因此调用失败同样会归还。
 * 未配置上限（&lt;= 0）的 Agent 完全不占内存，另有一个定时清理处理已空闲的条目。</p>
 */
@Slf4j
@Component
public class NhiConcurrencyLimiter {

    /** 空闲超过此时长的零计数条目才回收，避免清理任务与刚归还的调用抢同一个条目 */
    private static final long IDLE_MILLIS = 120_000L;
    /** 单次清理最多回收多少个条目，避免清理任务自身抖动 */
    private static final int PURGE_BATCH_LIMIT = 4096;

    private final ConcurrentHashMap<String, Counter> counters = new ConcurrentHashMap<>();

    /**
     * 尝试占一个在途位。
     *
     * @param key            计数维度标识（如 {@code agent-concurrency:7:123}）
     * @param maxConcurrency 同时在途上限，&lt;= 0 表示不限
     * @return true 表示放行
     */
    public boolean tryAcquire(String key, int maxConcurrency) {
        if (maxConcurrency <= 0 || key == null || key.isEmpty()) {
            return true;
        }
        Counter counter = counters.computeIfAbsent(key, k -> new Counter());
        long now = System.currentTimeMillis();
        synchronized (counter) {
            if (counter.inFlight >= maxConcurrency) {
                counter.lastRejectedAt = now;
                return false;
            }
            counter.inFlight++;
            counter.lastTouchAt = now;
            return true;
        }
    }

    /**
     * 归还一个在途位。
     *
     * <p>计数被 reset 或清理之后迟到的归还只停在 0：减成负数等于为后续调用额外发放配额。</p>
     */
    public void release(String key) {
        Counter counter = key == null ? null : counters.get(key);
        if (counter == null) {
            return;
        }
        synchronized (counter) {
            if (counter.inFlight > 0) {
                counter.inFlight--;
            }
            counter.lastTouchAt = System.currentTimeMillis();
        }
    }

    /** Agent 暂停/退役/注销后立刻丢弃计数，避免恢复后继承上一轮残留的在途位。 */
    public void reset(String key) {
        if (key != null) {
            counters.remove(key);
        }
    }

    /** 回收已经没有在途调用且冷却的条目。 */
    @Scheduled(fixedDelay = 120_000L, initialDelay = 120_000L)
    public void purgeIdleCounters() {
        long deadline = System.currentTimeMillis() - IDLE_MILLIS;
        int purged = 0;
        Iterator<Map.Entry<String, Counter>> iterator = counters.entrySet().iterator();
        while (iterator.hasNext() && purged < PURGE_BATCH_LIMIT) {
            Counter counter = iterator.next().getValue();
            synchronized (counter) {
                if (counter.inFlight == 0 && counter.lastTouchAt < deadline && counter.lastRejectedAt < deadline) {
                    iterator.remove();
                    purged++;
                }
            }
        }
        if (purged > 0) {
            log.debug("回收 {} 个空闲的 NHI 并发计数，剩余 {}", purged, counters.size());
        }
    }

    /** 计数字段只在持有 counter 自身锁时读写。 */
    private static final class Counter {
        private int inFlight;
        private long lastTouchAt;
        private long lastRejectedAt;
    }
}