package com.nexusiam.nhi.support;

import lombok.extern.slf4j.Slf4j;
import org.springframework.scheduling.annotation.Scheduled;
import org.springframework.stereotype.Component;

import java.util.ArrayDeque;
import java.util.Iterator;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;

/**
 * API Key / Agent 的每分钟滑动窗口限流器。
 *
 * <p>刻意做成进程内而不是 Redis：机器凭证的 QPS 远高于人类登录，
 * 每次调用都访问一次 Redis 会使限流本身成为瓶颈与新的单点。代价是多实例部署时
 * 每个节点各自计算窗口（实际上限 ≈ 配置值 × 节点数），对防滥用这一目标已足够，
 * 精确配额应由网关层承担。</p>
 *
 * <p>窗口日志的长度天然被限额封顶（超过限额就不再记录），因此内存占用与
 * 「有限额的 Key 数量 × 限额」成正比；未配置限额（0 = 不限）的 Key 完全不占内存。
 * 另有一个定时清理处理已冷却的 Key，防止映射表随时间无界增长。</p>
 */
@Slf4j
@Component
public class NhiRateLimiter {

    private static final long WINDOW_MILLIS = 60_000L;
    /** 单次清理最多回收多少个冷却窗口，避免清理任务自身抖动 */
    private static final int PURGE_BATCH_LIMIT = 4096;

    private final ConcurrentHashMap<String, Window> windows = new ConcurrentHashMap<>();

    /**
     * 尝试消费一个配额。
     *
     * @param key             限流维度标识（如 {@code apikey:123}）
     * @param permitsPerMinute 每分钟允许次数，&lt;= 0 表示不限流
     * @return true 表示放行
     */
    public boolean tryAcquire(String key, int permitsPerMinute) {
        if (permitsPerMinute <= 0 || key == null || key.isEmpty()) {
            return true;
        }
        long now = System.currentTimeMillis();
        long windowStart = now - WINDOW_MILLIS;
        Window window = windows.computeIfAbsent(key, k -> new Window());
        synchronized (window) {
            while (!window.hits.isEmpty() && window.hits.peekFirst() <= windowStart) {
                window.hits.pollFirst();
            }
            if (window.hits.size() >= permitsPerMinute) {
                window.lastRejectedAt = now;
                return false;
            }
            window.hits.addLast(now);
            window.lastTouchAt = now;
            return true;
        }
    }

    /** 当前窗口内已消费的次数，供 VO 展示与告警判定。 */
    public int currentCount(String key) {
        Window window = key == null ? null : windows.get(key);
        if (window == null) {
            return 0;
        }
        long windowStart = System.currentTimeMillis() - WINDOW_MILLIS;
        synchronized (window) {
            while (!window.hits.isEmpty() && window.hits.peekFirst() <= windowStart) {
                window.hits.pollFirst();
            }
            return window.hits.size();
        }
    }

    /** 凭证被撤销/删除后立刻丢弃其窗口，避免复用同一维度时残留旧计数。 */
    public void reset(String key) {
        if (key != null) {
            windows.remove(key);
        }
    }

    /** 回收冷却超过两个窗口的条目。 */
    @Scheduled(fixedDelay = 120_000L, initialDelay = 120_000L)
    public void purgeStaleWindows() {
        long deadline = System.currentTimeMillis() - WINDOW_MILLIS * 2;
        int purged = 0;
        Iterator<Map.Entry<String, Window>> iterator = windows.entrySet().iterator();
        while (iterator.hasNext() && purged < PURGE_BATCH_LIMIT) {
            Window window = iterator.next().getValue();
            synchronized (window) {
                if (window.hits.isEmpty() && window.lastTouchAt < deadline && window.lastRejectedAt < deadline) {
                    iterator.remove();
                    purged++;
                }
            }
        }
        if (purged > 0) {
            log.debug("回收 {} 个已冷却的 NHI 限流窗口，剩余 {}", purged, windows.size());
        }
    }

    /** 窗口状态。字段只在持有 window 自身锁时读写。 */
    private static final class Window {
        private final ArrayDeque<Long> hits = new ArrayDeque<>();
        private long lastTouchAt;
        private long lastRejectedAt;
    }
}
