package com.nexusiam.sync.engine;

import com.nexusiam.common.util.CodecUtils;
import com.nexusiam.sync.SyncConstants;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.data.redis.core.StringRedisTemplate;
import org.springframework.data.redis.core.script.DefaultRedisScript;
import org.springframework.stereotype.Component;

import java.time.Duration;
import java.util.List;

/**
 * 同步任务的分布式互斥与取消信号。
 *
 * <p>锁键 {@code nxi:sync:lock:{sourceId}}，用 SETNX + TTL 抢占，保证同一身份源不会并发同步。
 * 释放与续期一律走 Lua「先比对持有者标记再操作」，绝不做无条件 delete —— 否则一次 GC 停顿
 * 导致 TTL 过期、他人重新抢到锁后，前一个持有者的 finally 会把别人的锁删掉。</p>
 */
@Slf4j
@Component
@RequiredArgsConstructor
public class SyncLock {

    /** 持有者标记一致才删除。 */
    private static final DefaultRedisScript<Long> RELEASE_SCRIPT = new DefaultRedisScript<>(
            "if redis.call('get', KEYS[1]) == ARGV[1] then return redis.call('del', KEYS[1]) else return 0 end",
            Long.class);

    /** 持有者标记一致才续期。 */
    private static final DefaultRedisScript<Long> RENEW_SCRIPT = new DefaultRedisScript<>(
            "if redis.call('get', KEYS[1]) == ARGV[1] then return redis.call('pexpire', KEYS[1], ARGV[2]) "
                    + "else return 0 end",
            Long.class);

    private final StringRedisTemplate redis;

    /**
     * 尝试抢占某个身份源的同步锁。
     *
     * @return 持有者标记（用于后续续期 / 释放）；抢不到返回 {@code null}
     */
    public String tryLock(Long sourceId, Duration ttl) {
        if (sourceId == null) {
            return null;
        }
        String token = CodecUtils.uuid();
        try {
            Boolean acquired = redis.opsForValue()
                    .setIfAbsent(SyncConstants.lockKey(sourceId), token, ttl == null ? Duration.ofMinutes(30) : ttl);
            return Boolean.TRUE.equals(acquired) ? token : null;
        } catch (RuntimeException e) {
            log.warn("获取同步锁失败 sourceId={}: {}", sourceId, e.getMessage());
            return null;
        }
    }

    /** 释放锁；只有持有者标记匹配时才真正删除。 */
    public boolean release(Long sourceId, String token) {
        if (sourceId == null || token == null) {
            return false;
        }
        try {
            Long removed = redis.execute(RELEASE_SCRIPT, List.of(SyncConstants.lockKey(sourceId)), token);
            boolean released = removed != null && removed > 0;
            if (!released) {
                log.debug("同步锁已不属于当前持有者，跳过释放 sourceId={}", sourceId);
            }
            return released;
        } catch (RuntimeException e) {
            log.warn("释放同步锁失败 sourceId={}: {}", sourceId, e.getMessage());
            return false;
        }
    }

    /** 长任务翻页期间续期，避免 TTL 到期后被其它实例抢跑。 */
    public boolean renew(Long sourceId, String token, Duration ttl) {
        if (sourceId == null || token == null || ttl == null) {
            return false;
        }
        try {
            Long renewed = redis.execute(RENEW_SCRIPT, List.of(SyncConstants.lockKey(sourceId)),
                    token, String.valueOf(ttl.toMillis()));
            return renewed != null && renewed > 0;
        } catch (RuntimeException e) {
            log.warn("续期同步锁失败 sourceId={}: {}", sourceId, e.getMessage());
            return false;
        }
    }

    /**
     * 锁当前是否被持有（不关心持有者是谁）。
     *
     * <p>用来判断「一行 RUNNING 任务到底还有没有活着的执行线程」：锁在就说明执行线程还在跑
     * （引擎每页 {@link #renew} 续期），此时把它的任务行判成失联会误杀一个正常的长任务。
     * 读锁失败按「未持有」处理 —— Redis 不可用时同步本来就抢不到锁，不会有活着的执行线程。</p>
     */
    public boolean isLocked(Long sourceId) {
        if (sourceId == null) {
            return false;
        }
        try {
            return Boolean.TRUE.equals(redis.hasKey(SyncConstants.lockKey(sourceId)));
        } catch (RuntimeException e) {
            log.warn("读取同步锁失败 sourceId={}: {}", sourceId, e.getMessage());
            return false;
        }
    }

    /** 写入取消信号；同步循环在每页之间检查它。 */
    public void markCancelled(Long jobId, Duration ttl) {
        if (jobId == null) {
            return;
        }
        try {
            redis.opsForValue().set(SyncConstants.cancelKey(jobId), "1",
                    ttl == null ? Duration.ofHours(6) : ttl);
        } catch (RuntimeException e) {
            log.warn("写入取消信号失败 jobId={}: {}", jobId, e.getMessage());
        }
    }

    public boolean isCancelled(Long jobId) {
        if (jobId == null) {
            return false;
        }
        try {
            return Boolean.TRUE.equals(redis.hasKey(SyncConstants.cancelKey(jobId)));
        } catch (RuntimeException e) {
            log.warn("读取取消信号失败 jobId={}: {}", jobId, e.getMessage());
            return false;
        }
    }

    public void clearCancelled(Long jobId) {
        if (jobId == null) {
            return;
        }
        try {
            redis.delete(SyncConstants.cancelKey(jobId));
        } catch (RuntimeException e) {
            log.debug("清理取消信号失败 jobId={}: {}", jobId, e.getMessage());
        }
    }
}
