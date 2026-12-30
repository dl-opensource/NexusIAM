package com.nexusiam.session.impl;

import com.nexusiam.common.util.CodecUtils;
import com.nexusiam.mfa.impl.RedisKeys;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.data.redis.core.StringRedisTemplate;
import org.springframework.data.redis.core.script.DefaultRedisScript;
import org.springframework.stereotype.Component;

import java.time.Duration;
import java.util.List;
import java.util.function.Supplier;

/**
 * 基于 Redis SETNX 的分布式锁，供定时任务在多实例部署下互斥执行。
 *
 * <p>释放通过 Lua 脚本先比对持有者标记再删除，与 {@code SyncLock} 同一口径。拆成 get + delete
 * 两步不满足互斥要求：GC 停顿导致 TTL 到期、其他实例重新取得锁之后，前一个持有者的 finally
 * 会在两步之间读到自己的旧标记并删除其他实例的锁，两个实例将同时执行同一个定时任务。</p>
 */
@Slf4j
@Component
@RequiredArgsConstructor
public class RedisLockSupport {

    /** 持有者标记一致才删除。 */
    private static final DefaultRedisScript<Long> RELEASE_SCRIPT = new DefaultRedisScript<>(
            "if redis.call('get', KEYS[1]) == ARGV[1] then return redis.call('del', KEYS[1]) else return 0 end",
            Long.class);

    private final StringRedisTemplate redis;

    public String tryLock(String name, Duration ttl) {
        String token = CodecUtils.uuid();
        try {
            Boolean acquired = redis.opsForValue().setIfAbsent(RedisKeys.lock(name), token, ttl);
            return Boolean.TRUE.equals(acquired) ? token : null;
        } catch (Exception e) {
            log.warn("获取分布式锁 {} 失败: {}", name, e.getMessage());
            return null;
        }
    }

    public void unlock(String name, String token) {
        if (token == null) {
            return;
        }
        try {
            Long removed = redis.execute(RELEASE_SCRIPT, List.of(RedisKeys.lock(name)), token);
            if (removed == null || removed == 0L) {
                log.debug("分布式锁 {} 已不属于当前持有者，跳过释放", name);
            }
        } catch (Exception e) {
            log.debug("释放分布式锁 {} 失败: {}", name, e.getMessage());
        }
    }

    /** 取得锁才执行任务；未取得锁则跳过本轮（已有实例在执行）。 */
    public boolean runWithLock(String name, Duration ttl, Runnable task) {
        String token = tryLock(name, ttl);
        if (token == null) {
            return false;
        }
        try {
            task.run();
        } finally {
            unlock(name, token);
        }
        return true;
    }

    public <T> T callWithLock(String name, Duration ttl, Supplier<T> task, T fallback) {
        String token = tryLock(name, ttl);
        if (token == null) {
            return fallback;
        }
        try {
            return task.get();
        } finally {
            unlock(name, token);
        }
    }
}
