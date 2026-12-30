package com.nexusiam.testsupport;

import org.springframework.data.redis.core.HashOperations;
import org.springframework.data.redis.core.RedisTemplate;
import org.springframework.data.redis.core.SetOperations;
import org.springframework.data.redis.core.ValueOperations;
import org.springframework.data.redis.core.script.RedisScript;

import java.util.Collection;
import java.util.List;
import java.util.Set;
import java.util.concurrent.TimeUnit;

/**
 * 测试用的 {@code RedisTemplate<String,Object>}：与 {@link InMemoryStringRedisTemplate}
 * 共用同一份进程内存储。
 *
 * <p>本仓只有 {@code PendingAuthStore} 注入这个类型（存一次性认证中间态对象）。存对象引用而不序列化，
 * 理由见 {@link InMemoryRedis} 的类注释。</p>
 */
final class InMemoryObjectRedisTemplate extends RedisTemplate<String, Object> {

    private final InMemoryRedis store;

    InMemoryObjectRedisTemplate(InMemoryRedis store) {
        this.store = store;
    }

    /**
     * 跳过父类的初始化断言，理由同 {@link InMemoryStringRedisTemplate#afterPropertiesSet()}：
     * 内存模板从不设置连接工厂，父类那条断言必然失败。
     */
    @Override
    public void afterPropertiesSet() {
        // 内置缓存没有连接工厂需要初始化
    }

    @Override
    public ValueOperations<String, Object> opsForValue() {
        return InMemoryRedisOperations.valueOperations(store);
    }

    @Override
    public <HK, HV> HashOperations<String, HK, HV> opsForHash() {
        return InMemoryRedisOperations.hashOperations(store);
    }

    @Override
    public SetOperations<String, Object> opsForSet() {
        return InMemoryRedisOperations.setOperations(store);
    }

    @Override
    public Boolean hasKey(String key) {
        return store.hasKey(key);
    }

    @Override
    public Boolean delete(String key) {
        return store.delete(key);
    }

    @Override
    public Long delete(Collection<String> keys) {
        return store.delete(keys);
    }

    @Override
    public Boolean unlink(String key) {
        return store.delete(key);
    }

    @Override
    public Long unlink(Collection<String> keys) {
        return store.delete(keys);
    }

    @Override
    public Set<String> keys(String pattern) {
        return store.keys(pattern);
    }

    @Override
    public Boolean expire(String key, long timeout, TimeUnit unit) {
        return store.expire(key, java.time.Duration.ofMillis(unit.toMillis(timeout)));
    }

    @Override
    public Long getExpire(String key) {
        return store.remainingSeconds(key);
    }

    @Override
    public Long getExpire(String key, TimeUnit timeUnit) {
        Long seconds = store.remainingSeconds(key);
        if (seconds == null || seconds < 0) {
            return seconds;
        }
        return timeUnit.convert(seconds, TimeUnit.SECONDS);
    }

    @Override
    @SuppressWarnings("unchecked")
    public <T> T execute(RedisScript<T> script, List<String> keys, Object... args) {
        return (T) InMemoryRedisOperations.executeScript(store, script, keys, args);
    }
}
