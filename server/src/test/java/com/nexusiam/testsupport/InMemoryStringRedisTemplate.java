package com.nexusiam.testsupport;

import org.springframework.data.redis.core.HashOperations;
import org.springframework.data.redis.core.SetOperations;
import org.springframework.data.redis.core.StringRedisTemplate;
import org.springframework.data.redis.core.ValueOperations;
import org.springframework.data.redis.core.script.RedisScript;

import java.util.Collection;
import java.util.List;
import java.util.Set;
import java.util.concurrent.TimeUnit;

/**
 * 测试用的 {@code StringRedisTemplate}：数据落在进程内的 {@link InMemoryRedis}，不连 Redis。
 *
 * <p>采用继承而非重新实现，使所有注入点（本仓 26 个类按类型注入 {@code StringRedisTemplate}）
 * 无需修改；只将实际访问网络的入口重定向到内存存储。未被重定向的方法会进入
 * {@code RedisTemplate} 中需要 {@code RedisConnectionFactory} 的默认实现并立即报错，
 * 因此遗漏入口的表现是启动通过、调用该功能时明确报错，不会静默返回空值。</p>
 */
final class InMemoryStringRedisTemplate extends StringRedisTemplate {

    private final InMemoryRedis store;

    InMemoryStringRedisTemplate(InMemoryRedis store) {
        this.store = store;
    }

    /**
     * 跳过父类的初始化断言。
     *
     * <p>{@code RedisAccessor.afterPropertiesSet()} 断言 {@code RedisConnectionFactory} 非空，
     * 而内存模板不需要连接工厂，因此从不设置该字段。保留该断言会使上下文启动过程中报
     * 「RedisConnectionFactory is required」，而根因在装配方式，不在缓存实现。</p>
     */
    @Override
    public void afterPropertiesSet() {
        // 内置缓存没有连接工厂需要初始化
    }

    @Override
    public ValueOperations<String, String> opsForValue() {
        return InMemoryRedisOperations.valueOperations(store);
    }

    @Override
    public <HK, HV> HashOperations<String, HK, HV> opsForHash() {
        return InMemoryRedisOperations.hashOperations(store);
    }

    @Override
    public SetOperations<String, String> opsForSet() {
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
