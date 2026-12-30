package com.nexusiam.sso.federation.provider;

import lombok.extern.slf4j.Slf4j;
import org.springframework.stereotype.Component;

import java.time.Duration;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;
import java.util.function.Supplier;

/**
 * 联邦登录用的进程内 TTL 缓存。
 *
 * <p>只缓存两类数据：OIDC 发现文档与上游 JWKS。两者都是公开、低频变更的数据，
 * 缓存能把每次登录的出站请求数从 4 降到 2；但必须有 TTL——上游轮换签名密钥后，
 * 永久缓存会导致所有 id_token 验签失败。</p>
 *
 * <p>不缓存任何 token 或用户资料：那些是敏感数据，进程内长期驻留只增加风险，不产生收益。</p>
 */
@Slf4j
@Component
public class FederationCache {

    private static final int MAX_ENTRIES = 512;

    private final Map<String, Entry> store = new ConcurrentHashMap<>();

    private record Entry(Object value, long expireAt) {

        boolean expired() {
            return System.currentTimeMillis() > expireAt;
        }
    }

    /** 取值，缺失或过期时用 {@code loader} 装载。装载失败不缓存，异常原样抛出。 */
    @SuppressWarnings("unchecked")
    public <T> T get(String key, Duration ttl, Supplier<T> loader) {
        Entry entry = store.get(key);
        if (entry != null && !entry.expired()) {
            return (T) entry.value();
        }
        T value = loader.get();
        if (value != null) {
            put(key, value, ttl);
        }
        return value;
    }

    /** 只读取不装载：命中且未过期返回值，否则返回 null。 */
    public Object peek(String key) {
        Entry entry = store.get(key);
        if (entry == null) {
            return null;
        }
        if (entry.expired()) {
            store.remove(key, entry);
            return null;
        }
        return entry.value();
    }

    public void put(String key, Object value, Duration ttl) {
        if (key == null || value == null) {
            return;
        }
        if (store.size() >= MAX_ENTRIES) {
            evictExpired();
        }
        store.put(key, new Entry(value, System.currentTimeMillis() + ttl.toMillis()));
    }

    public void evict(String key) {
        store.remove(key);
    }

    /** 按前缀清除，例如某个上游配置变更后让它缓存的发现文档失效。 */
    public int evictPrefix(String prefix) {
        int[] count = {0};
        store.keySet().removeIf(key -> {
            if (key.startsWith(prefix)) {
                count[0]++;
                return true;
            }
            return false;
        });
        return count[0];
    }

    private void evictExpired() {
        store.entrySet().removeIf(entry -> entry.getValue().expired());
        if (store.size() >= MAX_ENTRIES) {
            // 仍然超量（TTL 都很长）时整体清空，避免无界增长
            log.warn("[federation] 缓存条目超过 {} 且均未过期，执行整体清空", MAX_ENTRIES);
            store.clear();
        }
    }
}
