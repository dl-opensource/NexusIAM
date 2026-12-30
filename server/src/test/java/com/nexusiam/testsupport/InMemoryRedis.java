package com.nexusiam.testsupport;

import java.time.Duration;
import java.util.ArrayList;
import java.util.Collection;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.ConcurrentHashMap;
import java.util.regex.Pattern;

/**
 * 测试用的进程内缓存：一个字符串 / 哈希 / 集合存储，用来替掉 Redis。
 *
 * <p>只实现本仓实际用到的命令面（{@code opsForValue} 的 set/get/increment/setIfAbsent/getAndDelete、
 * {@code opsForHash} 的 put/putAll/entries/get/scan、{@code opsForSet} 的 add/members/remove，
 * 加上 delete/expire/getExpire/hasKey/keys 与 4 条 Lua 脚本文本）。未实现的命令抛
 * {@link UnsupportedOperationException} 而不是返回空值，避免缓存在测试里静默不生效。</p>
 *
 * <p>存对象引用而不是序列化：生产 {@code RedisTemplate<String,Object>} 走 Jackson，读回来是副本；
 * 这里存引用，差异只在同一进程内两次读拿到同一实例。测试是单节点，唯一的对象值使用者
 * （{@code PendingAuthStore}）写后立即读、读后立即取出，因此不引入序列化开销与类型擦除。
 *
 * <p>过期时间是绝对毫秒值，读路径惰性清理（{@link #purgeAll()} 另做一次全量扫描）；测试数据量在
 * 几十行量级，不需要调度线程。</p>
 */
final class InMemoryRedis {

    private final Map<String, Object> strings = new ConcurrentHashMap<>();
    private final Map<String, Map<String, Object>> hashes = new ConcurrentHashMap<>();
    private final Map<String, Set<String>> sets = new ConcurrentHashMap<>();
    private final Map<String, Long> expiresAt = new ConcurrentHashMap<>();

    // ============================== 字符串 ==============================

    Object get(String key) {
        purge(key);
        return strings.get(key);
    }

    void set(String key, Object value, Duration ttl) {
        strings.put(key, value);
        applyTtl(key, ttl);
    }

    boolean setIfAbsent(String key, Object value, Duration ttl) {
        purge(key);
        if (strings.containsKey(key)) {
            return false;
        }
        strings.put(key, value);
        applyTtl(key, ttl);
        return true;
    }

    /** 取走并返回旧值（对应 {@code GETDEL}）；不存在返回 {@code null}。 */
    Object take(String key) {
        purge(key);
        Object value = strings.remove(key);
        if (value != null) {
            expiresAt.remove(key);
        }
        return value;
    }

    Long increment(String key, long delta) {
        purge(key);
        long current = 0L;
        Object existing = strings.get(key);
        if (existing != null) {
            try {
                current = Long.parseLong(String.valueOf(existing).trim());
            } catch (NumberFormatException ignored) {
                // 与 Redis 一致：对非整数值自增直接报错，而不是按 0 静默覆盖
                throw new UnsupportedOperationException("测试内置缓存：" + key + " 上的值不是整数，无法自增");
            }
        }
        long next = current + delta;
        strings.put(key, Long.toString(next));
        // 自增保留原有 TTL（INCR 不重置过期时间）
        return next;
    }

    // ============================== 哈希 ==============================

    void hashPut(String key, String field, Object value) {
        purge(key);
        hashes.computeIfAbsent(key, k -> new ConcurrentHashMap<>()).put(field, value);
    }

    void hashPutAll(String key, Map<String, ?> fields) {
        purge(key);
        Map<String, Object> target = hashes.computeIfAbsent(key, k -> new ConcurrentHashMap<>());
        fields.forEach((field, value) -> target.put(field, value));
    }

    Object hashGet(String key, String field) {
        purge(key);
        Map<String, Object> target = hashes.get(key);
        return target == null ? null : target.get(field);
    }

    Map<Object, Object> hashEntries(String key) {
        purge(key);
        Map<String, Object> target = hashes.get(key);
        if (target == null) {
            return Map.of();
        }
        Map<Object, Object> copy = new LinkedHashMap<>();
        target.forEach(copy::put);
        return copy;
    }

    Set<String> hashFields(String key) {
        purge(key);
        Map<String, Object> target = hashes.get(key);
        return target == null ? Set.of() : new LinkedHashSet<>(target.keySet());
    }

    long hashDelete(String key, Collection<String> fields) {
        purge(key);
        Map<String, Object> target = hashes.get(key);
        if (target == null) {
            return 0L;
        }
        long removed = 0;
        for (String field : fields) {
            if (target.remove(field) != null) {
                removed++;
            }
        }
        return removed;
    }

    // ============================== 集合 ==============================

    long setAdd(String key, Collection<String> members) {
        purge(key);
        Set<String> target = sets.computeIfAbsent(key, k -> ConcurrentHashMap.newKeySet());
        long added = 0;
        for (String member : members) {
            if (target.add(member)) {
                added++;
            }
        }
        return added;
    }

    Set<String> setMembers(String key) {
        purge(key);
        Set<String> target = sets.get(key);
        return target == null ? Set.of() : new LinkedHashSet<>(target);
    }

    long setRemove(String key, Collection<String> members) {
        purge(key);
        Set<String> target = sets.get(key);
        if (target == null) {
            return 0L;
        }
        long removed = 0;
        for (String member : members) {
            if (target.remove(member)) {
                removed++;
            }
        }
        return removed;
    }

    long setSize(String key) {
        return setMembers(key).size();
    }

    // ============================== 通用 ==============================

    boolean hasKey(String key) {
        purge(key);
        return strings.containsKey(key) || hashes.containsKey(key) || sets.containsKey(key);
    }

    boolean delete(String key) {
        purge(key);
        boolean removed = strings.remove(key) != null;
        removed |= hashes.remove(key) != null;
        removed |= sets.remove(key) != null;
        expiresAt.remove(key);
        return removed;
    }

    long delete(Collection<String> keys) {
        long removed = 0;
        for (String key : keys) {
            if (delete(key)) {
                removed++;
            }
        }
        return removed;
    }

    boolean expire(String key, Duration ttl) {
        purge(key);
        if (!hasKey(key)) {
            return false;
        }
        applyTtl(key, ttl);
        return true;
    }

    /**
     * 剩余存活秒数：{@code -2} 键不存在、{@code -1} 无过期时间、其余为剩余秒数。
     * 与 Redis 的 {@code TTL} 命令一致（调用方 {@code SessionRedisStore} 依赖这个约定）。
     */
    Long remainingSeconds(String key) {
        purge(key);
        if (!hasKey(key)) {
            return -2L;
        }
        Long expireAt = expiresAt.get(key);
        if (expireAt == null) {
            return -1L;
        }
        long remaining = (expireAt - System.currentTimeMillis()) / 1000L;
        return Math.max(0L, remaining);
    }

    Set<String> keys(String pattern) {
        purgeAll();
        Set<String> all = new LinkedHashSet<>();
        all.addAll(strings.keySet());
        all.addAll(hashes.keySet());
        all.addAll(sets.keySet());
        if (pattern == null || "*".equals(pattern)) {
            return all;
        }
        Pattern regex = globToRegex(pattern);
        Set<String> matched = new LinkedHashSet<>();
        for (String key : all) {
            if (regex.matcher(key).matches()) {
                matched.add(key);
            }
        }
        return matched;
    }

    private void applyTtl(String key, Duration ttl) {
        if (ttl == null || ttl.isZero() || ttl.isNegative()) {
            expiresAt.remove(key);
            return;
        }
        expiresAt.put(key, System.currentTimeMillis() + ttl.toMillis());
    }

    private void purge(String key) {
        Long expireAt = expiresAt.get(key);
        if (expireAt == null || expireAt > System.currentTimeMillis()) {
            return;
        }
        strings.remove(key);
        hashes.remove(key);
        sets.remove(key);
        expiresAt.remove(key);
    }

    private void purgeAll() {
        if (expiresAt.isEmpty()) {
            return;
        }
        long now = System.currentTimeMillis();
        List<String> expired = new ArrayList<>();
        expiresAt.forEach((key, expireAt) -> {
            if (expireAt <= now) {
                expired.add(key);
            }
        });
        for (String key : expired) {
            strings.remove(key);
            hashes.remove(key);
            sets.remove(key);
            expiresAt.remove(key);
        }
    }

    private static Pattern globToRegex(String pattern) {
        StringBuilder regex = new StringBuilder("^");
        for (char c : pattern.toCharArray()) {
            switch (c) {
                case '*' -> regex.append(".*");
                case '?' -> regex.append('.');
                default -> regex.append(Pattern.quote(String.valueOf(c)));
            }
        }
        return Pattern.compile(regex.append('$').toString());
    }
}
