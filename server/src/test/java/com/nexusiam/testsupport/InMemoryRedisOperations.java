package com.nexusiam.testsupport;

import org.springframework.data.redis.core.Cursor;
import org.springframework.data.redis.core.HashOperations;
import org.springframework.data.redis.core.SetOperations;
import org.springframework.data.redis.core.ValueOperations;

import java.lang.reflect.InvocationHandler;
import java.lang.reflect.Proxy;
import java.time.Duration;
import java.util.ArrayList;
import java.util.Collection;
import java.util.Iterator;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.TimeUnit;

/**
 * 把 {@link InMemoryRedis} 包装成 Spring Data Redis 的三个 operations 接口。
 *
 * <h2>为什么用动态代理而不是逐个实现接口</h2>
 *
 * <p>{@code ValueOperations} / {@code HashOperations} / {@code SetOperations} 共六十余个方法，
 * 本仓实际调用的约二十个。逐个实现需复制全部签名：未使用的方法或为空实现（调用方误认为可用），
 * 或抛出异常（与代理的默认分支等效），并额外产生数百行需随 Spring 升级维护的样板代码。
 * 代理只按方法名分发，未覆盖的方法统一抛出带方法名的异常，可直接定位。</p>
 *
 * <p>三个实现都直接读写同一个 {@link InMemoryRedis}，因此 {@code StringRedisTemplate} 与
 * {@code RedisTemplate<String,Object>} 共享同一份键空间 —— 与真实 Redis 的行为一致。</p>
 */
final class InMemoryRedisOperations {

    private InMemoryRedisOperations() {
    }

    @SuppressWarnings("unchecked")
    static <V> ValueOperations<String, V> valueOperations(InMemoryRedis store) {
        return (ValueOperations<String, V>) proxy(ValueOperations.class, (method, args) -> {
            String name = method.getName();
            String key = args.length > 0 && args[0] != null ? String.valueOf(args[0]) : null;
            switch (name) {
                case "set" -> {
                    store.set(key, valueOf(args, 1), ttlOf(args, 2));
                    return null;
                }
                case "setIfAbsent" -> {
                    return store.setIfAbsent(key, valueOf(args, 1), ttlOf(args, 2));
                }
                case "setIfPresent" -> {
                    if (!store.hasKey(key)) {
                        return Boolean.FALSE;
                    }
                    store.set(key, valueOf(args, 1), ttlOf(args, 2));
                    return Boolean.TRUE;
                }
                case "multiSet" -> {
                    mapOf(args[0]).forEach((k, v) -> store.set(String.valueOf(k), v, null));
                    return null;
                }
                case "multiSetIfAbsent" -> {
                    Map<?, ?> values = mapOf(args[0]);
                    for (Object candidate : values.keySet()) {
                        if (store.hasKey(String.valueOf(candidate))) {
                            return Boolean.FALSE;
                        }
                    }
                    values.forEach((k, v) -> store.set(String.valueOf(k), v, null));
                    return Boolean.TRUE;
                }
                case "get" -> {
                    Object value = store.get(key);
                    // get(K key, long start, long end) 是取子串的重载，用入参个数区分
                    if (args.length >= 3 && value instanceof String text) {
                        int from = (int) Math.min(text.length(), Math.max(0L, ((Number) args[1]).longValue()));
                        int to = (int) Math.min(text.length(), Math.max(0L, ((Number) args[2]).longValue()) + 1);
                        return to > from ? text.substring(from, to) : "";
                    }
                    return value;
                }
                case "getAndDelete" -> {
                    return store.take(key);
                }
                case "getAndExpire" -> {
                    Object value = store.get(key);
                    if (value != null) {
                        store.expire(key, ttlOf(args, 1));
                    }
                    return value;
                }
                case "getAndPersist" -> {
                    Object value = store.get(key);
                    if (value != null) {
                        store.expire(key, null);
                    }
                    return value;
                }
                case "getAndSet" -> {
                    Object previous = store.get(key);
                    store.set(key, valueOf(args, 1), null);
                    return previous;
                }
                case "multiGet" -> {
                    List<Object> result = new ArrayList<>();
                    for (Object candidate : (Collection<?>) args[0]) {
                        result.add(store.get(String.valueOf(candidate)));
                    }
                    return result;
                }
                case "increment" -> {
                    if (args.length >= 2 && args[1] instanceof Number delta) {
                        return store.increment(key, delta.longValue());
                    }
                    return store.increment(key, 1L);
                }
                case "decrement" -> {
                    long delta = args.length >= 2 && args[1] instanceof Number n ? n.longValue() : 1L;
                    return store.increment(key, -delta);
                }
                case "append" -> {
                    Object current = store.get(key);
                    String text = (current == null ? "" : String.valueOf(current)) + args[1];
                    store.set(key, text, null);
                    return text.length();
                }
                case "size" -> {
                    Object value = store.get(key);
                    return value instanceof String text ? (long) text.length() : 0L;
                }
                case "getOperations" -> throw unsupported("ValueOperations", name);
                default -> throw unsupported("ValueOperations", name);
            }
        });
    }

    @SuppressWarnings("unchecked")
    static <HK, HV> HashOperations<String, HK, HV> hashOperations(InMemoryRedis store) {
        return (HashOperations<String, HK, HV>) proxy(HashOperations.class, (method, args) -> {
            String name = method.getName();
            String key = args.length > 0 && args[0] != null ? String.valueOf(args[0]) : null;
            switch (name) {
                case "put" -> {
                    store.hashPut(key, String.valueOf(args[1]), args[2]);
                    return null;
                }
                case "putAll" -> {
                    Map<?, ?> fields = mapOf(args[1]);
                    Map<String, Object> converted = new LinkedHashMap<>();
                    fields.forEach((field, value) -> converted.put(String.valueOf(field), value));
                    store.hashPutAll(key, converted);
                    return null;
                }
                case "putIfAbsent" -> {
                    String field = String.valueOf(args[1]);
                    if (store.hashGet(key, field) != null) {
                        return Boolean.FALSE;
                    }
                    store.hashPut(key, field, args[2]);
                    return Boolean.TRUE;
                }
                case "get" -> {
                    return store.hashGet(key, String.valueOf(args[1]));
                }
                case "multiGet" -> {
                    List<Object> result = new ArrayList<>();
                    for (Object field : (Collection<?>) args[1]) {
                        result.add(store.hashGet(key, String.valueOf(field)));
                    }
                    return result;
                }
                case "hasKey" -> {
                    return store.hashGet(key, String.valueOf(args[1])) != null;
                }
                case "delete" -> {
                    return store.hashDelete(key, stringList(args, 1));
                }
                case "size" -> {
                    return (long) store.hashEntries(key).size();
                }
                case "increment" -> {
                    String field = String.valueOf(args[1]);
                    Object current = store.hashGet(key, field);
                    long base = current == null ? 0L : Long.parseLong(String.valueOf(current).trim());
                    long next = base + ((Number) args[2]).longValue();
                    store.hashPut(key, field, Long.toString(next));
                    return next;
                }
                case "entries" -> {
                    return store.hashEntries(key);
                }
                case "keys" -> {
                    return new LinkedHashSet<Object>(store.hashFields(key));
                }
                case "values" -> {
                    return new ArrayList<>(store.hashEntries(key).values());
                }
                case "lengthOfValue" -> {
                    Object value = store.hashGet(key, String.valueOf(args[1]));
                    return value == null ? 0L : (long) String.valueOf(value).length();
                }
                case "scan" -> {
                    // 测试里的桶只有几十个字段，忽略 MATCH/COUNT，直接整桶返回
                    return new MapCursor(store.hashEntries(key));
                }
                default -> throw unsupported("HashOperations", name);
            }
        });
    }

    @SuppressWarnings("unchecked")
    static <V> SetOperations<String, V> setOperations(InMemoryRedis store) {
        return (SetOperations<String, V>) proxy(SetOperations.class, (method, args) -> {
            String name = method.getName();
            String key = args.length > 0 && args[0] != null ? String.valueOf(args[0]) : null;
            switch (name) {
                case "add" -> {
                    return store.setAdd(key, stringList(args, 1));
                }
                case "remove" -> {
                    return store.setRemove(key, stringList(args, 1));
                }
                case "members" -> {
                    return new LinkedHashSet<Object>(store.setMembers(key));
                }
                case "isMember" -> {
                    return store.setMembers(key).contains(String.valueOf(args[1]));
                }
                case "size" -> {
                    return store.setSize(key);
                }
                case "pop" -> {
                    Set<String> members = store.setMembers(key);
                    if (members.isEmpty()) {
                        return null;
                    }
                    String first = members.iterator().next();
                    store.setRemove(key, List.of(first));
                    return first;
                }
                default -> throw unsupported("SetOperations", name);
            }
        });
    }

    // ============================== 内部 ==============================

    private interface Handler {
        Object invoke(java.lang.reflect.Method method, Object[] args) throws Throwable;
    }

    private static Object proxy(Class<?> type, Handler handler) {
        InvocationHandler invocationHandler = (self, method, args) -> switch (method.getName()) {
            case "toString" -> "inmemory-" + type.getSimpleName();
            case "hashCode" -> System.identityHashCode(self);
            case "equals" -> self == args[0];
            default -> handler.invoke(method, args == null ? new Object[0] : args);
        };
        return Proxy.newProxyInstance(type.getClassLoader(), new Class<?>[]{type}, invocationHandler);
    }

    private static UnsupportedOperationException unsupported(String family, String method) {
        return new UnsupportedOperationException(
                "测试内置缓存未实现 " + family + "." + method + "()；如需使用请在 InMemoryRedisOperations 中补上");
    }

    private static Object valueOf(Object[] args, int index) {
        return index < args.length ? args[index] : null;
    }

    /** 兼容 {@code (K,V,Duration)}、{@code (K,V,long,TimeUnit)} 与老式 {@code (K,V,long 秒)} 三种重载。 */
    static Duration ttlOf(Object[] args, int index) {
        if (index >= args.length) {
            return null;
        }
        Object candidate = args[index];
        if (candidate instanceof Duration duration) {
            return duration;
        }
        // (K,V,long,TimeUnit) 必须排在老的 (K,V,long 秒) 前面判断：两者的第三个参数都是数字
        if (index + 1 < args.length && args[index + 1] instanceof TimeUnit unit
                && candidate instanceof Number amount) {
            return Duration.ofMillis(unit.toMillis(amount.longValue()));
        }
        if (candidate instanceof Number seconds) {
            return Duration.ofSeconds(seconds.longValue());
        }
        return null;
    }

    /**
     * 解释本仓用到的 3 条 Lua 脚本（CAS 票据一次性消费、同步锁释放、同步锁续期）。
     *
     * <p>不做通用 Lua 解释器：脚本只有这三段，且每段都是「按持有者标记比对 + 一条命令」的组合。
     * 按脚本文本里的关键词分流，未识別的脚本直接报错——比只执行一半语义而不报错安全得多。</p>
     */
    static Object executeScript(InMemoryRedis store, org.springframework.data.redis.core.script.RedisScript<?> script,
                                Collection<?> keys, Object[] args) {
        String text = script == null ? null : script.getScriptAsString();
        if (text == null || text.isBlank()) {
            throw new UnsupportedOperationException("测试内置缓存：待执行的 Lua 脚本为空");
        }
        String normalized = text.toLowerCase(java.util.Locale.ROOT).replaceAll("\\s+", " ");
        String key = keys == null || keys.isEmpty() ? null : String.valueOf(keys.iterator().next());
        if (normalized.contains("pexpire")) {
            long millis = args.length > 1 ? Long.parseLong(String.valueOf(args[1])) : 0L;
            boolean renewed = isSameOwner(store, key, args) && store.expire(key, Duration.ofMillis(millis));
            return renewed ? 1L : 0L;
        }
        if (normalized.contains("argv")) {
            boolean released = isSameOwner(store, key, args) && store.delete(key);
            return released ? 1L : 0L;
        }
        if (normalized.contains("del")) {
            return store.take(key);
        }
        throw new UnsupportedOperationException("测试内置缓存无法识别的 Lua 脚本: " + text);
    }

    private static boolean isSameOwner(InMemoryRedis store, String key, Object[] args) {
        if (args.length == 0 || key == null) {
            return false;
        }
        Object current = store.get(key);
        return current != null && String.valueOf(args[0]).equals(String.valueOf(current));
    }

    @SuppressWarnings("unchecked")
    private static Map<?, ?> mapOf(Object value) {
        return value instanceof Map<?, ?> map ? map : Map.of();
    }

    /** 参数里既可能是单个值、也可能是可变参数数组，统一摊平成字符串列表。 */
    private static List<String> stringList(Object[] args, int index) {
        List<String> result = new ArrayList<>();
        for (int i = index; i < args.length; i++) {
            Object value = args[i];
            if (value == null) {
                continue;
            }
            if (value instanceof Collection<?> collection) {
                collection.forEach(item -> result.add(String.valueOf(item)));
            } else if (value instanceof Object[] array) {
                for (Object item : array) {
                    if (item != null) {
                        result.add(String.valueOf(item));
                    }
                }
            } else {
                result.add(String.valueOf(value));
            }
        }
        return result;
    }

    /** 哈希 {@code scan} 的游标：把整桶快照当成一次即可迭代完的结果集。 */
    private static final class MapCursor implements Cursor<Map.Entry<Object, Object>> {

        private final Iterator<Map.Entry<Object, Object>> delegate;
        private boolean closed;

        MapCursor(Map<Object, Object> source) {
            this.delegate = source.entrySet().iterator();
        }

        @Override
        public CursorId getId() {
            return CursorId.of("0");
        }

        @Override
        public long getCursorId() {
            return 0L;
        }

        @Override
        public boolean isClosed() {
            return closed;
        }

        @Override
        public long getPosition() {
            return 0L;
        }

        @Override
        public boolean hasNext() {
            return delegate.hasNext();
        }

        @Override
        public Map.Entry<Object, Object> next() {
            return delegate.next();
        }

        @Override
        public void close() {
            closed = true;
        }
    }
}
