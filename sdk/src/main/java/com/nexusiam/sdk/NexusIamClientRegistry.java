package com.nexusiam.sdk;

import com.fasterxml.jackson.databind.ObjectMapper;

import java.net.http.HttpClient;
import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.time.Duration;
import java.util.Collections;
import java.util.HexFormat;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Set;
import java.util.TreeSet;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.locks.ReentrantLock;

/**
 * 可运行时增删改的多租户客户端注册表。
 *
 * <p>与 {@link NexusIamClients} 的区别：后者面向启动时确定的清单，构造后不可变，读取无锁；
 * 本类面向凭据存于配置表且管理端修改需立即生效的场景，支持
 * {@link #refresh}、{@link #remove} 与 {@link #reloadAll}。</p>
 *
 * <p><b>凭据未变更时不重建实例。</b>重建会丢弃已缓存的 access_token，下一次调用需重新换取令牌。
 * 管理端每次保存都调用 {@code refresh} 或将其用于定时轮询时，无条件重建会导致每次刷新都换取一次令牌。
 * 因此按指纹比对：地址、client_id、client_secret、scope 四者均未变更时复用原实例。</p>
 *
 * <p><b>指纹必须包含 client_secret。</b>{@link NexusIamSettings#equals} 不比较 secret，
 * 用其判等会遗漏仅轮换密钥的变更，而该变更是最常见的配置修改。</p>
 *
 * <p><b>注册表仅由配置加载方写入，{@link #of} 不创建实例。</b>开放 API 的路由键可能来自
 * 域名前缀或请求参数；若外部输入可触发实例创建，伪造 Host 头即可使注册表增长至 OOM。
 * 实例数量上限等于配置表行数。取不到时抛异常，不回落到默认租户。</p>
 *
 * <p>线程安全；连接池全表共享一份，{@link #close()} 仅关闭自建的连接池，调用方传入的连接池由调用方负责关闭。</p>
 */
public final class NexusIamClientRegistry implements AutoCloseable {

    /** 未注册时回显的 key 数量上限，用于限制异常消息长度。 */
    private static final int MAX_KEYS_IN_MESSAGE = 20;

    private final Map<String, Entry> entries = new ConcurrentHashMap<>();
    private final ReentrantLock reloadLock = new ReentrantLock();
    private final AtomicBoolean closed = new AtomicBoolean();

    private final HttpClient httpClient;
    private final ObjectMapper mapper;
    private final boolean ownsHttpClient;

    private NexusIamClientRegistry(Builder builder) {
        this.ownsHttpClient = builder.httpClient == null;
        this.mapper = builder.mapper;
        this.httpClient = builder.httpClient != null
                ? builder.httpClient
                : NexusIamClient.defaultHttpClient(builder.resolvedConnectTimeout());
        builder.settings.forEach((name, settings) ->
                entries.put(name, new Entry(newClient(settings), fingerprint(settings))));
    }

    public static Builder builder() {
        return new Builder();
    }

    /**
     * 取某个租户的客户端。
     *
     * <p>只读不创建：本方法不查询配置表，也不因 key 不存在而创建实例。key 来自域名前缀或请求参数时，
     * 该约束是内存安全的前提。</p>
     *
     * @throws IllegalArgumentException key 未注册（消息列出已注册的 key，超长清单截断）
     * @throws IllegalStateException    注册表已关闭
     */
    public NexusIamClient of(String key) {
        return entryOf(key).client();
    }

    /** 该 key 当前是否可用。 */
    public boolean contains(String key) {
        ensureOpen();
        String name = key == null ? null : key.trim();
        return name != null && entries.containsKey(name);
    }

    /** 当前已注册的 key 快照，按字典序排列，便于比对与日志记录。关闭后仍可调用。 */
    public Set<String> keys() {
        return new TreeSet<>(entries.keySet());
    }

    /**
     * 新增或更新一套凭据。
     *
     * <p>指纹未变更时复用原实例，已缓存的令牌不受影响；变更时重建实例，旧实例由 GC 回收。
     * 旧实例使用共享连接池，不应调用 close。</p>
     *
     * <p>重建过程抛异常时映射保持原样，错误配置不会移除正在服务的凭据。</p>
     *
     * @return true 表示已重建实例，false 表示配置未变更、沿用原实例
     * @throws IllegalArgumentException key 为空白
     * @throws IllegalStateException    注册表已关闭
     */
    public boolean refresh(String key, NexusIamSettings settings) {
        ensureOpen();
        return doRefresh(requireKey(key), settings);
    }

    /**
     * 删除一个租户。
     *
     * <p>本方法仅丢弃本机实例。access_token 是自包含 JWT，由服务端本地验签，已签发的令牌在 TTL 内仍然有效。
     * 立即失效需在平台侧停用应用，SDK 无法实现。</p>
     *
     * @return true 表示删除了一个已注册的 key
     */
    public boolean remove(String key) {
        ensureOpen();
        return entries.remove(requireKey(key)) != null;
    }

    /**
     * 与完整清单对账，一次完成新增、更新与删除。适用于管理端保存整张配置表之后调用。
     *
     * <p>清单中存在的 key 会被刷新（配置未变更则保留原实例），清单中不存在的会被删除。
     * 调用方必须给出<b>全量</b>清单而非增量，缺失一行即删除对应租户。</p>
     *
     * <p>整个对账过程持有同一把锁，多线程并发调用不会交错。中途某个租户重建抛异常时，
     * 已处理的变更保留并向上抛出该异常。本方法幂等，重试即可收敛。</p>
     *
     * @return 本次实际发生的变更，可直接用于日志记录
     */
    public Changes reloadAll(Map<String, NexusIamSettings> desired) {
        ensureOpen();
        Objects.requireNonNull(desired, "清单不能为空");
        Map<String, NexusIamSettings> normalized = normalize(desired);

        reloadLock.lock();
        try {
            Set<String> added = new LinkedHashSet<>();
            Set<String> updated = new LinkedHashSet<>();
            Set<String> removed = new LinkedHashSet<>();

            normalized.forEach((name, settings) -> {
                boolean existed = entries.containsKey(name);
                if (doRefresh(name, settings)) {
                    (existed ? updated : added).add(name);
                }
            });
            for (String name : List.copyOf(entries.keySet())) {
                if (!normalized.containsKey(name) && entries.remove(name) != null) {
                    removed.add(name);
                }
            }
            return new Changes(added, updated, removed);
        } finally {
            reloadLock.unlock();
        }
    }

    @Override
    public void close() {
        if (!closed.compareAndSet(false, true)) {
            return;
        }
        if (ownsHttpClient) {
            // 各 client 使用共享连接池，其 close() 不关闭该池，此处统一关闭一次
            httpClient.close();
        }
    }

    @Override
    public String toString() {
        // 仅回显 key：凭据位于 settings，其 toString 已脱敏
        return "NexusIamClientRegistry{keys=" + knownKeys() + '}';
    }

    // ============================== 内部实现 ==============================

    private Entry entryOf(String key) {
        ensureOpen();
        String name = key == null ? null : key.trim();
        Entry entry = name == null ? null : entries.get(name);
        if (entry == null) {
            throw new IllegalArgumentException("未注册的租户: " + key + "，已注册: " + knownKeys());
        }
        return entry;
    }

    private boolean doRefresh(String name, NexusIamSettings settings) {
        Objects.requireNonNull(settings, "settings 不能为空");
        String fingerprint = fingerprint(settings);
        AtomicBoolean rebuilt = new AtomicBoolean();
        entries.compute(name, (key, existing) -> {
            if (existing != null && existing.fingerprint().equals(fingerprint)) {
                return existing;
            }
            rebuilt.set(true);
            return new Entry(newClient(settings), fingerprint);
        });
        return rebuilt.get();
    }

    private NexusIamClient newClient(NexusIamSettings settings) {
        NexusIamClient.Builder builder = NexusIamClient.builder(settings).httpClient(httpClient);
        if (mapper != null) {
            builder.objectMapper(mapper);
        }
        return builder.build();
    }

    private void ensureOpen() {
        if (closed.get()) {
            throw new IllegalStateException("注册表已关闭");
        }
    }

    private String knownKeys() {
        Set<String> keys = keys();
        if (keys.size() <= MAX_KEYS_IN_MESSAGE) {
            return keys.toString();
        }
        return keys.stream().limit(MAX_KEYS_IN_MESSAGE).toList()
                + " ...（共 " + keys.size() + " 个）";
    }

    private static Map<String, NexusIamSettings> normalize(Map<String, NexusIamSettings> desired) {
        Map<String, NexusIamSettings> normalized = new LinkedHashMap<>();
        desired.forEach((key, settings) -> {
            String name = requireKey(key);
            NexusIamSettings value = Objects.requireNonNull(settings, "settings 不能为空: " + name);
            if (normalized.putIfAbsent(name, value) != null) {
                throw new IllegalArgumentException("重复的租户 key: " + name);
            }
        });
        return normalized;
    }

    private static String requireKey(String key) {
        if (key == null || key.isBlank()) {
            throw new IllegalArgumentException("租户 key 不能为空");
        }
        return key.trim();
    }

    /**
     * 凭据指纹。
     *
     * <p>不使用 {@link NexusIamSettings#equals}，因为它不比较 secret；也不使用其
     * {@code toString}，其中 secret 已脱敏，变更前后输出相同。</p>
     */
    private static String fingerprint(NexusIamSettings settings) {
        MessageDigest digest;
        try {
            digest = MessageDigest.getInstance("SHA-256");
        } catch (NoSuchAlgorithmException e) {
            throw new IllegalStateException("当前 JVM 不支持 SHA-256", e);
        }
        feed(digest, settings.baseUrl());
        feed(digest, settings.clientId());
        feed(digest, settings.clientSecret());
        feed(digest, settings.scope());
        return HexFormat.of().formatHex(digest.digest());
    }

    /** 带长度前缀，避免「ab」+「c」与「a」+「bc」拼接出相同字符串。 */
    private static void feed(MessageDigest digest, String value) {
        byte[] bytes = value.getBytes(StandardCharsets.UTF_8);
        digest.update(ByteBuffer.allocate(Integer.BYTES).putInt(bytes.length).array());
        digest.update(bytes);
    }

    private record Entry(NexusIamClient client, String fingerprint) {
    }

    /** 一次对账的结果。集合不可变，可直接用于日志记录。 */
    public record Changes(Set<String> added, Set<String> updated, Set<String> removed) {

        public Changes {
            // 使用 LinkedHashSet 而非 Set.copyOf：后者不保证迭代顺序，日志中的顺序不稳定
            added = Collections.unmodifiableSet(new LinkedHashSet<>(added));
            updated = Collections.unmodifiableSet(new LinkedHashSet<>(updated));
            removed = Collections.unmodifiableSet(new LinkedHashSet<>(removed));
        }

        public boolean isEmpty() {
            return added.isEmpty() && updated.isEmpty() && removed.isEmpty();
        }

        @Override
        public String toString() {
            return "Changes{+" + added + ", ~" + updated + ", -" + removed + '}';
        }
    }

    public static final class Builder {

        private final Map<String, NexusIamSettings> settings = new LinkedHashMap<>();
        private HttpClient httpClient;
        private ObjectMapper mapper;
        private Duration connectTimeout;

        private Builder() {
        }

        /** 预置一套凭据。运行时的增删改使用 {@link #refresh} / {@link #remove} / {@link #reloadAll}。 */
        public Builder settings(String key, NexusIamSettings settings) {
            String name = requireKey(key);
            if (this.settings.containsKey(name)) {
                throw new IllegalArgumentException("重复注册的租户 key: " + name);
            }
            this.settings.put(name, Objects.requireNonNull(settings, "settings 不能为空"));
            return this;
        }

        /** 复用调用方已有的连接池。此时 {@link NexusIamClientRegistry#close()} 不关闭该连接池。 */
        public Builder httpClient(HttpClient httpClient) {
            this.httpClient = httpClient;
            return this;
        }

        /** 以调用方的 ObjectMapper 为模板，每个 client 各复制一份，不修改原实例。 */
        public Builder objectMapper(ObjectMapper mapper) {
            this.mapper = mapper;
            return this;
        }

        /**
         * 共享连接池的建连超时。
         *
         * <p>未设置时取第一套预置凭据的值；无任何预置凭据（启动时配置表为空，等待首次刷新）
         * 时使用 {@link NexusIamSettings#DEFAULT_CONNECT_TIMEOUT}。</p>
         */
        public Builder connectTimeout(Duration connectTimeout) {
            this.connectTimeout = connectTimeout;
            return this;
        }

        public NexusIamClientRegistry build() {
            return new NexusIamClientRegistry(this);
        }

        private Duration resolvedConnectTimeout() {
            if (connectTimeout != null) {
                return connectTimeout;
            }
            return settings.values().stream()
                    .findFirst()
                    .map(NexusIamSettings::connectTimeout)
                    .orElse(NexusIamSettings.DEFAULT_CONNECT_TIMEOUT);
        }
    }
}
