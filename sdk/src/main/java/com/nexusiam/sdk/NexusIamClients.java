package com.nexusiam.sdk;

import com.fasterxml.jackson.databind.ObjectMapper;

import java.net.http.HttpClient;
import java.time.Duration;
import java.util.ArrayList;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Set;

/**
 * 多套凭据（多个租户）的客户端容器：建一份连接池，按 key 取 client。
 *
 * <p>一个 {@link NexusIamClient} 对应一个应用，应用决定租户，同时对接 N 个租户需持有 N 个实例。
 * 容器统一管理多个实例：共用一份连接池、统一关闭、对 key 做非空与不重复校验，
 * 避免两个租户配置为同一套凭据。</p>
 *
 * <p><b>key 是调用方的路由标签，SDK 不将其发送给服务端。</b>租户始终由令牌反查得出；
 * 以租户码作为 key 便于 {@code of("hzy")} 与业务代码对应。</p>
 *
 * <pre>{@code
 * NexusIamClients clients = NexusIamClients.builder()
 *         .settings("hzy", "https://nxi.example.com", hzyId, hzySecret)
 *         .settings("nxi", "https://nxi.example.com", nxiId, nxiSecret)
 *         .build();
 *
 * var page = clients.of("hzy").users().list(new UserQuery());
 * }</pre>
 *
 * <p>令牌缓存为实例级：{@code of("hzy")} 与 {@code of("nxi")} 各持一张令牌，互不覆盖。
 * 容器仅共享连接池，不共享凭据或令牌。</p>
 *
 * <p>线程安全，应单例持有；{@link #close()} 仅关闭容器自建的连接池，
 * 调用方传入的连接池由调用方负责关闭。</p>
 */
public final class NexusIamClients implements AutoCloseable {

    private final Map<String, NexusIamClient> clients;
    private final HttpClient httpClient;
    private final boolean ownsHttpClient;

    private NexusIamClients(Builder builder) {
        this.ownsHttpClient = builder.httpClient == null;
        this.httpClient = builder.httpClient != null
                ? builder.httpClient
                : NexusIamClient.defaultHttpClient(builder.resolvedConnectTimeout());

        Map<String, NexusIamClient> built = new LinkedHashMap<>();
        builder.settings.forEach((key, settings) -> {
            NexusIamClient.Builder clientBuilder = NexusIamClient.builder(settings).httpClient(httpClient);
            if (builder.mapper != null) {
                clientBuilder.objectMapper(builder.mapper);
            }
            built.put(key, clientBuilder.build());
        });
        this.clients = Collections.unmodifiableMap(built);
    }

    public static Builder builder() {
        return new Builder();
    }

    /**
     * 取某个租户的客户端。
     *
     * @throws IllegalArgumentException key 未注册（消息列出已注册的 key）
     */
    public NexusIamClient of(String key) {
        NexusIamClient client = clients.get(key);
        if (client == null) {
            throw new IllegalArgumentException(
                    "未注册的租户: " + key + "，已注册: " + clients.keySet());
        }
        return client;
    }

    /** 已注册的 key，按注册顺序。 */
    public Set<String> keys() {
        return clients.keySet();
    }

    /** 只读视图，便于遍历或交由框架注入。 */
    public Map<String, NexusIamClient> asMap() {
        return clients;
    }

    /**
     * 启动自检：逐个调 {@code /me}，要求服务端返回的租户码与注册 key 一致。
     *
     * <p>该校验针对难以定位的配置错误：两套凭据的 secret 相同、指向同一个应用。
     * 此类错误在调用期不报错，表现为查询 hzy 的数据返回 nxi 的记录。</p>
     *
     * <p>要求以租户码作为 key。key 采用其他语义（如按业务线命名）时不应调用本方法，
     * 改用 {@code asMap()} 自行比对 {@code me().tenantCode()}。</p>
     *
     * @return this，支持 {@code builder().build().verifyTenantCodes()} 链式调用
     * @throws IllegalStateException 存在租户码与凭据不符（消息列出全部不符项）
     */
    public NexusIamClients verifyTenantCodes() {
        List<String> mismatches = new ArrayList<>();
        clients.forEach((key, client) -> {
            String actual = client.access().me().tenantCode();
            if (!key.equals(actual)) {
                mismatches.add(key + " -> " + actual);
            }
        });
        if (!mismatches.isEmpty()) {
            throw new IllegalStateException(
                    "凭据与租户码不一致（key -> 令牌实际所在租户）: " + mismatches);
        }
        return this;
    }

    @Override
    public void close() {
        if (ownsHttpClient) {
            // 各 client 使用外部连接池，其 close() 不关闭该池，此处统一关闭一次
            httpClient.close();
        }
    }

    @Override
    public String toString() {
        // 仅回显 key：凭据位于 settings，其 toString 已脱敏
        return "NexusIamClients{keys=" + clients.keySet() + '}';
    }

    public static final class Builder {

        private final Map<String, NexusIamSettings> settings = new LinkedHashMap<>();
        private HttpClient httpClient;
        private ObjectMapper mapper;
        private Duration connectTimeout;

        private Builder() {
        }

        /** 注册一套凭据。key 建议使用该应用所属的租户码，便于 {@link #verifyTenantCodes()} 自检。 */
        public Builder settings(String key, NexusIamSettings settings) {
            String name = requireKey(key);
            if (this.settings.containsKey(name)) {
                throw new IllegalArgumentException("重复注册的租户 key: " + name);
            }
            this.settings.put(name, Objects.requireNonNull(settings, "settings 不能为空"));
            return this;
        }

        /** 简化形式：仅指定地址与凭据，其余取默认值（scope=openid）。 */
        public Builder settings(String key, String baseUrl, String clientId, String clientSecret) {
            return settings(key, NexusIamSettings.builder()
                    .baseUrl(baseUrl)
                    .clientId(clientId)
                    .clientSecret(clientSecret)
                    .build());
        }

        /** 复用调用方已有的连接池。此时 {@link NexusIamClients#close()} 不关闭该连接池。 */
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
         * 共用连接池的建连超时。
         *
         * <p>未设置时取第一个注册的 settings 的值。一个连接池只能有一个建连超时，
         * 各租户配置不同值时以此为准。</p>
         */
        public Builder connectTimeout(Duration connectTimeout) {
            this.connectTimeout = connectTimeout;
            return this;
        }

        public NexusIamClients build() {
            if (settings.isEmpty()) {
                throw new IllegalArgumentException("至少要注册一套凭据");
            }
            return new NexusIamClients(this);
        }

        private Duration resolvedConnectTimeout() {
            return connectTimeout != null
                    ? connectTimeout
                    : settings.values().iterator().next().connectTimeout();
        }

        private static String requireKey(String key) {
            if (key == null || key.isBlank()) {
                throw new IllegalArgumentException("租户 key 不能为空");
            }
            return key.trim();
        }
    }
}
