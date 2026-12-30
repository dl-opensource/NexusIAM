package com.nexusiam.sdk;

import com.fasterxml.jackson.databind.ObjectMapper;
import com.nexusiam.sdk.api.AccessApi;
import com.nexusiam.sdk.api.AppsApi;
import com.nexusiam.sdk.api.DirectoryApi;
import com.nexusiam.sdk.api.GroupsApi;
import com.nexusiam.sdk.api.OrgsApi;
import com.nexusiam.sdk.api.PermissionsApi;
import com.nexusiam.sdk.api.RolesApi;
import com.nexusiam.sdk.api.TenantsApi;
import com.nexusiam.sdk.api.UsersApi;
import com.nexusiam.sdk.auth.ClientCredentialsTokenProvider;
import com.nexusiam.sdk.auth.TokenProvider;
import com.nexusiam.sdk.http.HttpTransport;

import java.net.http.HttpClient;
import java.time.Duration;
import java.util.Map;
import java.util.Objects;

/**
 * 出厂 API 的调用入口。
 *
 * <p>一个实例对应一套凭据、一份连接池与一张缓存令牌。实例线程安全，应在应用内单例复用；
 * 每次调用新建实例会使每个请求都重新换取令牌，增加 N 次换令牌往返。</p>
 *
 * <pre>{@code
 * NexusIamClient client = NexusIamClient.of("https://nxi.example.com", clientId, clientSecret);
 *
 * var page = client.users().list(new UserQuery().setKeyword("zhang"));
 * var user = client.users().get(page.records().get(0).id());
 * }</pre>
 */
public final class NexusIamClient implements AutoCloseable {

    private final NexusIamSettings settings;
    private final HttpClient httpClient;
    private final boolean ownsHttpClient;
    private final HttpTransport transport;

    private final AccessApi access;
    private final UsersApi users;
    private final OrgsApi orgs;
    private final GroupsApi groups;
    private final RolesApi roles;
    private final PermissionsApi permissions;
    private final TenantsApi tenants;
    private final AppsApi apps;
    private final DirectoryApi directory;

    private NexusIamClient(Builder builder) {
        this.settings = Objects.requireNonNull(builder.settings, "settings 不能为空");
        this.ownsHttpClient = builder.httpClient == null;
        this.httpClient = builder.httpClient != null ? builder.httpClient : defaultHttpClient(settings);
        ObjectMapper mapper = Mappers.create(builder.mapper);
        TokenProvider tokenProvider = builder.tokenProvider != null
                ? builder.tokenProvider
                : new ClientCredentialsTokenProvider(settings, httpClient, mapper);
        this.transport = new HttpTransport(settings, httpClient, mapper, tokenProvider);

        this.access = new AccessApi(transport);
        this.users = new UsersApi(transport);
        this.orgs = new OrgsApi(transport);
        this.groups = new GroupsApi(transport);
        this.roles = new RolesApi(transport);
        this.permissions = new PermissionsApi(transport);
        this.tenants = new TenantsApi(transport);
        this.apps = new AppsApi(transport);
        this.directory = new DirectoryApi(transport);
    }

    /** 常用构造形式：指定地址、client_id、client_secret，其余取默认值（scope=openid）。 */
    public static NexusIamClient of(String baseUrl, String clientId, String clientSecret) {
        return builder(NexusIamSettings.builder()
                .baseUrl(baseUrl)
                .clientId(clientId)
                .clientSecret(clientSecret)
                .build()).build();
    }

    public static Builder builder(NexusIamSettings settings) {
        return new Builder(settings);
    }

    // ============================== 资源门面 ==============================

    /** 接入与自检。 */
    public AccessApi access() {
        return access;
    }

    public UsersApi users() {
        return users;
    }

    public OrgsApi orgs() {
        return orgs;
    }

    public GroupsApi groups() {
        return groups;
    }

    public RolesApi roles() {
        return roles;
    }

    public PermissionsApi permissions() {
        return permissions;
    }

    public TenantsApi tenants() {
        return tenants;
    }

    public AppsApi apps() {
        return apps;
    }

    /**
     * 目录同步：跨租户全量导出。准入条件为二者之一：应用属于平台租户（{@code tenant_id = 0}），
     * 或由平台管理员按数据集授予 {@code directory:<数据集>:read}（通配 {@code *} 不含这些码）。
     * 每个数据集一个权限码，仅同步用户与两张关系表时无需取得权限树的权限码。
     *
     * <p>该门面用于单个 client 同步全部租户，是本 SDK 中唯一不以调用方租户为边界的资源门面。
     * 两条准入条件均不满足时返回 {@code TENANT_FORBIDDEN}。</p>
     */
    public DirectoryApi directory() {
        return directory;
    }

    public NexusIamSettings settings() {
        return settings;
    }

    /**
     * 按路径直接调用的通用入口。
     *
     * <p>适用场景：控制台登记的自定义接口 {@code /custom/{code}}，以及平台已新增但 SDK 尚未覆盖的出厂接口。
     * 路径不带 {@code /open/v1} 前缀。</p>
     *
     * <pre>{@code
     * var result = client.invoke("GET", "custom/order-summary", Map.of("id", 42), null, MyDto.class);
     * }</pre>
     */
    public <T> T invoke(String method, String path, Map<String, Object> query, Object body, Class<T> type) {
        return transport.call(method.toUpperCase(java.util.Locale.ROOT), path, query, body, type);
    }

    @Override
    public void close() {
        if (ownsHttpClient) {
            // 仅关闭自建的连接池：外部传入的连接池可能由全应用共享
            httpClient.close();
        }
    }

    @Override
    public String toString() {
        return "NexusIamClient{" + settings + '}';
    }

    // ============================== 基础设施构造 ==============================

    private static HttpClient defaultHttpClient(NexusIamSettings settings) {
        return defaultHttpClient(settings.connectTimeout());
    }

    /**
     * 创建默认连接池。{@link NexusIamClients} 在多个客户端共用一份连接池时使用该重载。
     *
     * <p>不跟随重定向：换令牌端点在非 issuer 主机上返回 302，跟随重定向会把 Basic 凭据转发到重定向目标。
     * baseUrl 应配置为 issuer 主机。</p>
     */
    static HttpClient defaultHttpClient(Duration connectTimeout) {
        return HttpClient.newBuilder()
                .connectTimeout(connectTimeout)
                .followRedirects(HttpClient.Redirect.NEVER)
                .build();
    }

    /** 构造器。可选组件全部留空时使用默认实现。 */
    public static final class Builder {

        private final NexusIamSettings settings;
        private HttpClient httpClient;
        private ObjectMapper mapper;
        private TokenProvider tokenProvider;

        private Builder(NexusIamSettings settings) {
            this.settings = settings;
        }

        /** 复用调用方已有的连接池。此时 {@link NexusIamClient#close()} 不关闭该连接池。 */
        public Builder httpClient(HttpClient httpClient) {
            this.httpClient = httpClient;
            return this;
        }

        /** 以调用方的 ObjectMapper 为模板。SDK 复制副本，不修改原实例。 */
        public Builder objectMapper(ObjectMapper mapper) {
            this.mapper = mapper;
            return this;
        }

        /** 替换令牌来源。调用方已持有令牌时实现 {@link TokenProvider} 并注入。 */
        public Builder tokenProvider(TokenProvider tokenProvider) {
            this.tokenProvider = tokenProvider;
            return this;
        }

        public NexusIamClient build() {
            return new NexusIamClient(this);
        }
    }
}
