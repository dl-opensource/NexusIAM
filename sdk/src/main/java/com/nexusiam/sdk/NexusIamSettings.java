package com.nexusiam.sdk;

import java.time.Duration;
import java.util.Objects;

/**
 * SDK 的不可变配置。
 *
 * <p>所有字段在构造期校验，{@link #builder()} 立即抛出异常，避免延迟到首次调用时由服务端返回 401。
 * 后者会使排查指向应用授权，而实际原因是 baseUrl 配置错误。</p>
 *
 * <p>不提供租户配置项。租户由令牌反查得出：服务端用 access_token 中的 client_id 定位应用，
 * 再用应用的 tenant_id 确定租户，仅访问该租户的数据。调用方无法也不需要声明目标租户，
 * 这是数据隔离的前提。</p>
 *
 * <p>SDK 不发送 {@code X-Tenant-Code}：该头仅用于自检、不参与鉴权，取值错误会使每个请求返回 403。
 * 令牌所属租户通过 {@code access().me().tenantCode()} 获取。</p>
 */
public final class NexusIamSettings {

    /** 默认 scope。 */
    public static final String DEFAULT_SCOPE = "openid";

    /** 默认建连超时。{@link NexusIamClientRegistry} 在没有任何预置凭据时用它建共享连接池。 */
    public static final Duration DEFAULT_CONNECT_TIMEOUT = Duration.ofSeconds(5);

    private final String baseUrl;
    private final String clientId;
    private final String clientSecret;
    private final String scope;
    private final Duration connectTimeout;
    private final Duration readTimeout;
    private final Duration tokenRefreshSkew;
    private final String userAgent;

    private NexusIamSettings(Builder builder) {
        this.baseUrl = normalizeBaseUrl(builder.baseUrl);
        this.clientId = requireText(builder.clientId, "clientId");
        this.clientSecret = requireText(builder.clientSecret, "clientSecret");
        this.scope = normalizeScope(builder.scope);
        this.connectTimeout = positive(builder.connectTimeout, "connectTimeout");
        this.readTimeout = positive(builder.readTimeout, "readTimeout");
        this.tokenRefreshSkew = nonNegative(builder.tokenRefreshSkew, "tokenRefreshSkew");
        this.userAgent = builder.userAgent == null || builder.userAgent.isBlank()
                ? "nexusiam-openapi-sdk/1.0.0" : builder.userAgent.trim();
    }

    public static Builder builder() {
        return new Builder();
    }

    /**
     * 换令牌端点。路径为平台固定的 {@code /oauth2/token}，不依赖 issuer 发现文档。
     *
     * <p>不执行 {@code /.well-known/openid-configuration} 发现：该文档在非 issuer 主机上
     * 会被网关 302 重定向回 issuer 主机，跟随重定向会使一次换令牌产生三次往返。
     * 端点路径是平台固定常量，无需发现。</p>
     */
    public String tokenEndpoint() {
        return baseUrl + "/oauth2/token";
    }

    /** 开放 API 的统一前缀。 */
    public String openApiBase() {
        return baseUrl + "/open/v1";
    }

    public String baseUrl() {
        return baseUrl;
    }

    public String clientId() {
        return clientId;
    }

    public String clientSecret() {
        return clientSecret;
    }

    public String scope() {
        return scope;
    }

    public Duration connectTimeout() {
        return connectTimeout;
    }

    public Duration readTimeout() {
        return readTimeout;
    }

    /** 令牌过期提前量。默认 60 秒，覆盖一次跨机房往返与时钟漂移。 */
    public Duration tokenRefreshSkew() {
        return tokenRefreshSkew;
    }

    public String userAgent() {
        return userAgent;
    }

    @Override
    public String toString() {
        // 不回显 clientSecret：该文本会进入日志、异常消息与工单
        return "NexusIamSettings{baseUrl=" + baseUrl + ", clientId=" + clientId
                + ", scope=" + scope + '}';
    }

    private static String normalizeBaseUrl(String raw) {
        String value = requireText(raw, "baseUrl").replaceAll("/+$", "");
        if (!value.startsWith("http://") && !value.startsWith("https://")) {
            throw new IllegalArgumentException("baseUrl 必须以 http:// 或 https:// 开头: " + raw);
        }
        return value;
    }

    /**
     * scope 是令牌里 {@code scope} 声明的唯一来源。
     *
     * <p>服务端在 {@code client_credentials} 上仅取请求参数中的 scope，不回落到应用登记的默认值。
     * 不传 scope 时换取的令牌不含 scope 声明，随后每个开放 API 调用都会被判定为 id_token 并拒绝（2013）。
     * 因此此处提供非空默认值，不要求调用方显式传入。</p>
     */
    private static String normalizeScope(String raw) {
        if (raw == null || raw.isBlank()) {
            return DEFAULT_SCOPE;
        }
        return String.join(" ", raw.trim().split("\\s+"));
    }

    private static String requireText(String value, String field) {
        if (value == null || value.isBlank()) {
            throw new IllegalArgumentException(field + " 不能为空");
        }
        return value.trim();
    }

    private static Duration positive(Duration value, String field) {
        if (value == null || value.isZero() || value.isNegative()) {
            throw new IllegalArgumentException(field + " 必须是正数");
        }
        return value;
    }

    private static Duration nonNegative(Duration value, String field) {
        if (value == null || value.isNegative()) {
            throw new IllegalArgumentException(field + " 不能为负");
        }
        return value;
    }

    public static final class Builder {

        private String baseUrl;
        private String clientId;
        private String clientSecret;
        private String scope = DEFAULT_SCOPE;
        private Duration connectTimeout = DEFAULT_CONNECT_TIMEOUT;
        private Duration readTimeout = Duration.ofSeconds(30);
        private Duration tokenRefreshSkew = Duration.ofSeconds(60);
        private String userAgent;

        private Builder() {
        }

        /** 平台根地址，如 {@code https://nxi.example.com}，不带 {@code /open/v1}。 */
        public Builder baseUrl(String baseUrl) {
            this.baseUrl = baseUrl;
            return this;
        }

        public Builder clientId(String clientId) {
            this.clientId = clientId;
            return this;
        }

        public Builder clientSecret(String clientSecret) {
            this.clientSecret = clientSecret;
            return this;
        }

        /** 空格分隔的 scope 列表，默认 {@code openid}，必须全部是该应用已登记的值。 */
        public Builder scope(String scope) {
            this.scope = scope;
            return this;
        }

        public Builder connectTimeout(Duration connectTimeout) {
            this.connectTimeout = connectTimeout;
            return this;
        }

        public Builder readTimeout(Duration readTimeout) {
            this.readTimeout = readTimeout;
            return this;
        }

        public Builder tokenRefreshSkew(Duration tokenRefreshSkew) {
            this.tokenRefreshSkew = tokenRefreshSkew;
            return this;
        }

        public Builder userAgent(String userAgent) {
            this.userAgent = userAgent;
            return this;
        }

        public NexusIamSettings build() {
            return new NexusIamSettings(this);
        }
    }

    @Override
    public boolean equals(Object other) {
        if (this == other) {
            return true;
        }
        return other instanceof NexusIamSettings that
                && baseUrl.equals(that.baseUrl)
                && clientId.equals(that.clientId)
                && scope.equals(that.scope);
    }

    @Override
    public int hashCode() {
        return Objects.hash(baseUrl, clientId, scope);
    }
}
