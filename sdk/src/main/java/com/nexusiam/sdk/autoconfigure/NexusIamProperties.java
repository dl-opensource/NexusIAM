package com.nexusiam.sdk.autoconfigure;

import com.nexusiam.sdk.NexusIamSettings;
import org.springframework.boot.context.properties.ConfigurationProperties;

import java.time.Duration;

/**
 * {@code nexusiam.openapi.*} 配置项。
 *
 * <p>仅映射配置，不做校验；校验在 {@link #toSettings()} 中由
 * {@link NexusIamSettings} 的构造器统一执行，错误消息只维护一处。</p>
 */
@ConfigurationProperties(prefix = "nexusiam.openapi")
public class NexusIamProperties {

    /** 平台根地址，如 {@code https://nxi.example.com}，不带 {@code /open/v1}。 */
    private String baseUrl;

    /** 控制台中登记的应用 client_id。 */
    private String clientId;

    /** 该应用的 client_secret。建议通过环境变量或密钥管理注入，不写入配置文件。 */
    private String clientSecret;

    /** 空格分隔的 scope，必须是该应用已登记的值。默认 {@code openid}。 */
    private String scope = NexusIamSettings.DEFAULT_SCOPE;

    private Duration connectTimeout = Duration.ofSeconds(5);

    private Duration readTimeout = Duration.ofSeconds(30);

    /** 令牌过期提前量。默认 60 秒。 */
    private Duration tokenRefreshSkew = Duration.ofSeconds(60);

    public NexusIamSettings toSettings() {
        return NexusIamSettings.builder()
                .baseUrl(baseUrl)
                .clientId(clientId)
                .clientSecret(clientSecret)
                .scope(scope)
                .connectTimeout(connectTimeout)
                .readTimeout(readTimeout)
                .tokenRefreshSkew(tokenRefreshSkew)
                .build();
    }

    public String getBaseUrl() {
        return baseUrl;
    }

    public void setBaseUrl(String baseUrl) {
        this.baseUrl = baseUrl;
    }

    public String getClientId() {
        return clientId;
    }

    public void setClientId(String clientId) {
        this.clientId = clientId;
    }

    public String getClientSecret() {
        return clientSecret;
    }

    public void setClientSecret(String clientSecret) {
        this.clientSecret = clientSecret;
    }

    public String getScope() {
        return scope;
    }

    public void setScope(String scope) {
        this.scope = scope;
    }

    public Duration getConnectTimeout() {
        return connectTimeout;
    }

    public void setConnectTimeout(Duration connectTimeout) {
        this.connectTimeout = connectTimeout;
    }

    public Duration getReadTimeout() {
        return readTimeout;
    }

    public void setReadTimeout(Duration readTimeout) {
        this.readTimeout = readTimeout;
    }

    public Duration getTokenRefreshSkew() {
        return tokenRefreshSkew;
    }

    public void setTokenRefreshSkew(Duration tokenRefreshSkew) {
        this.tokenRefreshSkew = tokenRefreshSkew;
    }

    @Override
    public String toString() {
        // 与 NexusIamSettings 一致：不在日志中回显 secret
        return "NexusIamProperties{baseUrl=" + baseUrl + ", clientId=" + clientId
                + ", scope=" + scope + '}';
    }
}
