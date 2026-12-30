package com.nexusiam.sdk.autoconfigure;

import com.fasterxml.jackson.databind.ObjectMapper;
import com.nexusiam.sdk.NexusIamClient;
import com.nexusiam.sdk.NexusIamSettings;
import com.nexusiam.sdk.auth.TokenProvider;
import org.springframework.beans.factory.ObjectProvider;
import org.springframework.boot.autoconfigure.AutoConfiguration;
import org.springframework.boot.autoconfigure.condition.ConditionalOnClass;
import org.springframework.boot.autoconfigure.condition.ConditionalOnMissingBean;
import org.springframework.boot.autoconfigure.condition.ConditionalOnProperty;
import org.springframework.boot.context.properties.EnableConfigurationProperties;
import org.springframework.context.annotation.Bean;

import java.net.http.HttpClient;

/**
 * 引入依赖并配置 {@code nexusiam.openapi.*} 后即可获得可注入的 {@link NexusIamClient}。
 *
 * <p>启用条件为已配置 {@code nexusiam.openapi.base-url}，而非无条件注册：SDK 可能作为传递依赖引入，
 * 此时应用不应因缺少这三个配置项而启动失败。</p>
 */
@AutoConfiguration
@ConditionalOnClass(NexusIamClient.class)
@ConditionalOnProperty(prefix = "nexusiam.openapi", name = "base-url")
@EnableConfigurationProperties(NexusIamProperties.class)
public class NexusIamAutoConfiguration {

    /**
     * 三个可选组件均从容器获取：存在则复用，不存在则使用 SDK 默认实现。
     *
     * <p>复用 {@link ObjectMapper} 使日期格式与应用其余部分一致；
     * 复用 {@link HttpClient} 以共用连接池，避免每个 SDK 实例各自建立连接。</p>
     */
    @Bean
    @ConditionalOnMissingBean
    public NexusIamClient nexusIamClient(NexusIamProperties properties,
                                         ObjectProvider<HttpClient> httpClient,
                                         ObjectProvider<ObjectMapper> objectMapper,
                                         ObjectProvider<TokenProvider> tokenProvider) {
        NexusIamSettings settings = properties.toSettings();
        NexusIamClient.Builder builder = NexusIamClient.builder(settings);

        HttpClient client = httpClient.getIfAvailable();
        if (client != null) {
            builder.httpClient(client);
        }
        ObjectMapper mapper = objectMapper.getIfAvailable();
        if (mapper != null) {
            builder.objectMapper(mapper);
        }
        TokenProvider tokens = tokenProvider.getIfAvailable();
        if (tokens != null) {
            builder.tokenProvider(tokens);
        }
        return builder.build();
    }
}
