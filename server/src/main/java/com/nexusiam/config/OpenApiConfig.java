package com.nexusiam.config;

import io.swagger.v3.oas.models.Components;
import io.swagger.v3.oas.models.OpenAPI;
import io.swagger.v3.oas.models.info.Contact;
import io.swagger.v3.oas.models.info.Info;
import io.swagger.v3.oas.models.info.License;
import io.swagger.v3.oas.models.security.SecurityRequirement;
import io.swagger.v3.oas.models.security.SecurityScheme;
import io.swagger.v3.oas.models.servers.Server;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;

import java.util.List;

@Configuration
public class OpenApiConfig {

    @Bean
    public OpenAPI nexusIamOpenApi() {
        return new OpenAPI()
                .info(new Info()
                        .title("NexusIAM OpenAPI")
                        .version("1.0.0")
                        .description("""
                                NexusIAM 统一身份管理平台 API。

                                **认证方式**
                                - `bearerAuth`：登录后签发的 JWT，用于管理控制台与业务 API
                                - `apiKeyAuth`：非人类身份使用的 API Key，置于 `X-Api-Key` 请求头
                                - `tenantHeader`：多租户场景下显式指定租户编码（域名无法识别时使用）

                                **设计原则**：身份即 API —— 所有管理能力均有对应 REST 接口，控制台仅是 API 的消费者。
                                """)
                        .contact(new Contact().name("NexusIAM").url("https://github.com/nexusiam"))
                        .license(new License().name("Apache 2.0")))
                .servers(List.of(new Server().url("/").description("当前实例")))
                .components(new Components()
                        .addSecuritySchemes("bearerAuth", new SecurityScheme()
                                .type(SecurityScheme.Type.HTTP)
                                .scheme("bearer")
                                .bearerFormat("JWT"))
                        .addSecuritySchemes("apiKeyAuth", new SecurityScheme()
                                .type(SecurityScheme.Type.APIKEY)
                                .in(SecurityScheme.In.HEADER)
                                .name("X-Api-Key"))
                        .addSecuritySchemes("tenantHeader", new SecurityScheme()
                                .type(SecurityScheme.Type.APIKEY)
                                .in(SecurityScheme.In.HEADER)
                                .name("X-Tenant-Code")))
                .addSecurityItem(new SecurityRequirement().addList("bearerAuth"))
                .addSecurityItem(new SecurityRequirement().addList("apiKeyAuth"));
    }
}
