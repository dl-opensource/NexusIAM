package com.nexusiam.config;

import com.fasterxml.jackson.databind.ObjectMapper;
import com.nexusiam.identity.principal.UserPrincipal;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.data.redis.serializer.GenericJackson2JsonRedisSerializer;
import org.springframework.data.redis.serializer.RedisSerializer;
import org.springframework.security.jackson2.SecurityJackson2Modules;
import org.springframework.security.oauth2.server.authorization.jackson2.OAuth2AuthorizationServerJackson2Module;

/**
 * Spring Session 的 Redis 序列化配置。
 *
 * <p>Boot 默认为会话序列化器启用 Spring Security 的 Jackson 类型白名单：仅白名单内的类
 * 与显式注册过 MixIn 的类允许反序列化。本项目的认证主体 {@link UserPrincipal} 不在其中，
 * 表现为登录正常，但任何需要重新读取 SecurityContext 的请求（例如 /oauth2/authorize）
 * 返回 500，报 "UserPrincipal is not in the allowlist"。</p>
 *
 * <p>此处显式提供同名 Bean 使 Boot 的默认配置退让。白名单本身保留：它是 Redis 被写入恶意多态类型时的
 * 反序列化防线，不得替换为 LaissezFaire。</p>
 */
@Configuration
public class SessionRedisConfig {

    /** Bean 名固定，Spring Session 按此名解析会话序列化器。 */
    @Bean
    public RedisSerializer<Object> springSessionDefaultRedisSerializer() {
        ObjectMapper mapper = SecurityGraphObjectMappers.withDefaultTyping();
        return new GenericJackson2JsonRedisSerializer(mapper);
    }
}
