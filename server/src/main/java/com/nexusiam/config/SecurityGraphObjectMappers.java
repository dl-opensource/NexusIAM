package com.nexusiam.config;

import com.fasterxml.jackson.databind.ObjectMapper;
import org.springframework.security.jackson2.SecurityJackson2Modules;
import org.springframework.security.oauth2.server.authorization.jackson2.OAuth2AuthorizationServerJackson2Module;

/**
 * 持久化认证主体的 ObjectMapper 工厂。
 *
 * <p>两处会持久化并读回 SecurityContext / 认证主体，各自持有独立的 ObjectMapper：</p>
 * <ul>
 *   <li>Redis 中的 HTTP 会话（Spring Session）；</li>
 *   <li>oauth2_authorization 表的 attributes 列（Spring Authorization Server 存
 *       {@code java.security.Principal}）。</li>
 * </ul>
 *
 * <p>两者都启用了 Spring Security 的 Jackson 类型白名单，{@link UserPrincipalMixin} 必须各自
 * 注册一次。遗漏任一处表现为登录成功、下一个请求返回 500，且仅在该路径被调用时暴露。
 * 因此集中在此处注册。</p>
 */
public final class SecurityGraphObjectMappers {

    private SecurityGraphObjectMappers() {
    }

    /**
     * 会话序列化用：必须开启默认类型信息，否则存入 Redis 的多态对象（SecurityContextImpl、
     * UsernamePasswordAuthenticationToken 等）读回时退化为 LinkedHashMap。
     */
    public static ObjectMapper withDefaultTyping() {
        ObjectMapper mapper = withSecurityModules();
        SecurityJackson2Modules.enableDefaultTyping(mapper);
        return mapper;
    }

    /**
     * 授权记录序列化用：与 {@code JdbcOAuth2AuthorizationService} 内置 mapper 的配置保持一致，
     * 额外注册主体 MixIn。改变类型信息策略会使既有 oauth2_authorization 记录无法读回。
     *
     * <p>{@code OAuth2AuthorizationServerJackson2Module.setupModule} 自身会调用
     * {@code SecurityJackson2Modules.enableDefaultTyping}，因此此处同样是带白名单的多态类型，
     * 并非仅注册模块。</p>
     */
    public static ObjectMapper authorizationServerCompatible() {
        return withSecurityModules();
    }

    private static ObjectMapper withSecurityModules() {
        ClassLoader classLoader = SecurityGraphObjectMappers.class.getClassLoader();
        ObjectMapper mapper = new ObjectMapper();
        mapper.registerModules(SecurityJackson2Modules.getModules(classLoader));
        mapper.registerModule(new OAuth2AuthorizationServerJackson2Module());
        mapper.addMixIn(com.nexusiam.identity.principal.UserPrincipal.class, UserPrincipalMixin.class);
        mapper.addMixIn(Long.class, AllowlistedValueMixin.class);
        return mapper;
    }

    /**
     * 让 {@code java.lang.Long} 通过 Spring Security 的 Jackson 类型白名单。
     *
     * <p>授权服务器将签发时的 claims 原样存入 oauth2_authorization 的
     * {@code oidc_id_token_metadata} / {@code access_token_metadata} 列，而本项目在令牌中包含
     * {@code tenant_id} 与 {@code org_ids}。二者声明类型为 Object，Long 不属于 Jackson 的
     * 自然类型（String/Integer/Double/Boolean），因此被写为 {@code ["java.lang.Long",1]}；
     * 白名单中没有 Long，/userinfo 读回授权记录时抛异常并返回 400。</p>
     *
     * <p>注册不含任何注解的 MixIn 是 Spring Security 提供的放行方式
     * （{@code AllowlistTypeIdResolver} 先查 {@code findMixInClassFor}），对序列化行为无影响。</p>
     */
    abstract static class AllowlistedValueMixin {
    }
}
