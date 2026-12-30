package com.nexusiam.auth.security;

import com.nexusiam.crypto.PasswordHasher;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.security.crypto.password.PasswordEncoder;

/**
 * {@link PasswordEncoder} 的唯一 Bean 定义。
 *
 * <p><b>单独成类</b>：{@code AppService → OidcClientRegistrar → PasswordEncoder}，若该 Bean 由
 * {@link SecurityConfig} 提供，则创建 AppService 需先创建 SecurityConfig，而后者依赖
 * {@code TokenClaimService → AuthzQueryService → AppGrantService}，AppGrantService 回指 AppService
 * 即闭合 Bean 循环依赖，refresh 阶段启动失败（不装配上下文的单元测试发现不了）。
 * 把工具性质的 Bean 拆出安全链配置即断开这条边。</p>
 *
 * <p><b>只能有这一个</b> {@code PasswordEncoder}：SAS 的 {@code OAuth2ConfigurerUtils} 按类型取唯一
 * Bean，第二个会让授权服务器启动失败（{@code AppClientSecretEncoder} 因此不注册成 Bean）。</p>
 */
@Configuration(proxyBeanMethods = false)
public class PasswordEncoderConfig {

    @Bean
    public PasswordEncoder passwordEncoder(PasswordHasher passwordHasher) {
        return passwordHasher.springEncoder();
    }
}
