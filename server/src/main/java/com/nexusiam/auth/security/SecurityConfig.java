package com.nexusiam.auth.security;

import com.fasterxml.jackson.databind.ObjectMapper;
import com.nexusiam.auth.oidc.*;
import com.nexusiam.brand.spi.BrandPort;
import com.nimbusds.jose.JWSAlgorithm;
import com.nimbusds.jose.jwk.JWKSet;
import com.nimbusds.jose.jwk.RSAKey;
import com.nimbusds.jose.jwk.source.ImmutableJWKSet;
import com.nimbusds.jose.jwk.source.JWKSource;
import com.nimbusds.jose.proc.SecurityContext;
import com.nexusiam.app.oidc.OidcClaimCatalog;
import com.nexusiam.app.support.AppClientSecretEncoder;
import com.nexusiam.auth.LoginOrchestrator;
import com.nexusiam.auth.spi.JwkSourceProvider;
import com.nexusiam.authz.support.AppAccessGuard;
import com.nexusiam.common.tenant.AppTenantDirectory;
import com.nexusiam.common.tenant.TenantFederationDirectory;
import com.nexusiam.common.tenant.TenantQuotaGuard;
import com.nexusiam.common.tenant.TenantResolver;
import com.nexusiam.common.util.CodecUtils;
import com.nexusiam.config.SecurityGraphObjectMappers;
import com.nexusiam.crypto.PasswordHasher;
import com.nexusiam.identity.principal.UserPrincipal;
import com.nexusiam.openapi.service.OpenApiTokenService;
import com.nexusiam.openapi.web.OpenApiAuthFilter;
import com.nexusiam.sync.scim.ScimSecurityErrorHandler;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.beans.factory.ObjectProvider;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.boot.web.servlet.FilterRegistrationBean;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.core.annotation.Order;
import org.springframework.http.HttpMethod;
import org.springframework.http.MediaType;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.security.config.annotation.method.configuration.EnableMethodSecurity;
import org.springframework.security.config.annotation.web.builders.HttpSecurity;
import org.springframework.security.config.annotation.web.configuration.EnableWebSecurity;
import org.springframework.security.config.annotation.web.configurers.AbstractHttpConfigurer;
import org.springframework.security.config.http.SessionCreationPolicy;
import org.springframework.security.core.Authentication;
import org.springframework.security.oauth2.core.oidc.OidcIdToken;
import org.springframework.security.oauth2.core.oidc.OidcUserInfo;
import org.springframework.security.oauth2.jwt.JwtClaimsSet;
import org.springframework.security.oauth2.server.authorization.OAuth2Authorization;
import org.springframework.security.oauth2.server.authorization.OAuth2AuthorizationService;
import org.springframework.security.oauth2.server.authorization.JdbcOAuth2AuthorizationConsentService;
import org.springframework.security.oauth2.server.authorization.OAuth2AuthorizationConsentService;
import org.springframework.security.oauth2.server.authorization.authentication.ClientSecretAuthenticationProvider;
import org.springframework.security.oauth2.server.authorization.authentication.OAuth2AuthorizationCodeRequestAuthenticationProvider;
import org.springframework.security.oauth2.server.authorization.client.JdbcRegisteredClientRepository;
import org.springframework.security.oauth2.server.authorization.client.RegisteredClient;
import org.springframework.security.oauth2.server.authorization.client.RegisteredClientRepository;
import org.springframework.security.oauth2.server.authorization.config.annotation.web.configuration.OAuth2AuthorizationServerConfiguration;
import org.springframework.security.oauth2.server.authorization.config.annotation.web.configurers.OAuth2AuthorizationServerConfigurer;
import org.springframework.security.oauth2.server.authorization.oidc.authentication.OidcUserInfoAuthenticationContext;
import org.springframework.security.oauth2.server.authorization.settings.AuthorizationServerSettings;
import org.springframework.security.oauth2.server.authorization.token.JwtEncodingContext;
import org.springframework.security.oauth2.server.authorization.token.OAuth2TokenCustomizer;
import org.springframework.security.oauth2.server.authorization.JdbcOAuth2AuthorizationService;
import org.springframework.security.web.SecurityFilterChain;

import org.springframework.security.web.access.intercept.AuthorizationFilter;
import org.springframework.security.web.authentication.UsernamePasswordAuthenticationFilter;
import org.springframework.security.web.context.SecurityContextHolderFilter;
import org.springframework.security.web.csrf.CookieCsrfTokenRepository;
import org.springframework.security.web.csrf.CsrfToken;
import org.springframework.security.web.csrf.CsrfTokenRequestAttributeHandler;
import org.springframework.security.web.util.matcher.AntPathRequestMatcher;
import org.springframework.security.web.util.matcher.MediaTypeRequestMatcher;
import org.springframework.security.web.util.matcher.OrRequestMatcher;
import org.springframework.session.web.http.HttpSessionIdResolver;
import org.springframework.web.cors.CorsConfigurationSource;
import org.springframework.web.filter.OncePerRequestFilter;
import org.thymeleaf.TemplateEngine;

import jakarta.annotation.PostConstruct;

import java.net.URI;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.interfaces.RSAPrivateKey;
import java.security.interfaces.RSAPublicKey;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;

/**
 * 安全装配。三条过滤链：
 * ① 授权服务器协议链（/oauth2/**、OIDC 发现与 userinfo）；
 * ② 无状态机器链（SCIM、Forward Auth）；
 * ③ 主链（会话 + 机器凭证双通道，覆盖全部管理 API 与门户）。
 */
@Slf4j
@Configuration
@EnableWebSecurity
@EnableMethodSecurity(prePostEnabled = true)
@RequiredArgsConstructor
public class SecurityConfig {

    /** 匿名可访问路径。协议端点自带签名/票据校验，因此同样放行。 */
    public static final String[] PUBLIC_PATHS = {
            "/api/v1/auth/login",
            "/api/v1/auth/logout",
            "/api/v1/auth/ping",
            "/api/v1/auth/login-options",
            "/api/v1/auth/mfa/**",
            "/api/v1/auth/magic-link/**",
            "/api/v1/auth/passkey/**",
            // 验证码首因子登录：otp-login 是「申请验证码」的 POST，otp-login/verify 是「核销并登录」。
            // 与下面的 register 同理分两条，/** 不覆盖没有子段的父路径本身。
            "/api/v1/auth/otp-login",
            "/api/v1/auth/otp-login/**",
            "/api/v1/auth/password/forgot",
            // 强制改密/口令过期时登录返回的是 passwordChangeToken 而不是会话，
            // 提交新口令的这一刻用户仍是匿名的，因此必须匿名可达。
            // 已登录的自助改密走同一端点，那条分支仍然校验旧口令，放行匿名不影响它。
            "/api/v1/auth/password/change",
            "/api/v1/one-time-tokens/consume",
            "/api/v1/one-time-tokens/peek",
            "/api/v1/one-time-tokens/password-reset",
            "/api/v1/public/**",
            "/api/v1/keys/jwks",
            "/api/v1/assets/raw/**",
            // 自助注册与人机校验都发生在建立会话之前，必须匿名可达。
            // register 与 register/** 分两条：前者是提交注册的 POST，后者是「发送注册验证码」这类子路径，
            // PathPattern 的 /** 不覆盖没有子段的父路径本身。
            "/api/v1/auth/register",
            "/api/v1/auth/register/**",
            "/api/v1/auth/register-options",
            "/api/v1/captcha/**",
            // 身份源 REALTIME 同步的源侧入站回调。调用方是外部目录系统而不是浏览器：没有会话、
            // 也没有任何 IAM 权限点，身份由 HMAC-SHA256 签名 + ±5 分钟时间戳窗口 + Redis nonce 去重证明
            // （SyncCallbackVerifier，fail-closed）。与 /saml2/**、/forward-auth/** 同类——
            // 协议端点自带凭证校验，因此匿名放行。通配只到一段，不跨 /，
            // 不会连带放开 /api/v1/sync-jobs 下的管理端点；那些仍按 sync:run / sync:cancel 收口。
            "/api/v1/sync/callback/*",
            "/actuator/health",
            "/actuator/health/**",
            "/actuator/info",
            "/v3/api-docs",
            "/v3/api-docs/**",
            "/swagger-ui/**",
            "/swagger-ui.html",
            "/saml2/**",
            "/cas/**",
            "/sso/**",
            "/forward-auth/**",
            "/.well-known/**",
            "/userinfo",
            "/error",
            "/favicon.ico",
            "/login",
            "/assets/**",
            "/static/**"
    };

    /**
     * 无状态机器链路径：这些端点只接受 API Key / Bearer，不使用会话。
     *
     * <p>Forward Auth 不在此列：它的判定依据是浏览器带来的会话 Cookie，
     * 放进 STATELESS 链会读不到会话而恒返回 401，因此走主链的匿名放行。</p>
     */
    private static final String[] MACHINE_PATHS = {
            "/scim/v2/**"
    };

    /** 免 CSRF 的路径：尚未建立会话的认证入口与自带凭证校验的协议端点。 */
    private static final String[] CSRF_IGNORED = {
            "/api/v1/auth/login",
            "/api/v1/auth/logout",
            "/api/v1/auth/ping",
            "/api/v1/auth/login-options",
            "/api/v1/auth/mfa/**",
            "/api/v1/auth/magic-link/**",
            "/api/v1/auth/passkey/**",
            "/api/v1/auth/otp-login",
            "/api/v1/auth/otp-login/**",
            "/api/v1/auth/password/forgot",
            "/api/v1/one-time-tokens/**",
            "/api/v1/public/**",
            "/api/v1/assets/raw/**",
            // 注册与人机校验同样是「还没有会话」的入口，拿不到 CSRF Cookie 的一次完整往返
            "/api/v1/auth/register",
            "/api/v1/auth/register/**",
            "/api/v1/captcha/**",
            "/saml2/**",
            "/cas/**",
            "/sso/**",
            "/scim/v2/**",
            "/forward-auth/**",
            // 源侧回调是机器对机器的 POST，拿不到 CSRF Cookie 的一次完整往返；
            // 它的防伪造手段是请求体签名而不是 CSRF token，与上面两条协议链同理
            "/api/v1/sync/callback/*",
            "/actuator/**",
            "/error"
    };

    private final RestAuthenticationEntryPoint authenticationEntryPoint;
    private final RestAccessDeniedHandler accessDeniedHandler;
    private final ScimSecurityErrorHandler scimSecurityErrorHandler;
    private final MachineCredentialFilter machineCredentialFilter;
    private final ApiPermissionAuthorizationManager apiPermissionManager;
    private final PasswordHasher passwordHasher;
    private final JdbcTemplate jdbcTemplate;
    private final CorsConfigurationSource corsConfigurationSource;
    private final TokenClaimService tokenClaimService;
    private final OidcSubjectResolver subjectResolver;

    @Value("${nexusiam.issuer:}")
    private String configuredIssuer;

    @Value("${nexusiam.base-url:http://localhost:8080}")
    private String baseUrl;

    @Value("${nexusiam.frontend.login-url:http://localhost:5173/login}")
    private String frontendLoginUrl;

    @Value("${nexusiam.security.cookie-name:NEXUSIAM_SESSION}")
    private String sessionCookieName;

    @Value("${nexusiam.security.cookie-secure:false}")
    private boolean cookieSecure;

    /** 留空则 host-only（默认）；设为父域后同一租户的会话在该父域下所有主机间共享，见 TenantScopedSessionIdResolver。 */
    @Value("${nexusiam.security.cookie-domain:}")
    private String cookieDomain;

    /**
     * 启动时检查 {@code nexusiam.frontend.login-url} 指向的是不是登录页本身。
     *
     * <p><b>只告警不拦启动。</b>配错不会让服务不可用，只让 SSO 多绕一跳：
     * {@link SpaAuthenticationEntryPoint} 把原始授权请求作为 {@code ?redirect=} 拼在该地址后，
     * 配成控制台基址（缺 {@code /login}）时浏览器先落到 SPA 首页，再由入口路由解包跳回协议端点，
     * 且登录前的租户与品牌只能靠 {@code ?tenant=} 推导。拦启动会把可用但绕路的部署变成不可用，
     * 代价不对等。</p>
     *
     * <p>只比路径：控制台前端只在 {@code /login} 渲染登录页（{@code /login/magic} 是邮件落地页），
     * 路径不以 {@code /login} 收尾即配错，无需知道控制台的部署位置。</p>
     */
    @PostConstruct
    void warnUnlessLoginUrlPointsAtLoginPage() {
        String raw = frontendLoginUrl == null ? "" : frontendLoginUrl.trim();
        if (raw.isEmpty()) {
            return;
        }
        String path;
        try {
            path = URI.create(raw).getPath();
        } catch (IllegalArgumentException e) {
            path = raw;
        }
        String normalized = path == null ? "" : path.replaceAll("/+$", "");
        if (normalized.endsWith("/login")) {
            return;
        }
        log.warn("nexusiam.frontend.login-url={} 的路径不是登录页 /login：未登录的浏览器会被送到 SPA 首页，"
                + "登录后回跳依赖入口路由对 ?redirect= 的解包，多一次整页跳转且登录前的租户只能靠 ?tenant= 推导。"
                + "请配成 <控制台基址>/login，例如 https://iam.example.com/login", raw);
    }

    // ------------------------------------------------------------------ 过滤链

    @Bean
    @Order(1)
    public SecurityFilterChain authorizationServerFilterChain(HttpSecurity http,
                                                              JWKSource<SecurityContext> jwkSource,
                                                              RegisteredClientRepository registeredClientRepository,
                                                              OidcTokenRecordService oidcTokenRecordService,
                                                              OidcTokenProperties oidcTokenProperties,
                                                              LoginOrchestrator loginOrchestrator,
                                                              TemplateEngine templateEngine,
                                                              BrandPort brandPort,
                                                              ObjectProvider<AppTenantDirectory> appTenantDirectory,
                                                              ObjectProvider<TenantFederationDirectory> federationDirectory,
                                                              ObjectProvider<TenantQuotaGuard> appQuotaGuard,
                                                              AppAccessGuard appAccessGuard) throws Exception {
        OAuth2AuthorizationServerConfiguration.applyDefaultSecurity(http);
        OAuth2AuthorizationServerConfigurer configurer =
                http.getConfigurer(OAuth2AuthorizationServerConfigurer.class);
        // /connect/logout 无需声明路径即在链上：OidcConfigurer 构造器无条件注册
        // OidcLogoutEndpointConfigurer（它只注册 ProviderConfiguration / Logout / UserInfo 三个，
        // 动态客户端注册需调用 clientRegistrationEndpoint(...) 才会加入）。
        // 这里只替换成功处理器：SAS 默认实现只清浏览器会话再 302，不感知 nxi_session，
        // RP-Initiated Logout 后会话台账仍为 ACTIVE、单点登出不发给其他已登录应用、审计哈希链缺这一笔。
        // LoginOrchestrator.logout 是默认行为的严格超集，详见 OidcLogoutResponseHandler。
        configurer.oidc(oidc -> oidc
                .userInfoEndpoint(userInfo -> userInfo
                        .userInfoMapper(context -> mapUserInfo(context, registeredClientRepository)))
                .logoutEndpoint(logout -> logout
                        .logoutResponseHandler(new OidcLogoutResponseHandler(loginOrchestrator, frontendLoginUrl))));
        configurer.authorizationServerSettings(authorizationServerSettings());

        // 同意页由 OAuth2ConsentController + templates/oauth2/consent.html 渲染：
        // SAS 自带的 DefaultConsentPage 是英文内联页，无品牌外壳，也不区分已授予/待授予。
        // consentPage 是端点配置器的属性，不在 AuthorizationServerSettings 上（后者只有 issuer
        // 与各端点路径）；设备码流程走另一个端点，同样要设。
        //
        // authenticationProviders 这个 Consumer 在 SAS 建完默认 provider 之后执行（与下面
        // clientAuthentication 依赖同一顺序），因此可在此就地替换。
        // 只包装授权码请求 provider：租户等值断言与应用授权模式判定必须在它 save 授权、
        // 签发授权码之前完成，事后检查时授权码已经发出。失败语义见 OidcTenantIsolationProvider。
        configurer.authorizationEndpoint(endpoint -> endpoint
                .consentPage("/oauth2/consent")
                // 不可重定向的授权错误（client_id 未注册、redirect_uri 不匹配、非法参数、跨租户、
                // 应用授权模式拒绝）默认落到 Whitelabel 页，这里换成品牌化页面；
                // 可重定向的错误仍 302 回应用
                .errorResponseHandler(new OidcAuthorizeErrorResponseHandler(templateEngine, brandPort))
                .authenticationProviders(providers -> providers.replaceAll(provider ->
                        provider instanceof OAuth2AuthorizationCodeRequestAuthenticationProvider
                                ? new OidcTenantIsolationProvider(provider, appTenantDirectory, appAccessGuard,
                                        federationDirectory)
                                : provider)));
        configurer.deviceVerificationEndpoint(endpoint -> endpoint.consentPage("/oauth2/consent"));

        // 客户端密钥校验换成 AppClientSecretEncoder：轮换宽限期内新旧两版都要能换到令牌。
        // SAS 在 createDefaultAuthenticationProviders 里已用容器中唯一的 PasswordEncoder 设过一次，
        // authenticationProviders 这个 Consumer 在其后执行，因此这里的覆盖生效。
        //
        // AppClientSecretEncoder 只能 new，不得注册成 @Bean：SAS 走
        // OAuth2ConfigurerUtils.getOptionalBean(httpSecurity, PasswordEncoder.class) 按类型取唯一 Bean，
        // 上下文里出现第二个 PasswordEncoder 会让授权服务器启动失败。
        AppClientSecretEncoder clientSecretEncoder = new AppClientSecretEncoder(passwordHasher.springEncoder());
        configurer.clientAuthentication(clientAuthentication -> clientAuthentication
                .authenticationProviders(providers -> providers.forEach(provider -> {
                    if (provider instanceof ClientSecretAuthenticationProvider clientSecretProvider) {
                        clientSecretProvider.setPasswordEncoder(clientSecretEncoder);
                    }
                })));

        // applyDefaultSecurity 已把本链 securityMatcher 设为 getEndpointsMatcher()，
        // 该匹配器只由授权端点的 GET/POST 两项组成，不含 consentPage
        // （OAuth2AuthorizationEndpointConfigurer.init 中 consentPage 不参与 requestMatcher 合成）。
        // 不补这一行，/oauth2/consent 会落到 @Order(4) 主链，被 RestAuthenticationEntryPoint
        // 回 JSON 401 而非跳登录页。securityMatcher(RequestMatcher) 是替换语义的字段赋值，
        // 故必须把原匹配器一并包进 OrRequestMatcher。getEndpointsMatcher() 返回延迟求值的 lambda，
        // 此刻 init 尚未执行也不影响。
        http.securityMatcher(new OrRequestMatcher(
                configurer.getEndpointsMatcher(),
                new AntPathRequestMatcher("/oauth2/consent", HttpMethod.GET.name())));

        // /userinfo 落在本链上，而本链要求 anyRequest().authenticated()。
        // 不配资源服务器就没有任何环节能验 Bearer 令牌，OIDC 发现文档里宣告的
        // userinfo 端点会恒定返回 401 invalid_token。
        http.oauth2ResourceServer(resourceServer -> resourceServer
                .jwt(jwt -> jwt.decoder(OAuth2AuthorizationServerConfiguration.jwtDecoder(jwkSource))));

        // 令牌链路观测。装饰器（见 authorizationService Bean）只能看见写库的状态变更，
        // 失败请求、内省与落空的吊销都不写库，只有这一层能看见。
        // 放在 SecurityContextHolderFilter 之前以尽量靠前：try/finally 需包住所有协议端点，
        // 才能在 finally 里读到最终响应状态与 Location 头（授权端点失败是 302 而非 4xx）。
        http.addFilterBefore(new OidcEndpointObservationFilter(oidcTokenRecordService, oidcTokenProperties),
                SecurityContextHolderFilter.class);
        // 按应用维度的第二道速率闸门，必须排在观测层之前：观测层会把 429 当成「客户端认证已过而
        // 授权失败」写进审计哈希链，被限流的脚本每分钟可往每租户一把锁的链上写入数千行。
        // 锚在观测层自己的类上而非 SecurityContextHolderFilter：addFilterAtOffsetOf 会把它注册进
        // filterOrders，因此这里取到的是其实际序号再减一，顺序确定，不依赖同序号过滤器的插入顺序。
        http.addFilterBefore(new AppRateLimitFilter(Optional.ofNullable(appQuotaGuard.getIfAvailable())),
                OidcEndpointObservationFilter.class);
        // /userinfo 走上面基于 JWK 的 decoder，离线验签、不回查授权服务器。缺这一层时，
        // 吊销后 introspection 报 active:false，本端点仍会下发用户 PII。
        // 按 AuthorizationFilter 定位而非 BearerTokenAuthenticationFilter：后者在 Spring Security 6.3
        // 中有两个同名类分处 …resource.web 与 …resource.web.authentication，指错则启动报找不到过滤器；
        // AuthorizationFilter 在使用 authorizeHttpRequests 时必定在链上，且排在所有认证过滤器之后，
        // 此时 Bearer 令牌已验签、安全上下文已填充。
        http.addFilterBefore(new OidcTokenRevocationFilter(oidcTokenRecordService, oidcTokenProperties),
                AuthorizationFilter.class);

        http.exceptionHandling(exceptions -> exceptions
                .defaultAuthenticationEntryPointFor(
                        new SpaAuthenticationEntryPoint(frontendLoginUrl),
                        new MediaTypeRequestMatcher(MediaType.TEXT_HTML)));
        return http.build();
    }

    /**
     * 关掉 Boot 对 {@link MachineCredentialFilter} 的容器级自动注册。
     *
     * <p>它是 {@code @Component}，Boot 会额外注册成全局 Servlet 过滤器，在容器链上再执行一次；
     * {@code OncePerRequestFilter} 的 alreadyFiltered 标记在 finally 里即移除，无法阻止第二次
     * （{@code OpenApiAuthFilter} 因此用 new 而非注入）。第二次会重复校验凭证、重复调用
     * {@code recordUsage} 使 NHI 用量翻倍，且跑在整条安全链之后，把 {@code TenantContext}
     * 写进无人清理的线程。它的作用域仅限这两条链。</p>
     */
    @Bean
    public FilterRegistrationBean<MachineCredentialFilter> machineCredentialFilterRegistration() {
        FilterRegistrationBean<MachineCredentialFilter> registration =
                new FilterRegistrationBean<>(machineCredentialFilter);
        registration.setEnabled(false);
        return registration;
    }

    @Bean
    @Order(2)
    public SecurityFilterChain machineFilterChain(HttpSecurity http) throws Exception {
        http
                .securityMatcher(MACHINE_PATHS)
                .csrf(AbstractHttpConfigurer::disable)
                .cors(cors -> cors.configurationSource(corsConfigurationSource))
                .sessionManagement(session -> session.sessionCreationPolicy(SessionCreationPolicy.STATELESS))
                .addFilterBefore(machineCredentialFilter, UsernamePasswordAuthenticationFilter.class)
                .authorizeHttpRequests(auth -> auth.anyRequest().authenticated())
                // 401/403 在此产生，进不了 ScimRestController 的 @ExceptionHandler；
                // 用全局 Rest* 处理器会输出 R<T> 信封，违反 RFC 7644 §3.12。
                // MACHINE_PATHS 目前只有 /scim/v2/**，整条链按 SCIM 形态回错成立；
                // 若加入其他协议路径，这里必须改成按路径分派。
                .exceptionHandling(exceptions -> exceptions
                        .authenticationEntryPoint(scimSecurityErrorHandler)
                        .accessDeniedHandler(scimSecurityErrorHandler));
        return http.build();
    }

    @Bean
    @Order(3)
    public SecurityFilterChain openApiFilterChain(HttpSecurity http, ObjectMapper objectMapper,
                                                  OpenApiTokenService openApiTokenService,
                                                  ObjectProvider<TenantQuotaGuard> quotaGuard) throws Exception {
        // 独立无状态链：/open/v1/** 的调用主体是应用而非浏览器登录用户。共用主链会让会话 Cookie
        // 冒充应用，且 CSRF 把机器调用当浏览器请求。过滤器用 new 而非注入 @Component：
        // Boot 会把 @Component 过滤器额外注册成全局 Servlet 过滤器，使其在所有路径上执行。
        http
                .securityMatcher("/open/v1/**")
                .csrf(AbstractHttpConfigurer::disable)
                .cors(cors -> cors.configurationSource(corsConfigurationSource))
                .sessionManagement(session -> session.sessionCreationPolicy(SessionCreationPolicy.STATELESS))
                .addFilterBefore(new OpenApiAuthFilter(openApiTokenService, objectMapper,
                                Optional.ofNullable(quotaGuard.getIfAvailable())),
                        UsernamePasswordAuthenticationFilter.class)
                .authorizeHttpRequests(auth -> auth
                        .requestMatchers(HttpMethod.OPTIONS, "/**").permitAll()
                        // 权限判定不在这里：出厂操作码与自定义接口的授权键是 app_id + permission_code，
                        // 由 OpenApiGrantService 在调度器里逐条判定
                        .anyRequest().authenticated())
                .exceptionHandling(exceptions -> exceptions
                        .authenticationEntryPoint(authenticationEntryPoint)
                        .accessDeniedHandler(accessDeniedHandler))
                .httpBasic(AbstractHttpConfigurer::disable)
                .formLogin(AbstractHttpConfigurer::disable)
                .logout(AbstractHttpConfigurer::disable);
        return http.build();
    }

    @Bean
    @Order(4)
    public SecurityFilterChain mainFilterChain(HttpSecurity http,
                                               ObjectProvider<TenantResolver> tenantResolver) throws Exception {
        CsrfTokenRequestAttributeHandler csrfHandler = new CsrfTokenRequestAttributeHandler();
        // 保留原始 token 值，避免 SPA 场景下 Base64 变体导致校验失败
        csrfHandler.setCsrfRequestAttributeName(null);

        http
                .cors(cors -> cors.configurationSource(corsConfigurationSource))
                .csrf(csrf -> csrf
                        .csrfTokenRepository(CookieCsrfTokenRepository.withHttpOnlyFalse())
                        .csrfTokenRequestHandler(csrfHandler)
                        .ignoringRequestMatchers(CSRF_IGNORED))
                .sessionManagement(session -> session
                        .sessionCreationPolicy(SessionCreationPolicy.IF_REQUIRED)
                        .sessionFixation(fixation -> fixation.newSession()))
                .securityContext(context -> context
                        .securityContextRepository(new org.springframework.security.web.context.HttpSessionSecurityContextRepository()))
                .addFilterBefore(machineCredentialFilter, UsernamePasswordAuthenticationFilter.class)
                .addFilterAfter(new CsrfCookieEagerLoadFilter(), org.springframework.security.web.csrf.CsrfFilter.class)
                .authorizeHttpRequests(auth -> auth
                        .requestMatchers(HttpMethod.OPTIONS, "/**").permitAll()
                        .requestMatchers(PUBLIC_PATHS).permitAll()
                        // 管理 API 一律按 ApiAccessRules 映射到具体权限点；未登记的路径直接拒绝
                        .requestMatchers("/api/v1/**", "/actuator/**").access(apiPermissionManager)
                        .anyRequest().authenticated())
                .exceptionHandling(exceptions -> exceptions
                        .authenticationEntryPoint(authenticationEntryPoint)
                        .accessDeniedHandler(accessDeniedHandler))
                .httpBasic(AbstractHttpConfigurer::disable)
                .formLogin(AbstractHttpConfigurer::disable)
                .logout(AbstractHttpConfigurer::disable);
        // 平台管理员「以租户身份操作」：必须在 AuthorizationFilter 之前、认证之后。
        // 用 new 而非 @Component（理由同 OpenApiAuthFilter）：@Component 会被 Boot 额外注册成全局
        // Servlet 过滤器，那时 SecurityContext 尚未恢复，所有请求都会被判成匿名，租户切换失效
        http.addFilterBefore(new ActAsTenantFilter(tenantResolver), AuthorizationFilter.class);
        return http.build();
    }

    /** Spring Security 6 延迟加载 CSRF token，需主动触发一次才能把 XSRF-TOKEN 种到浏览器。 */
    static class CsrfCookieEagerLoadFilter extends OncePerRequestFilter {
        @Override
        protected void doFilterInternal(jakarta.servlet.http.HttpServletRequest request,
                                        jakarta.servlet.http.HttpServletResponse response,
                                        jakarta.servlet.FilterChain filterChain)
                throws jakarta.servlet.ServletException, java.io.IOException {
            CsrfToken csrfToken = (CsrfToken) request.getAttribute(CsrfToken.class.getName());
            if (csrfToken != null) {
                csrfToken.getToken();
            }
            filterChain.doFilter(request, response);
        }
    }

    // ------------------------------------------------------------------ 基础 Bean

    // PasswordEncoder 不在这里定义，见 PasswordEncoderConfig。由本类提供会让任何需要
    // PasswordEncoder 的 Bean（OidcClientRegistrar）先创建本类，而本类依赖
    // TokenClaimService → AuthzQueryService → AppGrantService，与 AppService 闭合成 Bean 循环依赖。

    @Bean
    public RegisteredClientRepository registeredClientRepository() {
        return new JdbcRegisteredClientRepository(jdbcTemplate);
    }

    /**
     * 授权记录服务。
     *
     * <p>返回 {@link ObservingOAuth2AuthorizationService} 装饰后的实例，<b>不另注册 Bean</b>：
     * SAS 走 {@code OAuth2ConfigurerUtils.getOptionalBean(httpSecurity, OAuth2AuthorizationService.class)}
     * 按类型取唯一 Bean，第二个即取不到（同 {@code AppClientSecretEncoder} 不得注册成
     * {@code PasswordEncoder} Bean）。{@code OAuth2ConsentController} 注入该类型也透明，它只调
     * {@code findByToken}。</p>
     *
     * <p>只能装饰：SAS 1.3.3 中仅 12 个类调用 {@code save}/{@code remove}，无其他写入路径，
     * 不发任何 {@code ApplicationEvent}，且 {@code *AuthenticationProvider} 全是 {@code final}、
     * 单参构造、无 setter。除 fork 外这是唯一观测点。</p>
     */
    @Bean
    public OAuth2AuthorizationService authorizationService(RegisteredClientRepository registeredClientRepository,
                                                           OidcTokenRecordService oidcTokenRecordService,
                                                           OidcTokenProperties oidcTokenProperties) {
        JdbcOAuth2AuthorizationService service =
                new JdbcOAuth2AuthorizationService(jdbcTemplate, registeredClientRepository);
        // 内置 mapper 的白名单不认识本项目的认证主体，授权码换令牌时读回 attributes 会 500
        ObjectMapper objectMapper = SecurityGraphObjectMappers.authorizationServerCompatible();
        JdbcOAuth2AuthorizationService.OAuth2AuthorizationRowMapper rowMapper =
                new JdbcOAuth2AuthorizationService.OAuth2AuthorizationRowMapper(registeredClientRepository);
        rowMapper.setObjectMapper(objectMapper);
        service.setAuthorizationRowMapper(rowMapper);
        JdbcOAuth2AuthorizationService.OAuth2AuthorizationParametersMapper parametersMapper =
                new JdbcOAuth2AuthorizationService.OAuth2AuthorizationParametersMapper();
        parametersMapper.setObjectMapper(objectMapper);
        service.setAuthorizationParametersMapper(parametersMapper);
        // 两个 setter 必须在包装之前对具体类调用：装饰器只暴露接口，包装之后无法访问具体类
        return new ObservingOAuth2AuthorizationService(service, oidcTokenRecordService, oidcTokenProperties);
    }

    /**
     * 授权同意服务。同样装饰后再返回，理由与上面一致。
     *
     * <p>同意的<b>写入完全在 SAS 内部</b>（{@code OAuth2AuthorizationCodeRequestAuthenticationProvider}
     * 在用户同意后自行调 save），{@code OAuth2ConsentController} 只读不写，
     * 故审计「谁对哪个应用同意了哪些 scope」只能装饰这个 Bean。</p>
     */
    @Bean
    public OAuth2AuthorizationConsentService authorizationConsentService(
            RegisteredClientRepository registeredClientRepository,
            OidcTokenRecordService oidcTokenRecordService,
            OidcTokenProperties oidcTokenProperties) {
        return new ObservingOAuth2AuthorizationConsentService(
                new JdbcOAuth2AuthorizationConsentService(jdbcTemplate, registeredClientRepository),
                oidcTokenRecordService, oidcTokenProperties);
    }

    @Bean
    public AuthorizationServerSettings authorizationServerSettings() {
        return AuthorizationServerSettings.builder()
                .issuer(effectiveIssuer())
                .authorizationEndpoint("/oauth2/authorize")
                .tokenEndpoint("/oauth2/token")
                .tokenIntrospectionEndpoint("/oauth2/introspect")
                .tokenRevocationEndpoint("/oauth2/revoke")
                .deviceAuthorizationEndpoint("/oauth2/device_authorization")
                .deviceVerificationEndpoint("/oauth2/device_verification")
                .jwkSetEndpoint("/oauth2/jwks")
                // 刻意不声明 oidcClientRegistrationEndpoint：动态客户端注册（RFC 7591）未启用。
                // OidcConfigurer 构造器只注册 ProviderConfiguration / Logout / UserInfo，客户端注册需
                // 调用 clientRegistrationEndpoint(...) 才加入，本工程从未调用，该路径无任何过滤器，
                // 发现文档也不宣告 client_registration_endpoint。写默认值 /connect/register 会误导为
                // 端点可用；缺少初始访问令牌签发与注册管理入口的 DCR 端点不能安全开放。
                .oidcUserInfoEndpoint("/userinfo")
                .build();
    }

    /**
     * 令牌的 {@code iss}，同时作为对外地址补全的基准。
     *
     * <p>算法与 {@code SingleLogoutService.effectiveIssuer()} 一致：已配置时直接采用，
     * 未配置时取去除尾部斜杠的 base-url。发现文档的 issuer、令牌的 iss 与 {@code picture}
     * 补出的主机名必须相同，接入方以 iss 校验头像请求的主机。
     * 该方法由 {@link #absolutePictureUrl} 共用。</p>
     *
     * <p>{@code baseUrl} 为 null 时返回 null 而非抛出 NPE：单元测试直接 {@code new} 实例、
     * 不经注入，两个 {@code @Value} 字段均为 null，签发路径不得因缺少基准而抛异常。</p>
     */
    private String effectiveIssuer() {
        if (configuredIssuer != null && !configuredIssuer.isBlank()) {
            return configuredIssuer;
        }
        return baseUrl == null ? null : baseUrl.replaceAll("/+$", "");
    }

    /**
     * 优先使用密钥模块提供的 JWKSource（支持持久化与轮换）；
     * 尚未装配时退化为进程内临时 RSA 密钥，保证服务始终可启动。
     */
    @Bean
    public JWKSource<SecurityContext> jwkSource(ObjectProvider<JwkSourceProvider> providers) {
        JwkSourceProvider provider = providers.getIfAvailable();
        if (provider != null) {
            JWKSource<SecurityContext> source = provider.jwkSource();
            if (source != null) {
                log.info("使用密钥模块提供的 JWKSource");
                return source;
            }
        }
        log.warn("未发现 JwkSourceProvider 实现，使用进程内临时 RSA 签名密钥。"
                + "该密钥重启即失效，生产环境请执行签名密钥初始化。");
        return new ImmutableJWKSet<>(new JWKSet(ephemeralRsaKey()));
    }

    private RSAKey ephemeralRsaKey() {
        try {
            KeyPairGenerator generator = KeyPairGenerator.getInstance("RSA");
            generator.initialize(2048);
            KeyPair keyPair = generator.generateKeyPair();
            return new RSAKey.Builder((RSAPublicKey) keyPair.getPublic())
                    .privateKey((RSAPrivateKey) keyPair.getPrivate())
                    .keyID(CodecUtils.uuid())
                    .build();
        } catch (Exception e) {
            throw new IllegalStateException("生成临时 RSA 签名密钥失败", e);
        }
    }

    /**
     * 令牌中注入租户、角色、组与主体类型，供下游 PEP 直接使用。
     *
     * <p>{@code roles} 与 {@code permissions} 一样按<b>本次签发的应用</b>收窄，且每次签发现查：
     * 主体的全部生效角色横跨平台档与多个业务应用档，整份下发会把 IAM 管理角色交给下游 PEP 判权。</p>
     */
    @Bean
    public OAuth2TokenCustomizer<JwtEncodingContext> tokenCustomizer() {
        return context -> {
            String tokenType = context.getTokenType().getValue();
            if (!TokenClaimService.TOKEN_TYPE_ID_TOKEN.equals(tokenType)
                    && !TokenClaimService.TOKEN_TYPE_ACCESS_TOKEN.equals(tokenType)) {
                return;
            }
            if (!(context.getPrincipal().getPrincipal() instanceof UserPrincipal principal)) {
                return;
            }
            JwtClaimsSet.Builder claims = context.getClaims();
            // SAS 用 principal.getName()（登录名）填 sub，而登录名可改、可复用，
            // 不覆盖会让接入方的账号关联随一次改名静默失效。
            // 覆盖值由该应用的「sub 来源」配置决定（默认数字主键）。
            // OIDC 的 sub 刻意与 SAML / CAS 的 NameID 分离：NameID 有自己的语义
            // （持久/瞬态/邮箱格式），而 OIDC 的 sub 是接入方的账号关联键。
            // 三档取值都由 OidcSubjectResolver 兜底，均不返回 null，签发路径不抛异常。
            String subSource = OidcSubjectResolver.sourceOf(context.getRegisteredClient());
            String subject = subjectResolver.resolve(principal, subSource);
            if (subject != null) {
                claims.claim("sub", subject);
            }
            // uuid 不属于 profile/email/phone 任何一族，releasesStandard 循环不会放行它，
            // 必须在此显式写入：它是恒定下发的 IAM 自有声明，与 tenant_id 同级。
            if (principal.getUuid() != null) {
                claims.claim("uuid", principal.getUuid());
            }
            claims.claim("tenant_id", principal.getTenantId());
            claims.claim("tenant_code", principal.getTenantCode());
            // 跨租户联邦登录的显式标记：tenant_id 仍是主体租户，接入方需区分管理员授权的联邦访问
            // 与配置错误。同租户签发返回空 map。
            tokenClaimService.federationClaims(context.getRegisteredClient(), principal)
                    .forEach((name, value) -> claims.claim(name, persistable(value)));
            claims.claim("principal_type", principal.getPrincipalType());
            // roles 只放该应用命名空间内的角色，且签发现查而非登录快照：主体可能同时持有平台管理角色
            // 与多个业务应用角色，整份下发会让下游 PEP 把 TENANT_ADMIN 当作本应用角色判权。
            // 与 permissions 同一口径（见 TokenClaimService.appScopedRoleCodes）；
            // 内置控制台客户端无归属标记，落到平台档，得到 10 个内置角色。
            claims.claim("roles", persistable(
                    tokenClaimService.appScopedRoleCodes(context.getRegisteredClient(), principal)));
            if (principal.getGroupCodes() != null) {
                claims.claim("groups", persistable(principal.getGroupCodes()));
            }
            if (principal.getOrgIds() != null) {
                claims.claim("org_ids", persistable(principal.getOrgIds()));
            }
            // 标准声明在 id_token 与 access_token 上按同一份判定放行，并与 /userinfo 共用。
            // nxi_user 派生的六个声明被 OidcClaimCatalog 归入「默认下发、不接受按应用配置」，
            // TokenClaimService.guarded() 又挡掉追加声明中的同名键，故这里是它们进入 access_token
            // 的唯一通道。放行范围严格等于已授予的 scope，理由见 releasesStandard。
            Map<String, Object> standard = principal.toClaims();
            Set<String> scopes = context.getAuthorizedScopes();
            standard.forEach((name, value) -> {
                if (value != null && releasesStandard(name, scopes)) {
                    // 出网前过 outboundClaimValue：picture 存的是相对代理路径
                    // （/api/v1/assets/raw/…），按 issuer 补成绝对地址；
                    // 与 mapUserInfo 共用同一方法，两个端点取值一致。
                    claims.claim(name, outboundClaimValue(name, value));
                }
            });
            if (principal.getOnBehalfOfUserId() != null) {
                // act.sub 与 JWT 直发共用 OidcSubjectResolver 的实现：同一主体在两个协议下
                // 必须得到同一委派标识，否则下游会把同一场委派识别成两种关系
                claims.claim("act", persistable(java.util.Map.of(
                        "sub", subjectResolver.actSubject(principal, subSource),
                        "delegation_id", principal.getDelegationId() == null ? "" : principal.getDelegationId())));
            }
            // 按应用追加的声明。写在最后，但安全性不依赖位置：TokenClaimService 已把协议声明与
            // 默认声明挡在返回值之外，顶不掉 sub / tenant_id / exp。
            // 值同样过 persistable：追加声明由管理员按应用配置，可能是任意 List / Map，
            // 与 IAM 自有声明受同一条「持久化后必须可反序列化」约束。
            tokenClaimService.extraClaims(context.getRegisteredClient(), tokenType, scopes, principal)
                    .forEach((name, value) -> claims.claim(name, persistable(value)));
        };
    }

    /**
     * 把即将写进令牌声明的集合值复制成可反序列化的具体类型。
     *
     * <p>签发时的 claims 原样存进 oauth2_authorization 的令牌 metadata 列，读回经
     * {@link SecurityGraphObjectMappers#authorizationServerCompatible()} 的白名单 ObjectMapper 反序列化。
     * 白名单只放行 ArrayList / LinkedHashMap 这类有公开构造器的具体类型；{@code List.of()} /
     * {@code Map.of()} 写成 {@code java.util.ImmutableCollections$ListN} 类型 id，既不在白名单也无公开
     * 构造器，读回授权的路径（如回显令牌明文）抛 {@code not in the allowlist}
     * （同 {@code UserPrincipalMixin}）。{@code appScopedRoleCodes} 无角色时返回 {@code List.of()}，
     * 是主要来源。</p>
     *
     * <p>在写入边界统一复制，使可反序列化性不依赖各取值来源自行保证：principal 的 orgIds / groupCodes
     * 来自 {@code UserDirectoryPortImpl#mutable} 已是 ArrayList，但 NHI、Forward Auth、同步引擎等
     * 装配路径未必，而令牌存坏后只能等重新签发。</p>
     */
    private static Object persistable(Object value) {
        if (value instanceof Map<?, ?> map) {
            return new java.util.LinkedHashMap<>(map);
        }
        if (value instanceof Set<?> set) {
            return new java.util.LinkedHashSet<>(set);
        }
        if (value instanceof java.util.Collection<?> collection) {
            return new java.util.ArrayList<>(collection);
        }
        return value;
    }

    /**
     * name 是否属于本次已授予 scope 覆盖的那一族标准声明。
     *
     * <p>id_token、access_token 与 /userinfo 必须走这一份判定（OIDC Core §5.3.3 要求三者一致）。
     * access_token 走它不放宽范围：放行严格等于本次已授予的 scope，这些声明本就能从 id_token 与
     * /userinfo 取得，只是多一个出现位置。访问令牌是 bearer 凭据、JWT 形态下截获即可 base64 解开，
     * 故不得「不看 scope 一律放行」。</p>
     *
     * <p>包级可见而非 private，供同包两个测试覆盖：{@code SecurityConfigClaimScopesTest} 覆盖三张分类表，
     * {@code SecurityConfigTokenCustomizerTest} 覆盖签发时两种令牌是否真的调用它；只覆盖前者发现不了
     * 「标准声明仅对 id_token 放行」。该判定决定令牌是否携带邮箱与手机号，改错一个名字即越权下发，
     * 且在签发路径上界面无异常可见。</p>
     */
    static boolean releasesStandard(String name, Set<String> scopes) {
        return scopes.contains(OidcClaimCatalog.SCOPE_PROFILE) && PROFILE_CLAIMS.contains(name)
                || scopes.contains(OidcClaimCatalog.SCOPE_EMAIL) && EMAIL_CLAIMS.contains(name)
                || scopes.contains(OidcClaimCatalog.SCOPE_PHONE) && PHONE_CLAIMS.contains(name);
    }

    /**
     * 声明值出网前的最后一次整形，目前只有 {@code picture} 需要处理，其余原样返回。
     * {@code tokenCustomizer} 与 {@code mapUserInfo} 必须走这<b>一个</b>方法
     * （OIDC Core §5.3.3，理由同 {@link #releasesStandard}）：分别实现会让令牌给绝对地址、
     * /userinfo 给 {@code /api/v1/assets/raw/...}，而两端都返回 200 且无日志异常。
     */
    private Object outboundClaimValue(String name, Object value) {
        if (CLAIM_PICTURE.equals(name) && value instanceof String picture) {
            return absolutePictureUrl(effectiveIssuer(), picture);
        }
        return value;
    }

    /**
     * 把 {@code picture} 里的相对地址补成绝对地址。
     *
     * <p>{@code nxi_user.avatar} 存 {@code AssetService.rawUrl} 产出的永久代理路径
     * （{@code /api/v1/assets/raw/{objectKey}}），是<b>相对</b>地址：控制台同源可直接打开，
     * 但令牌发给第三方应用，对方服务器请求时补上自己的主机名。OIDC Core §5.1 要求 {@code picture}
     * 是头像 URL，无主机的路径不满足，严格的客户端库会丢弃。</p>
     *
     * <p>三条边界：</p>
     * <ol>
     * <li><b>已带主机的原样放过</b>：联邦登录写入的正是上游 IdP 的 CDN 地址
     *     （{@code AbstractProviderAdapter} 读对方 picture / avatar_url / headimgurl），
     *     再拼 issuer 会得到 {@code https://iam.acme.test/https://cdn.qq.com/x.png}。</li>
     * <li><b>issuer 与 base-url 都取不到时原样放过</b>：退回相对地址优于让签发路径抛异常。</li>
     * <li><b>幂等</b>：绝对地址进、绝对地址出，故 {@code mapUserInfo} 从 id_token 声明回落的兜底分支
     *     （picture 已在签发时补全）再执行一次不会被拼接两次。</li>
     * </ol>
     *
     * <p>包级可见而非 private，供同包测试覆盖这三条：它决定接入方取得可用地址还是 404，
     * 两种结果在控制台上无区别。</p>
     */
    static String absolutePictureUrl(String issuer, String picture) {
        if (picture == null || picture.isBlank()) {
            return picture;
        }
        String value = picture.trim();
        String base = issuer == null ? null : issuer.trim().replaceAll("/+$", "");
        if (isAbsoluteReference(value) || base == null || base.isEmpty()) {
            return value;
        }
        return base + (value.startsWith("/") ? value : "/" + value);
    }

    /**
     * 这个值是否已经自带主机（或本身就不该再拼主机）。
     *
     * <p>认两类：带 scheme 的（{@code https://cdn.qq.com/x.png}、{@code data:image/png;base64,...}）
     * 与协议相对的（{@code //cdn.qq.com/x.png}，跟随页面协议，拼 issuer 会破坏它）。
     * scheme 按 RFC 3986 的 {@code ALPHA *( ALPHA / DIGIT / "+" / "-" / "." ) ":"} 手写判定，
     * 不用 {@code URI.create}：后者遇含空格或非法字符的地址会抛异常，而本方法在签发路径上。</p>
     *
     * <p>「冒号必须出现在第一个斜杠之前」这条不能省：{@code objectKey} 允许冒号，
     * 一个 {@code /tenant-1/avatar/a:b.png} 里的冒号不是 scheme 分隔符。</p>
     */
    static boolean isAbsoluteReference(String value) {
        if (value.startsWith("//")) {
            return true;
        }
        int colon = value.indexOf(':');
        if (colon <= 0 || value.indexOf('/') < colon) {
            return false;
        }
        for (int i = 0; i < colon; i++) {
            char c = value.charAt(i);
            boolean legal = (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z')
                    || (i > 0 && ((c >= '0' && c <= '9') || c == '+' || c == '-' || c == '.'));
            if (!legal) {
                return false;
            }
        }
        return true;
    }

    /**
     * /userinfo 的声明映射。
     *
     * <p>Spring Authorization Server 默认的映射器只认 {@code OidcUser} 与
     * {@code OAuth2AuthenticationToken}；本项目登录后放进 SecurityContext 的是
     * {@code UsernamePasswordAuthenticationToken(UserPrincipal)}，落到兜底分支后 UserInfo 只剩
     * {@code sub}。这里按已授予 scope 过滤标准声明，IAM 自有声明（uuid、租户、角色、组、组织、委派）
     * 恒定返回。{@code sub} 与 {@code roles} 需再按应用解析一次：前者按应用配置、后者按应用收窄，
     * 而 {@code UserPrincipal.toClaims()} 拿不到应用信息，只给数字主键与全部生效角色。</p>
     */
    private OidcUserInfo mapUserInfo(OidcUserInfoAuthenticationContext context,
                                     RegisteredClientRepository registeredClientRepository) {
        OAuth2Authorization authorization = context.getAuthorization();
        RegisteredClient client = registeredClientRepository.findById(authorization.getRegisteredClientId());
        UserPrincipal principal = principalOf(authorization);
        Map<String, Object> source = userInfoClaims(authorization);
        Set<String> scopes = context.getAccessToken() == null
                ? Set.of() : context.getAccessToken().getScopes();
        Map<String, Object> claims = new java.util.LinkedHashMap<>();
        source.forEach((name, value) -> {
            if (value == null) {
                return;
            }
            if (ALWAYS_RETURNED_CLAIMS.contains(name) || releasesStandard(name, scopes)) {
                claims.put(name, outboundClaimValue(name, value));
            }
        });
        // source 的 sub 来自 UserPrincipal.toClaims()，恒为数字主键（拿不到应用信息），
        // 且在 ALWAYS_RETURNED_CLAIMS 里原样通过过滤。sub 来源按应用配置，必须按同一 client
        // 再解析覆盖，否则 /userinfo 是数字主键而 id_token 已是 uuid。
        // principal == null 时不覆盖：Token Exchange / 客户端凭据兜底分支的 source 是签发时存下的
        // id_token 声明，sub 当时已正确。
        if (principal != null) {
            String subject = subjectResolver.resolve(principal, OidcSubjectResolver.sourceOf(client));
            if (subject != null) {
                claims.put("sub", subject);
            }
            // 同理覆盖 roles：source 是全部生效角色，id_token 已按该 client 收窄；
            // 缺这一步会把 IAM 平台管理角色下发给业务应用。principal == null 时同样不覆盖，
            // 兜底分支的 source 是签发时存下的 id_token 声明，roles 当时已收窄正确。
            claims.put("roles", tokenClaimService.appScopedRoleCodes(client, principal));
            // 与令牌同一份标记：两个端点对是否联邦登录必须一致
            claims.putAll(tokenClaimService.federationClaims(client, principal));
        }
        // 与 id_token 读同一份按应用配置。tokenType 传 id_token：/userinfo 返回的是用户资料，
        // 与 id_token 同类；访问令牌那份追加清单是给下游 PEP 用的
        claims.putAll(tokenClaimService.extraClaims(
                client, TokenClaimService.TOKEN_TYPE_ID_TOKEN, scopes, principal));
        return new OidcUserInfo(claims);
    }

    private Map<String, Object> userInfoClaims(OAuth2Authorization authorization) {
        UserPrincipal principal = principalOf(authorization);
        if (principal != null) {
            return principal.toClaims();
        }
        // Token Exchange / 客户端凭据等场景，授权记录里没有人类主体，退回 id_token 的声明
        OAuth2Authorization.Token<OidcIdToken> idToken = authorization.getToken(OidcIdToken.class);
        return idToken == null ? Map.of() : idToken.getToken().getClaims();
    }

    /** 授权记录里的人类主体；机器对机器流程没有，返回 null。 */
    private static UserPrincipal principalOf(OAuth2Authorization authorization) {
        Object stored = authorization.getAttribute(java.security.Principal.class.getName());
        return stored instanceof Authentication authentication
                && authentication.getPrincipal() instanceof UserPrincipal principal ? principal : null;
    }

    private static final Set<String> PROFILE_CLAIMS = Set.of(
            "name", "family_name", "given_name", "middle_name", "nickname",
            "preferred_username", "profile", "picture", "website",
            "gender", "birthdate", "zoneinfo", "locale", "updated_at");

    private static final Set<String> EMAIL_CLAIMS = Set.of("email", "email_verified");

    private static final Set<String> PHONE_CLAIMS = Set.of("phone_number", "phone_number_verified");

    /**
     * 唯一一个「库里存的值可能是相对地址」的标准声明，因此也是唯一一个要在出网前整形的声明。
     *
     * <p>抽成常量而非在两处各写字面量：它同时是 {@code PROFILE_CLAIMS} 的成员，
     * 拼错会让补全静默失效，表现为接入方头像不显示。</p>
     */
    private static final String CLAIM_PICTURE = "picture";

    /**
     * IAM 自有声明，不受 profile/email/phone 三个标准 scope 约束。
     *
     * <p>{@code roles} 在此并非原样放行：有人类主体时随后被 {@code appScopedRoleCodes} 按 client 覆盖。
     * 保留它是为机器对机器的兜底分支：那里的 source 是签发时存下的 id_token 声明，
     * {@code roles} 已正确收窄，从集合中移除会使它在该端点上消失。</p>
     */
    private static final Set<String> ALWAYS_RETURNED_CLAIMS = Set.of(
            "sub", "uuid", "tenant_id", "tenant_code", "principal_type",
            "roles", "groups", "org_ids", "act", "delegation_id");

    /**
     * 会话 Cookie 按租户拆分：同一个浏览器在同一域名下可以同时持有多个租户的会话。
     *
     * <p>{@code sessionCookieName} 因此是 cookie 名前缀而非全名，实际写出 {@code {前缀}_T{租户id}}。</p>
     *
     * <p>{@code cookieDomain} 是<b>主机维度</b>的开关，与租户隔离正交：
     * 留空 = host-only，会话只在写它的主机上可见；设为父域（如 {@code .example.com}）后，
     * 租户子域与主域共享同一批按租户命名的 cookie，代价是子域互信。</p>
     */
    @Bean
    public HttpSessionIdResolver sessionIdResolver() {
        return new TenantScopedSessionIdResolver(sessionCookieName, cookieSecure, cookieDomain);
    }

    /** 供协议层判断某个匹配器是否命中，避免各处重复构造。 */
    public static MediaTypeRequestMatcher htmlRequestMatcher() {
        return new MediaTypeRequestMatcher(MediaType.TEXT_HTML);
    }

    public static List<String> publicPaths() {
        return List.of(PUBLIC_PATHS);
    }
}
