package com.nexusiam.app.service;

import com.nexusiam.app.entity.AppEntity;
import com.nexusiam.app.oidc.OidcClaimCatalog;
import com.nexusiam.app.oidc.OidcClaimCatalog.OidcClaimOption;
import com.nexusiam.app.support.AppClientSecretEncoder;
import com.nexusiam.app.support.AppProtocol;
import com.nexusiam.common.api.BizException;
import com.nexusiam.common.api.ErrorCode;
import com.nexusiam.common.util.CodecUtils;
import com.nexusiam.common.util.JsonUtils;
import lombok.extern.slf4j.Slf4j;
import org.springframework.beans.factory.ObjectProvider;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.security.oauth2.core.AuthorizationGrantType;
import org.springframework.security.oauth2.core.ClientAuthenticationMethod;
import org.springframework.security.oauth2.server.authorization.client.RegisteredClient;
import org.springframework.security.oauth2.server.authorization.client.RegisteredClientRepository;
import org.springframework.security.oauth2.server.authorization.settings.ClientSettings;
import org.springframework.security.oauth2.server.authorization.settings.TokenSettings;
import org.springframework.stereotype.Component;

import java.time.Duration;
import java.time.Instant;
import java.time.LocalDateTime;
import java.util.Collection;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.regex.Pattern;

/**
 * 把 {@code nxi_app} 里需要客户端凭据的应用，同步成授权服务器认识的注册客户端。
 *
 * <p>为什么必须有这一层：{@code SecurityConfig} 用的是 Spring Authorization Server 自带的
 * {@code JdbcRegisteredClientRepository}，令牌端点认的是 {@code oauth2_registered_client}，
 * 而 {@code AppService} 只写 {@code nxi_app}。两张表各自唯一、互不知情，
 * 结果就是控制台新建的 OIDC 应用拿到了一对 client_id / client_secret，
 * 拿去 {@code /oauth2/authorize} 却被回 {@code invalid_client} —— 界面上一切正常，
 * 应用却永远接不进来。本类负责让这两张表说的是同一件事。</p>
 *
 * <p>作用范围刻意收窄到 {@link AppProtocol#requiresClientCredential()}（OIDC / OAUTH2_PROXY / API）：
 * SAML2、CAS、JWT 直发不走 OAuth2 客户端认证，往那张表里塞行只会多出一份没人读的配置。</p>
 */
@Slf4j
@Component
public class OidcClientRegistrar {

    /**
     * 自定义 {@code ClientSettings} 键，值是 {@code nxi_app.id}。
     *
     * <p>它的真正用途是「归属标记」：{@code nxi_app.client_id} 与
     * {@code oauth2_registered_client.client_id} 各自唯一，只有比对这两张表才能发现撞号。
     * 管理员完全可以把 client_id 填成内置控制台客户端的那个值 ——
     * {@code AppService.resolveClientId} 查不到冲突就会放行，随后一次「删除应用」
     * 会把控制台自己的注册客户端连根拔掉，所有人再也登不进来。有了这个标记，
     * 本类只动自己写下的行。</p>
     */
    public static final String SETTING_APP_ID = "nexusiam.app_id";

    /**
     * 后端通道登出地址（OIDC Back-Channel Logout 1.0）。
     *
     * <p>用 SAS 的规范键名而不是自造一个：{@code SingleLogoutService} 认这三个候选键，
     * 而写成规范名的好处是将来 SAS 自己支持 BCL 时不必迁移数据。</p>
     *
     * <p><b>不写这个键，单点登出对 OIDC 应用就只有前端通道一条腿</b>：
     * {@code SingleLogoutService} 解析不到后端通道地址时会跳过 POST 登出令牌，
     * 于是「应用服务端清掉自己的会话」这一步永远不会发生，
     * 而 {@code /oauth2/jwks} 验签、per-recipient {@code aud}、{@code events} 声明
     * 那一整套签发逻辑也就成了没人调用的死代码。</p>
     */
    public static final String SETTING_BACKCHANNEL_LOGOUT_URI = "settings.client.backchannel-logout-uri";

    /** 前端通道登出地址；留空时 {@code SingleLogoutService} 回落到应用主页挂 {@code nexusiam_logout=1}。 */
    public static final String SETTING_FRONTCHANNEL_LOGOUT_URI = "settings.client.frontchannel-logout-uri";

    /**
     * 自定义 {@code ClientSettings} 键，值是 {@code nxi_app.jwt_config.subSource}。
     *
     * <p>自造键名而不是用 SAS 的规范名，因为 SAS 没有这个概念：它自己恒定用
     * {@code principal.getName()} 填 {@code sub}，由 {@code SecurityConfig.tokenCustomizer} 覆盖。</p>
     *
     * <p><b>镜像这一步是性能要求，不是整洁癖。</b>{@code sub} 出现在每一次令牌签发、
     * 每一次 /userinfo 与每一张登出令牌上，而 {@code TokenClaimService} 那条
     * 「每次签发查一遍 nxi_app」的路子（它自己的类注释说明那是为了让控制台改完立刻生效而刻意不缓存）
     * 不能被 {@code sub} 沿用。有了这个键，{@code OidcSubjectResolver.sourceOf} 就是一次内存读取。</p>
     */
    public static final String SETTING_SUB_SOURCE = "nexusiam.sub_source";

    /** 授权类型；留空时按协议取默认值 */
    public static final String CFG_GRANT_TYPES = "grantTypes";
    /**
     * 允许的 scope；留空时取 {@link #DEFAULT_SCOPES}。
     * OIDC / OAUTH2_PROXY 一律补 openid，配了 refresh_token 会自动补 offline_access。
     */
    public static final String CFG_SCOPES = "scopes";
    /** 客户端认证方式，仅支持 client_secret_basic / client_secret_post */
    public static final String CFG_CLIENT_AUTH_METHODS = "clientAuthenticationMethods";
    /** 访问令牌有效期（秒） */
    public static final String CFG_ACCESS_TOKEN_TTL_SECONDS = "accessTokenTtlSeconds";
    /** 刷新令牌有效期（秒） */
    public static final String CFG_REFRESH_TOKEN_TTL_SECONDS = "refreshTokenTtlSeconds";
    /** 授权码有效期（秒） */
    public static final String CFG_AUTHORIZATION_CODE_TTL_SECONDS = "authorizationCodeTtlSeconds";
    /** 设备码有效期（秒），仅授权类型为 urn:ietf:params:oauth:grant-type:device_code 时生效 */
    public static final String CFG_DEVICE_CODE_TTL_SECONDS = "deviceCodeTtlSeconds";
    /** 是否强制 PKCE */
    public static final String CFG_REQUIRE_PROOF_KEY = "requireProofKey";
    /** 是否要求用户授权同意页 */
    public static final String CFG_REQUIRE_CONSENT = "requireAuthorizationConsent";
    /**
     * id_token 追加声明名列表。
     *
     * <p>与 {@link #CFG_ACCESS_TOKEN_EXTRA_CLAIMS} 一样，这两个键<b>不进</b> SAS 的
     * {@code TokenSettings}：有效期由授权服务器自己执行，而声明内容是在签发那一刻
     * 由 {@code TokenClaimService} 从 {@code jwt_config} 里读出来拼进 claims 的。
     * 这里只负责在保存时校验名字认不认得 —— 存一个签发时无人认领的名字，
     * 界面上看着配好了，令牌里却什么都没有。</p>
     */
    public static final String CFG_ID_TOKEN_EXTRA_CLAIMS = "idTokenExtraClaims";
    /** access_token 追加声明名列表 */
    public static final String CFG_ACCESS_TOKEN_EXTRA_CLAIMS = "accessTokenExtraClaims";

    private static final int DEFAULT_ACCESS_TOKEN_TTL = 3_600;
    private static final int MIN_ACCESS_TOKEN_TTL = 60;
    private static final int MAX_ACCESS_TOKEN_TTL = 86_400;
    private static final int DEFAULT_REFRESH_TOKEN_TTL = 604_800;
    private static final int MIN_REFRESH_TOKEN_TTL = 600;
    private static final int MAX_REFRESH_TOKEN_TTL = 7_776_000;
    /**
     * 授权码上限为 10 分钟：RFC 6749 §4.1.2 要求授权码尽量短命，
     * 它是一次性凭据，有效期越长，被回调日志、浏览器历史或中间代理获取并重放的风险越高。
     * 下限 30 秒为慢网络与用户手动确认预留余量，更短会产生
     * 「页面仍在跳转、授权码已过期」这类无法定位原因的登录失败。
     */
    private static final int DEFAULT_AUTHORIZATION_CODE_TTL = 300;
    private static final int MIN_AUTHORIZATION_CODE_TTL = 30;
    private static final int MAX_AUTHORIZATION_CODE_TTL = 600;
    /**
     * 设备码有效期需覆盖用户在另一台设备上输入用户码的时间：上限 1 小时已覆盖电视、
     * 车载这类场景，更长会使一批未使用的码长期留在库中。
     * 下限 1 分钟是因为设备流程至少包含一次人工输入，短于此几乎必然在输入完成前过期。
     */
    private static final int DEFAULT_DEVICE_CODE_TTL = 600;
    private static final int MIN_DEVICE_CODE_TTL = 60;
    private static final int MAX_DEVICE_CODE_TTL = 3_600;

    private static final List<String> DEFAULT_SCOPES = List.of("openid", "profile", "email", "phone");
    private static final String SCOPE_OPENID = "openid";
    private static final String SCOPE_OFFLINE_ACCESS = "offline_access";

    /** RFC 6749 允许的 scope 字符集，与 RegisteredClient.Builder.validateScopes 保持一致 */
    private static final Pattern SCOPE_PATTERN = Pattern.compile("[\\x21\\x23-\\x5B\\x5D-\\x7E]+");

    private static final Map<String, AuthorizationGrantType> GRANT_TYPES = grantTypes();
    private static final Map<String, ClientAuthenticationMethod> AUTH_METHODS = authMethods();
    private static final Set<ClientAuthenticationMethod> DEFAULT_AUTH_METHODS = defaultAuthMethods();

    private final ObjectProvider<RegisteredClientRepository> repositoryProvider;
    private final JdbcTemplate jdbcTemplate;
    private final AppClientSecretEncoder secretEncoder;
    private final OidcClaimCatalog claimCatalog;

    public OidcClientRegistrar(ObjectProvider<RegisteredClientRepository> repositoryProvider,
                               JdbcTemplate jdbcTemplate,
                               PasswordEncoder passwordEncoder,
                               OidcClaimCatalog claimCatalog) {
        this.repositoryProvider = repositoryProvider;
        this.jdbcTemplate = jdbcTemplate;
        this.claimCatalog = claimCatalog;
        // 自己 new，不注册成 @Bean：SAS 的 OAuth2ConfigurerUtils.getOptionalBean 按类型取
        // 唯一的 PasswordEncoder，上下文里多出一个就会让整台授权服务器起不来
        this.secretEncoder = new AppClientSecretEncoder(passwordEncoder);
    }

    /**
     * 按应用当前状态重注册 OIDC 客户端；应用不再具备注册条件时改为注销。
     *
     * @param app                  已落库的应用（clientId、status、jwtConfig 都必须是最终值）
     * @param plainSecret          当前密钥明文，为 null 时视为无法注册并拒绝
     * @param previousSecretHash   轮换宽限期内的上一版密钥 sha256，可为 null
     * @param previousSecretExpire 上一版密钥的失效时间，可为 null
     */
    public void sync(AppEntity app, String plainSecret,
                     String previousSecretHash, LocalDateTime previousSecretExpire) {
        RegisteredClientRepository repository = repositoryProvider.getIfAvailable();
        if (repository == null) {
            log.warn("RegisteredClientRepository 未就绪，跳过应用 {} 的 OIDC 客户端注册", app.getCode());
            return;
        }
        AppProtocol protocol = AppProtocol.parse(app.getProtocol());
        if (!protocol.requiresClientCredential() || !AppService.STATUS_ACTIVE.equals(app.getStatus())) {
            remove(repository, app.getClientId());
            return;
        }
        String clientId = app.getClientId();
        if (!hasText(clientId)) {
            throw new BizException(ErrorCode.BAD_REQUEST,
                    "协议 " + protocol.name() + " 需要 client_id，但应用 " + app.getCode() + " 尚未分配");
        }

        Map<String, Object> config = protocolConfig(app);
        boolean publicClient = isPublicClient(config);

        if (!publicClient && !hasText(plainSecret)) {
            throw new BizException(ErrorCode.OPERATION_NOT_ALLOWED,
                    "应用 " + app.getCode() + " 没有可恢复的 client_secret 密文，无法注册 OIDC 客户端；"
                            + "请先在应用详情里轮换密钥");
        }

        RegisteredClient existing = repository.findByClientId(clientId);
        if (existing != null && !isOurs(existing)) {
            throw new BizException(ErrorCode.CONFLICT,
                    "client_id 与内置 OIDC 客户端冲突，请换一个: " + clientId);
        }

        Set<AuthorizationGrantType> grantTypes = resolveGrantTypes(config, protocol);
        Set<String> scopes = resolveScopes(config, grantTypes, protocol);
        List<String> redirectUris = concreteUris(config, AppService.CFG_REDIRECT_URIS);
        if (grantTypes.contains(AuthorizationGrantType.AUTHORIZATION_CODE) && redirectUris.isEmpty()) {
            throw new BizException(ErrorCode.BAD_REQUEST,
                    "授权码模式需要至少一个回调地址，且不能是 *.example.com 形式的通配地址："
                            + "授权服务器按完整字符串精确匹配，通配地址永远匹配不上");
        }
        if (publicClient && grantTypes.contains(AuthorizationGrantType.CLIENT_CREDENTIALS)) {
            throw new BizException(ErrorCode.BAD_REQUEST,
                    "公共客户端（认证方式为 none）不支持 client_credentials 授权类型："
                            + "该流程要求客户端认证，公共客户端没有密钥，登记上去也换不到令牌");
        }
        validateExtraClaims(app, config);

        RegisteredClient.Builder builder = existing == null
                ? RegisteredClient.withId(CodecUtils.uuid()).clientIdIssuedAt(Instant.now())
                : RegisteredClient.from(existing);
        builder.clientId(clientId)
                .clientName(hasText(app.getName()) ? app.getName() : clientId)
                .clientSecret(publicClient ? null
                        : secretEncoder.encodeRotating(plainSecret, previousSecretHash, previousSecretExpire))
                .clientSecretExpiresAt(null)
                .clientSettings(clientSettings(app, config, publicClient))
                .tokenSettings(tokenSettings(config));
        Set<ClientAuthenticationMethod> authMethods = resolveAuthMethods(config);
        List<String> postLogoutUris = concreteUris(config, AppService.CFG_POST_LOGOUT_URIS);
        builder.authorizationGrantTypes(values -> {
            values.clear();
            values.addAll(grantTypes);
        });
        builder.clientAuthenticationMethods(values -> {
            values.clear();
            values.addAll(authMethods);
        });
        builder.scopes(values -> {
            values.clear();
            values.addAll(scopes);
        });
        builder.redirectUris(values -> {
            values.clear();
            values.addAll(redirectUris);
        });
        builder.postLogoutRedirectUris(values -> {
            values.clear();
            values.addAll(postLogoutUris);
        });

        try {
            repository.save(builder.build());
        } catch (IllegalArgumentException e) {
            throw new BizException(ErrorCode.BAD_REQUEST, "OIDC 客户端参数非法: " + e.getMessage());
        }
        log.info("已同步应用 {} 的 OIDC 注册客户端 clientId={}, grantTypes={}, scopes={}, publicClient={}",
                app.getCode(), clientId, grantTypes, scopes, publicClient);
    }

    /** 注销注册客户端，连同它名下的授权与同意记录。不是本服务写下的行一律不动。 */
    public void remove(String clientId) {
        RegisteredClientRepository repository = repositoryProvider.getIfAvailable();
        if (repository == null) {
            log.warn("RegisteredClientRepository 未就绪，跳过注销 OIDC 客户端 {}", clientId);
            return;
        }
        remove(repository, clientId);
    }

    private void remove(RegisteredClientRepository repository, String clientId) {
        if (!hasText(clientId)) {
            return;
        }
        RegisteredClient existing = repository.findByClientId(clientId);
        if (existing == null) {
            return;
        }
        if (!isOurs(existing)) {
            log.warn("client_id {} 对应的注册客户端不是本服务写入的（缺少 {} 标记），保留不动",
                    clientId, SETTING_APP_ID);
            return;
        }
        String id = existing.getId();
        // 授权服务器没有删除接口，只能直连表；授权与同意记录一并清掉，
        // 否则应用删除后它的刷新令牌还躺在 oauth2_authorization 里
        jdbcTemplate.update("DELETE FROM oauth2_authorization WHERE registered_client_id = ?", id);
        jdbcTemplate.update("DELETE FROM oauth2_authorization_consent WHERE registered_client_id = ?", id);
        jdbcTemplate.update("DELETE FROM oauth2_registered_client WHERE id = ?", id);
        log.info("已注销 OIDC 客户端 clientId={}", clientId);
    }

    private static boolean isOurs(RegisteredClient client) {
        return client.getClientSettings().getSettings().get(SETTING_APP_ID) != null;
    }

    private Map<String, Object> protocolConfig(AppEntity app) {
        Map<String, Object> config = new LinkedHashMap<>(JsonUtils.toMap(app.getJwtConfig()));
        config.remove(AppService.CREDENTIAL_KEY);
        return config;
    }

    private ClientSettings clientSettings(AppEntity app, Map<String, Object> config, boolean publicClient) {
        ClientSettings.Builder builder = ClientSettings.builder()
                .requireProofKey(publicClient || boolOf(config, CFG_REQUIRE_PROOF_KEY, false))
                .requireAuthorizationConsent(boolOf(config, CFG_REQUIRE_CONSENT, true));
        builder.setting(SETTING_APP_ID, String.valueOf(app.getId()));
        putIfPresent(builder, SETTING_BACKCHANNEL_LOGOUT_URI, config, AppService.CFG_BACKCHANNEL_LOGOUT_URI);
        putIfPresent(builder, SETTING_FRONTCHANNEL_LOGOUT_URI, config, AppService.CFG_FRONTCHANNEL_LOGOUT_URI);
        putIfPresent(builder, SETTING_SUB_SOURCE, config, AppService.CFG_SUB_SOURCE);
        return builder.build();
    }

    private static void putIfPresent(ClientSettings.Builder builder, String settingKey,
                                     Map<String, Object> config, String configKey) {
        Object raw = config.get(configKey);
        if (raw instanceof String value && hasText(value)) {
            builder.setting(settingKey, value.trim());
        }
    }

    private TokenSettings tokenSettings(Map<String, Object> config) {
        return TokenSettings.builder()
                .accessTokenTimeToLive(Duration.ofSeconds(secondsOf(config, CFG_ACCESS_TOKEN_TTL_SECONDS,
                        DEFAULT_ACCESS_TOKEN_TTL, MIN_ACCESS_TOKEN_TTL, MAX_ACCESS_TOKEN_TTL, "访问令牌有效期")))
                .refreshTokenTimeToLive(Duration.ofSeconds(secondsOf(config, CFG_REFRESH_TOKEN_TTL_SECONDS,
                        DEFAULT_REFRESH_TOKEN_TTL, MIN_REFRESH_TOKEN_TTL, MAX_REFRESH_TOKEN_TTL, "刷新令牌有效期")))
                // 这两项必须显式写：SAS 自带默认值（各 5 分钟），不设置的话
                // jwt_config 里填多久都不生效，而应用详情里看不出任何异常
                .authorizationCodeTimeToLive(Duration.ofSeconds(secondsOf(config, CFG_AUTHORIZATION_CODE_TTL_SECONDS,
                        DEFAULT_AUTHORIZATION_CODE_TTL, MIN_AUTHORIZATION_CODE_TTL,
                        MAX_AUTHORIZATION_CODE_TTL, "授权码有效期")))
                .deviceCodeTimeToLive(Duration.ofSeconds(secondsOf(config, CFG_DEVICE_CODE_TTL_SECONDS,
                        DEFAULT_DEVICE_CODE_TTL, MIN_DEVICE_CODE_TTL,
                        MAX_DEVICE_CODE_TTL, "设备码有效期")))
                .reuseRefreshTokens(false)
                .build();
    }

    /**
     * 校验两组追加声明名。
     *
     * <p>「只增不减」的语义决定了默认下发的声明不接受再次配置：勾选与否都不改变签发结果，
     * 但应用详情会显示为「该应用配置了 sub」，使管理员误判取消勾选即可移除该声明。
     * 控制台下拉框不提供这些名字，只有直连 API 的调用方能写出这种配置，因此在保存期拒绝。</p>
     *
     * <p>这批声明并不都恒定出现，拒绝消息必须把两种情况都说清楚：{@code sub}、{@code uuid}、租户、
     * 角色、组、组织、委派由 {@code tokenCustomizer} 显式注入，两种令牌里恒在；
     * 另六个标准声明取决于客户端本次取得的 scope，按 {@code SecurityConfig.releasesStandard}
     * 那一份判定在 id_token、access_token 与 {@code /userinfo} 三处同时放行。
     * 仅表述为「恒定发送」时，配置 {@code accessTokenExtraClaims} 的调用方会误判邮箱需要自行追加，
     * 而该声明已经存在，追加只会产生一个无法修改的同名键。</p>
     *
     * <p>第三条拒绝是令牌类型：{@code permissions} 这类只限一种令牌的声明配置在另一种上，
     * 同样可以保存，但签发时无消费方。三条拒绝的理由一致：界面显示配置成功而令牌中不含该声明，
     * 且该故障无法从界面判断原因。</p>
     */
    private void validateExtraClaims(AppEntity app, Map<String, Object> config) {
        extraClaims(app, config, CFG_ID_TOKEN_EXTRA_CLAIMS, "id_token 追加声明",
                OidcClaimCatalog.TOKEN_TYPE_ID_TOKEN);
        extraClaims(app, config, CFG_ACCESS_TOKEN_EXTRA_CLAIMS, "access_token 追加声明",
                OidcClaimCatalog.TOKEN_TYPE_ACCESS_TOKEN);
    }

    private void extraClaims(AppEntity app, Map<String, Object> config, String key, String label, String tokenType) {
        List<String> requested = claimNames(config.get(key));
        if (requested.isEmpty()) {
            return;
        }
        // 自定义属性是租户私有的，词表必须按应用的租户取：
        // 拿平台租户的词表校验，会把本租户合法的成本中心一类属性判成非法
        Map<String, OidcClaimOption> supported = index(claimCatalog.selectable(app.getTenantId()));
        List<String> issuerOwned = requested.stream()
                .filter(OidcClaimCatalog::isDefaultClaim)
                .toList();
        if (!issuerOwned.isEmpty()) {
            throw new BizException(ErrorCode.BAD_REQUEST,
                    label + " " + issuerOwned + " 由签发器自己决定，配在这里不会有任何效果，请从配置里去掉："
                            + "sub、uuid、tenant_id、roles 这类恒在两种令牌里；"
                            + "preferred_username、name、email、phone_number、picture、locale 六个"
                            + "取决于客户端本次取得的 scope，已经在 id_token、access_token 与 /userinfo "
                            + "三处按同一份判定放行，追加它们只会多出一个改不动的同名键。"
                            + "这里只能填追加的声明，可用取值 " + supported.keySet());
        }
        List<String> unknown = requested.stream()
                .filter(name -> !supported.containsKey(name))
                .toList();
        if (!unknown.isEmpty()) {
            throw new BizException(ErrorCode.BAD_REQUEST,
                    label + " " + unknown + " 不是可追加的声明，可用取值 " + supported.keySet());
        }
        // 只限一种令牌的声明配在另一种上，存得下、签发时没人认领，现象只是「令牌里少一个字段」。
        // 与上面两条同一类静默失效，所以同样在保存时就点名拒绝。
        List<String> wrongToken = requested.stream()
                .map(supported::get)
                .filter(option -> option != null && !option.appliesTo(tokenType))
                .map(option -> option.claim() + "（只能配在 " + option.tokenType() + " 追加声明里）")
                .toList();
        if (!wrongToken.isEmpty()) {
            throw new BizException(ErrorCode.BAD_REQUEST,
                    label + " " + wrongToken + " 配在这种令牌上不会有任何效果，请移到对应的一栏或去掉");
        }
    }

    private static Map<String, OidcClaimOption> index(List<OidcClaimOption> options) {
        Map<String, OidcClaimOption> map = new LinkedHashMap<>();
        for (OidcClaimOption option : options) {
            map.put(option.claim(), option);
        }
        return map;
    }

    private Set<AuthorizationGrantType> resolveGrantTypes(Map<String, Object> config, AppProtocol protocol) {
        List<String> requested = stringList(config.get(CFG_GRANT_TYPES));
        if (requested.isEmpty()) {
            // API 是机器对机器调用，没有用户参与，授权码模式对它没有意义
            requested = protocol == AppProtocol.API
                    ? List.of(AuthorizationGrantType.CLIENT_CREDENTIALS.getValue())
                    : List.of(AuthorizationGrantType.AUTHORIZATION_CODE.getValue(),
                    AuthorizationGrantType.REFRESH_TOKEN.getValue());
        }
        Set<AuthorizationGrantType> resolved = new LinkedHashSet<>();
        for (String raw : requested) {
            AuthorizationGrantType grantType = GRANT_TYPES.get(raw.trim().toLowerCase());
            if (grantType == null) {
                throw new BizException(ErrorCode.BAD_REQUEST,
                        "不支持的授权类型: " + raw + "，可选 " + GRANT_TYPES.keySet());
            }
            resolved.add(grantType);
        }
        return resolved;
    }

    private Set<String> resolveScopes(Map<String, Object> config, Set<AuthorizationGrantType> grantTypes,
                                      AppProtocol protocol) {
        List<String> requested = stringList(config.get(CFG_SCOPES));
        Set<String> scopes = new LinkedHashSet<>(requested.isEmpty() ? DEFAULT_SCOPES : requested);
        if (protocol == AppProtocol.OIDC || protocol == AppProtocol.OAUTH2_PROXY) {
            // openid 是这两个协议的定义性 scope：缺少它授权码流程仍可完成，
            // 但令牌响应中不含 id_token，接入方的 OIDC 客户端库会抛异常，界面无法显示原因。
            // 多下发一个允许的 scope 不会使任何客户端失效，少下发会，因此这里无条件补上。
            scopes.add(SCOPE_OPENID);
        }
        if (grantTypes.contains(AuthorizationGrantType.REFRESH_TOKEN)) {
            // offline_access 的定义是「客户端请求刷新令牌」，配置了 refresh_token 即补上，
            // 避免管理员漏填导致客户端取不到刷新令牌
            scopes.add(SCOPE_OFFLINE_ACCESS);
        }
        for (String scope : scopes) {
            if (!SCOPE_PATTERN.matcher(scope).matches()) {
                throw new BizException(ErrorCode.BAD_REQUEST, "非法的 scope: " + scope);
            }
        }
        return scopes;
    }

    private Set<ClientAuthenticationMethod> resolveAuthMethods(Map<String, Object> config) {
        List<String> requested = stringList(config.get(CFG_CLIENT_AUTH_METHODS));
        if (requested.isEmpty()) {
            return new LinkedHashSet<>(DEFAULT_AUTH_METHODS);
        }
        Set<ClientAuthenticationMethod> resolved = new LinkedHashSet<>();
        for (String raw : requested) {
            ClientAuthenticationMethod method = AUTH_METHODS.get(raw.trim().toLowerCase());
            if (method == null) {
                throw new BizException(ErrorCode.BAD_REQUEST,
                        "不支持的客户端认证方式: " + raw + "，可选 " + AUTH_METHODS.keySet()
                                + "；client_secret_jwt / private_key_jwt / tls_client_auth 需要另外采集"
                                + "签名密钥与证书，登记进去也认证不上");
            }
            resolved.add(method);
        }
        if (resolved.contains(ClientAuthenticationMethod.NONE) && resolved.size() > 1) {
            throw new BizException(ErrorCode.BAD_REQUEST,
                    "客户端认证方式 none（公共客户端）不能与 client_secret_basic / client_secret_post 混用："
                            + "公共客户端没有密钥，混用会让授权服务器在认证时走错分支");
        }
        return resolved;
    }

    /**
     * 取出能用的回调地址。{@code AppService} 允许 {@code *.example.com} 形式的通配后缀，
     * 但授权服务器只做完整字符串比对，通配地址注册进去等于永远匹配不上，所以在这里剔掉；
     * 剔完为空又选了授权码模式时，上面会明确拒绝，而不是注册一个用不了的客户端。
     */
    private List<String> concreteUris(Map<String, Object> config, String key) {
        return stringList(config.get(key)).stream()
                .filter(uri -> !uri.startsWith("*."))
                .distinct()
                .toList();
    }

    /**
     * 收录的授权类型必须是 SAS 真的能换出令牌的那几种。
     *
     * <p>刻意不收录 <b>password</b>：SAS 1.0 起就移除了它的 AuthenticationProvider。</p>
     *
     * <p>同样刻意不收录 <b>jwt-bearer</b>（RFC 7523）：SAS 1.3.3 的
     * {@code OAuth2TokenEndpointConfigurer} 注册的转换器与 provider 只有
     * authorization_code / refresh_token / client_credentials / device_code / token-exchange 五种，
     * 不含 jwt-bearer。登记上去只会得到一个必然回 {@code unsupported_grant_type} 的客户端，
     * 而界面上看不出它不可用。历史配置里若还留着它，{@link #resolveGrantTypes}
     * 会在保存时明确拒绝并列出可选值，与 password 同一条路径。</p>
     *
     * <p><b>token-exchange（RFC 8693）保留</b>：{@code OAuth2TokenExchangeAuthenticationConverter}
     * 与 {@code OAuth2TokenExchangeAuthenticationProvider} 在同一个配置器里都是无条件创建的。</p>
     *
     * <p>注意这里的 JWT_BEARER 与 {@code nhi} 包里的 {@code JWT_BEARER} 不是一回事：
     * 后者是 Agent 的凭证形态，由 {@code NhiJwtVerifier} 自己验签，与授权服务器的 grant type 无关。</p>
     */
    private static Map<String, AuthorizationGrantType> grantTypes() {
        Map<String, AuthorizationGrantType> map = new LinkedHashMap<>();
        map.put("authorization_code", AuthorizationGrantType.AUTHORIZATION_CODE);
        map.put("refresh_token", AuthorizationGrantType.REFRESH_TOKEN);
        map.put("client_credentials", AuthorizationGrantType.CLIENT_CREDENTIALS);
        map.put("device_code", AuthorizationGrantType.DEVICE_CODE);
        map.put(AuthorizationGrantType.DEVICE_CODE.getValue(), AuthorizationGrantType.DEVICE_CODE);
        map.put("token_exchange", AuthorizationGrantType.TOKEN_EXCHANGE);
        map.put("token-exchange", AuthorizationGrantType.TOKEN_EXCHANGE);
        map.put(AuthorizationGrantType.TOKEN_EXCHANGE.getValue(), AuthorizationGrantType.TOKEN_EXCHANGE);
        // 不用 Map.copyOf：它会打乱 LinkedHashMap 的顺序，拒绝消息里那份「可选 …」就变成每次启动都不一样
        return Collections.unmodifiableMap(map);
    }

    private static Map<String, ClientAuthenticationMethod> authMethods() {
        Map<String, ClientAuthenticationMethod> map = new LinkedHashMap<>();
        map.put(ClientAuthenticationMethod.CLIENT_SECRET_BASIC.getValue(), ClientAuthenticationMethod.CLIENT_SECRET_BASIC);
        map.put(ClientAuthenticationMethod.CLIENT_SECRET_POST.getValue(), ClientAuthenticationMethod.CLIENT_SECRET_POST);
        map.put(ClientAuthenticationMethod.NONE.getValue(), ClientAuthenticationMethod.NONE);
        return Collections.unmodifiableMap(map);
    }

    private static Set<ClientAuthenticationMethod> defaultAuthMethods() {
        Set<ClientAuthenticationMethod> set = new LinkedHashSet<>();
        set.add(ClientAuthenticationMethod.CLIENT_SECRET_BASIC);
        set.add(ClientAuthenticationMethod.CLIENT_SECRET_POST);
        return Collections.unmodifiableSet(set);
    }

    /**
     * 判断协议参数是否指定了公共客户端（认证方式仅为 {@code none}）。
     *
     * <p>公共客户端没有密钥，令牌端点靠 PKCE 的 {@code code_verifier} 证明「换令牌的人就是发起授权的人」。
     * 典型场景：SPA、移动端原生应用、CLI 工具等无法安全保管密钥的客户端。</p>
     */
    public static boolean isPublicClient(Map<String, Object> config) {
        List<String> methods = stringList(config.get(CFG_CLIENT_AUTH_METHODS));
        return methods.size() == 1 && "none".equalsIgnoreCase(methods.get(0).trim());
    }

    private static List<String> stringList(Object value) {
        if (!(value instanceof Collection<?> collection)) {
            return List.of();
        }
        return collection.stream()
                .filter(String.class::isInstance)
                .map(item -> ((String) item).trim())
                .filter(OidcClientRegistrar::hasText)
                .toList();
    }

    /**
     * 读出 {@code jwt_config} 里的一组追加声明名：去空白、去重、保持管理员填的顺序。
     *
     * <p>之所以是 public：签发令牌时读这两个键的是 {@code auth} 模块的 {@code TokenClaimService}，
     * 保存时校验的是本类。分别实现解析会在去重与 trim 上分家，
     * 产生保存得下、签发不出的配置，表现为令牌里少一个声明。</p>
     */
    public static List<String> claimNames(Object value) {
        return stringList(value).stream().distinct().toList();
    }

    private static boolean boolOf(Map<String, Object> config, String key, boolean defaultValue) {
        return switch (config.get(key)) {
            case Boolean value -> value;
            case String value when hasText(value) -> Boolean.parseBoolean(value.trim());
            case null, default -> defaultValue;
        };
    }

    private static int secondsOf(Map<String, Object> config, String key,
                                 int defaultValue, int min, int max, String label) {
        Object value = config.get(key);
        if (value == null || (value instanceof String text && !hasText(text))) {
            return defaultValue;
        }
        int seconds;
        try {
            seconds = value instanceof Number number ? number.intValue() : Integer.parseInt(value.toString().trim());
        } catch (NumberFormatException e) {
            throw new BizException(ErrorCode.BAD_REQUEST, label + "必须是整数秒: " + value);
        }
        if (seconds < min || seconds > max) {
            throw new BizException(ErrorCode.BAD_REQUEST,
                    label + "允许范围是 " + min + " 到 " + max + " 秒，当前为 " + seconds);
        }
        return seconds;
    }

    private static boolean hasText(String value) {
        return value != null && !value.isBlank();
    }
}
