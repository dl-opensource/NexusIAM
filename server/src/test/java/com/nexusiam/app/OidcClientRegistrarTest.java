package com.nexusiam.app;

import com.nexusiam.app.entity.AppEntity;
import com.nexusiam.app.oidc.OidcClaimCatalog;
import com.nexusiam.app.service.AppService;
import com.nexusiam.app.service.OidcClientRegistrar;
import com.nexusiam.app.support.AppClientSecretEncoder;
import com.nexusiam.common.api.BizException;
import com.nexusiam.common.api.ErrorCode;
import com.nexusiam.common.util.JsonUtils;
import com.nexusiam.identity.entity.UserAttrSchemaEntity;
import com.nexusiam.identity.service.UserAttributeService;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;
import org.junit.jupiter.params.provider.ValueSource;
import org.mockito.ArgumentCaptor;
import org.springframework.beans.factory.ObjectProvider;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.security.oauth2.core.AuthorizationGrantType;
import org.springframework.security.oauth2.core.ClientAuthenticationMethod;
import org.springframework.security.oauth2.server.authorization.client.RegisteredClient;
import org.springframework.security.oauth2.server.authorization.client.RegisteredClientRepository;
import org.springframework.security.oauth2.server.authorization.settings.ClientSettings;
import org.springframework.security.oauth2.server.authorization.settings.TokenSettings;

import java.time.Duration;
import java.util.Arrays;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.times;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.verifyNoInteractions;
import static org.mockito.Mockito.when;

/**
 * 注册客户端同步规则的纯单元测试：不加载 Spring 上下文、不连数据库。
 */
class OidcClientRegistrarTest {

    private static final String SECRET = "plain-client-secret";

    private RegisteredClientRepository repository;
    private JdbcTemplate jdbcTemplate;
    private OidcClientRegistrar registrar;

    @BeforeEach
    @SuppressWarnings("unchecked")
    void setUp() {
        repository = mock(RegisteredClientRepository.class);
        jdbcTemplate = mock(JdbcTemplate.class);
        ObjectProvider<RegisteredClientRepository> provider = mock(ObjectProvider.class);
        when(provider.getIfAvailable()).thenReturn(repository);
        // 词表用真实实例，只有租户自定义属性这一份数据是 mock 的：
        // 声明校验规则本身是被断言对象，不能一并 mock
        UserAttributeService attributeService = mock(UserAttributeService.class);
        when(attributeService.activeSchemas(1L))
                .thenReturn(List.of(attribute("cost_center", "成本中心", 0), attribute("id_card_no", "身份证号", 1)));
        registrar = new OidcClientRegistrar(provider, jdbcTemplate, mock(PasswordEncoder.class),
                new OidcClaimCatalog(attributeService));
    }

    private static UserAttrSchemaEntity attribute(String key, String label, int masked) {
        UserAttrSchemaEntity schema = new UserAttrSchemaEntity();
        schema.setTenantId(1L);
        schema.setFieldKey(key);
        schema.setFieldLabel(label);
        schema.setMasked(masked);
        schema.setStatus("ACTIVE");
        return schema;
    }

    private AppEntity app(String protocol, Map<String, Object> config) {
        AppEntity entity = new AppEntity();
        entity.setId(42L);
        entity.setTenantId(1L);
        entity.setCode("crm-web");
        entity.setName("CRM 门户");
        entity.setProtocol(protocol);
        entity.setStatus("ACTIVE");
        entity.setClientId("nxi_crm");
        entity.setJwtConfig(config == null ? null : JsonUtils.toJson(config));
        return entity;
    }

    private Map<String, Object> oidcConfig(String... redirectUris) {
        Map<String, Object> config = new LinkedHashMap<>();
        if (redirectUris.length > 0) {
            config.put("redirectUris", List.of(redirectUris));
        }
        return config;
    }

    private RegisteredClient saved() {
        ArgumentCaptor<RegisteredClient> captor = ArgumentCaptor.forClass(RegisteredClient.class);
        verify(repository).save(captor.capture());
        return captor.getValue();
    }

    @Test
    @DisplayName("OIDC 应用按默认值注册，appId 写进 ClientSettings 作为归属标记")
    void registersWithDefaults() {
        registrar.sync(app("OIDC", oidcConfig("https://crm.example.com/callback")), SECRET, null, null);

        RegisteredClient client = saved();
        assertEquals("nxi_crm", client.getClientId());
        assertEquals("CRM 门户", client.getClientName());
        assertEquals(Set.of(AuthorizationGrantType.AUTHORIZATION_CODE, AuthorizationGrantType.REFRESH_TOKEN),
                client.getAuthorizationGrantTypes());
        assertEquals(Set.of("https://crm.example.com/callback"), client.getRedirectUris());
        // refresh_token 在册即补 offline_access，避免管理员漏填后客户端取不到刷新令牌
        assertTrue(client.getScopes().containsAll(Set.of("openid", "profile", "email", "phone", "offline_access")));
        assertEquals(Set.of(ClientAuthenticationMethod.CLIENT_SECRET_BASIC,
                ClientAuthenticationMethod.CLIENT_SECRET_POST), client.getClientAuthenticationMethods());
        assertEquals("42", client.getClientSettings().getSettings().get(OidcClientRegistrar.SETTING_APP_ID));
        assertTrue(client.getClientSettings().isRequireAuthorizationConsent());
    }

    @Test
    @DisplayName("sub 来源镜像进 ClientSettings：签发路径因此不查库")
    void subSourceIsMirroredIntoClientSettings() {
        Map<String, Object> config = oidcConfig("https://crm.example.com/callback");
        config.put(AppService.CFG_SUB_SOURCE, "UUID");

        registrar.sync(app("OIDC", config), SECRET, null, null);

        assertEquals("UUID", saved().getClientSettings().getSettings()
                        .get(OidcClientRegistrar.SETTING_SUB_SOURCE),
                "OidcSubjectResolver.sourceOf 只读 ClientSettings，不查 nxi_app。镜像缺失时，"
                        + "管理员在界面上选择的取值永远不生效，而令牌仍签发、通知仍记为成功，现场无任何异常");
    }

    @Test
    @DisplayName("未配置 sub 来源时不写该键：默认档表现为缺键，不是一项需要维护的配置")
    void anUnsetSubSourceIsNotMirroredAsAKey() {
        registrar.sync(app("OIDC", oidcConfig("https://crm.example.com/callback")), SECRET, null, null);

        assertFalse(saved().getClientSettings().getSettings()
                        .containsKey(OidcClientRegistrar.SETTING_SUB_SOURCE),
                "写出一个值为 ID 的键会使应用详情显示为「该应用配置了默认档」，"
                        + "而 sourceOf 本身就把缺键按默认档处理");
    }

    @Test
    @DisplayName("API 协议默认使用 client_credentials，无用户参与时不要求回调地址")
    void apiProtocolDefaultsToClientCredentials() {
        registrar.sync(app("API", null), SECRET, null, null);

        assertEquals(Set.of(AuthorizationGrantType.CLIENT_CREDENTIALS), saved().getAuthorizationGrantTypes());
    }

    @Test
    @DisplayName("显式填写 scopes 漏掉 openid 时补回：缺少它授权码流程仍可完成，但令牌响应中不含 id_token")
    void openidIsGuaranteedForOidcProtocol() {
        Map<String, Object> config = oidcConfig("https://crm.example.com/callback");
        config.put("scopes", List.of("crm.read"));

        registrar.sync(app("OIDC", config), SECRET, null, null);

        assertEquals(Set.of("crm.read", "openid", "offline_access"), saved().getScopes());
    }

    @Test
    @DisplayName("API 协议不是 OIDC，不强制加入 openid；没有 refresh_token 也不补 offline_access")
    void apiProtocolKeepsOnlyRequestedScopes() {
        Map<String, Object> config = new LinkedHashMap<>();
        config.put("scopes", List.of("crm.read"));

        registrar.sync(app("API", config), SECRET, null, null);

        assertEquals(Set.of("crm.read"), saved().getScopes());
    }

    @Test
    @DisplayName("通配回调地址被剔除：授权服务器只做完整字符串比对，注册后永远无法匹配")
    void wildcardRedirectUrisAreDropped() {
        registrar.sync(app("OIDC", oidcConfig("https://crm.example.com/callback", "*.example.com")),
                SECRET, null, null);

        assertEquals(Set.of("https://crm.example.com/callback"), saved().getRedirectUris());
    }

    @Test
    @DisplayName("授权码模式没有任何可用回调地址时明确拒绝，而不是注册一个不可用的客户端")
    void authorizationCodeWithoutRedirectUriRejected() {
        BizException onlyWildcards = assertThrows(BizException.class,
                () -> registrar.sync(app("OIDC", oidcConfig("*.example.com")), SECRET, null, null));
        assertEquals(ErrorCode.BAD_REQUEST.getCode(), onlyWildcards.getCode());
        assertTrue(onlyWildcards.getMessage().contains("通配"));

        assertThrows(BizException.class, () -> registrar.sync(app("OIDC", null), SECRET, null, null));
        verify(repository, never()).save(any());
    }

    @Test
    @DisplayName("未识别的授权类型与认证方式均被拒绝，消息中给出可选项")
    void unknownGrantTypeAndAuthMethodRejected() {
        Map<String, Object> config = oidcConfig("https://crm.example.com/callback");
        config.put("grantTypes", List.of("password"));
        BizException grantType = assertThrows(BizException.class,
                () -> registrar.sync(app("OIDC", config), SECRET, null, null));
        assertTrue(grantType.getMessage().contains("不支持的授权类型"));
        assertTrue(grantType.getMessage().contains("authorization_code"));

        Map<String, Object> authMethod = oidcConfig("https://crm.example.com/callback");
        authMethod.put("clientAuthenticationMethods", List.of("private_key_jwt"));
        BizException method = assertThrows(BizException.class,
                () -> registrar.sync(app("OIDC", authMethod), SECRET, null, null));
        assertTrue(method.getMessage().contains("不支持的客户端认证方式"));
        verify(repository, never()).save(any());
    }

    @Test
    @DisplayName("四个令牌有效期各有出厂默认值，且都覆盖 SAS 自身的默认值")
    void tokenTtlDefaults() {
        registrar.sync(app("OIDC", oidcConfig("https://crm.example.com/callback")), SECRET, null, null);

        TokenSettings settings = saved().getTokenSettings();
        // SAS 的内置默认是访问令牌 5 分钟、刷新令牌 60 分钟，与本项目的出厂值不同：
        // 不显式设置时，界面显示的默认值与实际签发的令牌有效期不一致
        assertEquals(Duration.ofSeconds(3_600), settings.getAccessTokenTimeToLive());
        assertEquals(Duration.ofSeconds(604_800), settings.getRefreshTokenTimeToLive());
        assertEquals(Duration.ofSeconds(300), settings.getAuthorizationCodeTimeToLive());
        assertEquals(Duration.ofSeconds(600), settings.getDeviceCodeTimeToLive());
        assertFalse(settings.isReuseRefreshTokens());
    }

    @Test
    @DisplayName("四个有效期均取自配置，刷新令牌仍然一次性使用")
    void tokenTtlHonoursConfiguredValues() {
        Map<String, Object> config = oidcConfig("https://crm.example.com/callback");
        config.put("accessTokenTtlSeconds", 7_200);
        config.put("refreshTokenTtlSeconds", 86_400);
        config.put("authorizationCodeTtlSeconds", 45);
        config.put("deviceCodeTtlSeconds", 1_800);

        registrar.sync(app("OIDC", config), SECRET, null, null);

        TokenSettings settings = saved().getTokenSettings();
        assertEquals(Duration.ofSeconds(7_200), settings.getAccessTokenTimeToLive());
        assertEquals(Duration.ofSeconds(86_400), settings.getRefreshTokenTimeToLive());
        assertEquals(Duration.ofSeconds(45), settings.getAuthorizationCodeTimeToLive());
        assertEquals(Duration.ofSeconds(1_800), settings.getDeviceCodeTimeToLive());
        assertFalse(settings.isReuseRefreshTokens());
    }

    @ParameterizedTest
    @CsvSource({
            "accessTokenTtlSeconds, 60",
            "accessTokenTtlSeconds, 86400",
            "refreshTokenTtlSeconds, 600",
            "refreshTokenTtlSeconds, 7776000",
            "authorizationCodeTtlSeconds, 30",
            "authorizationCodeTtlSeconds, 600",
            "deviceCodeTtlSeconds, 60",
            "deviceCodeTtlSeconds, 3600",
    })
    @DisplayName("上下边界本身是合法值：取值区间为闭区间，差一秒即拒绝会把边界配置判为非法")
    void tokenTtlBoundariesAccepted(String key, int seconds) {
        Map<String, Object> config = oidcConfig("https://crm.example.com/callback");
        config.put(key, seconds);

        registrar.sync(app("OIDC", config), SECRET, null, null);

        assertEquals(Duration.ofSeconds(seconds), ttlOf(saved().getTokenSettings(), key));
    }

    @ParameterizedTest
    @CsvSource({
            "accessTokenTtlSeconds, 30, 访问令牌有效期",
            "accessTokenTtlSeconds, 31536000, 访问令牌有效期",
            "refreshTokenTtlSeconds, 60, 刷新令牌有效期",
            "refreshTokenTtlSeconds, 31536000, 刷新令牌有效期",
            "authorizationCodeTtlSeconds, 5, 授权码有效期",
            "authorizationCodeTtlSeconds, 3600, 授权码有效期",
            "deviceCodeTtlSeconds, 10, 设备码有效期",
            "deviceCodeTtlSeconds, 86400, 设备码有效期",
    })
    @DisplayName("有效期超出范围时拒绝，避免签出十年不过期的访问令牌或一分钟内即失效的授权码")
    void tokenTtlOutOfRangeRejected(String key, int seconds, String label) {
        Map<String, Object> config = oidcConfig("https://crm.example.com/callback");
        config.put(key, seconds);

        BizException e = assertThrows(BizException.class,
                () -> registrar.sync(app("OIDC", config), SECRET, null, null));

        assertEquals(ErrorCode.BAD_REQUEST.getCode(), e.getCode());
        assertTrue(e.getMessage().contains(label), e.getMessage());
        assertTrue(e.getMessage().contains("允许范围是"), e.getMessage());
        verify(repository, never()).save(any());
    }

    @ParameterizedTest
    @CsvSource({
            "authorizationCodeTtlSeconds, 五分钟, 授权码有效期",
            "deviceCodeTtlSeconds, 600.5, 设备码有效期",
    })
    @DisplayName("有效期不是整数秒时拒绝，消息里带上原值")
    void tokenTtlMustBeIntegerSeconds(String key, String value, String label) {
        Map<String, Object> config = oidcConfig("https://crm.example.com/callback");
        config.put(key, value);

        BizException e = assertThrows(BizException.class,
                () -> registrar.sync(app("OIDC", config), SECRET, null, null));

        assertTrue(e.getMessage().contains(label + "必须是整数秒"), e.getMessage());
        assertTrue(e.getMessage().contains(value), e.getMessage());
    }

    private static Duration ttlOf(TokenSettings settings, String key) {
        return switch (key) {
            case "accessTokenTtlSeconds" -> settings.getAccessTokenTimeToLive();
            case "refreshTokenTtlSeconds" -> settings.getRefreshTokenTimeToLive();
            case "authorizationCodeTtlSeconds" -> settings.getAuthorizationCodeTimeToLive();
            case "deviceCodeTtlSeconds" -> settings.getDeviceCodeTimeToLive();
            default -> throw new AssertionError("测试里出现了未登记的有效期键: " + key);
        };
    }

    @Test
    @DisplayName("拒绝client_id 与内置客户端冲突时：否则一次删除应用即可使控制台自身会话失效")
    void refusesToTouchForeignClient() {
        when(repository.findByClientId("nxi_console")).thenReturn(RegisteredClient.withId("internal")
                .clientId("nxi_console")
                .clientName("NexusIAM 控制台")
                .scope("openid")
                .authorizationGrantType(AuthorizationGrantType.AUTHORIZATION_CODE)
                .redirectUri("http://localhost:5173/oauth2/callback")
                .build());
        AppEntity entity = app("OIDC", oidcConfig("https://crm.example.com/callback"));
        entity.setClientId("nxi_console");

        BizException e = assertThrows(BizException.class, () -> registrar.sync(entity, SECRET, null, null));
        assertEquals(ErrorCode.CONFLICT.getCode(), e.getCode());
        verify(repository, never()).save(any());
    }

    @Test
    @DisplayName("已存在本服务写下的注册客户端时复用原主键，避免授权记录悬空")
    void reusesInternalIdOnUpdate() {
        ClientSettings.Builder settings = ClientSettings.builder();
        settings.setting(OidcClientRegistrar.SETTING_APP_ID, "42");
        when(repository.findByClientId("nxi_crm")).thenReturn(RegisteredClient.withId("internal-id")
                .clientId("nxi_crm")
                .clientName("旧名字")
                .scope("legacy.scope")
                .authorizationGrantType(AuthorizationGrantType.CLIENT_CREDENTIALS)
                .clientSettings(settings.build())
                .build());
        Map<String, Object> config = oidcConfig("https://crm.example.com/callback");
        config.put("scopes", List.of("crm.read"));

        registrar.sync(app("OIDC", config), SECRET, null, null);

        RegisteredClient client = saved();
        assertEquals("internal-id", client.getId());
        assertEquals("CRM 门户", client.getClientName());
        // 旧的 client_credentials 与 legacy.scope 必须被替换掉，而不是叠加；
        // openid 是按协议补回来的，不是旧值残留
        assertEquals(Set.of(AuthorizationGrantType.AUTHORIZATION_CODE, AuthorizationGrantType.REFRESH_TOKEN),
                client.getAuthorizationGrantTypes());
        assertEquals(Set.of("crm.read", "openid", "offline_access"), client.getScopes());
    }

    @Test
    @DisplayName("协议换成 SAML2、或应用被停用归档，注册客户端一并撤销")
    void withdrawsWhenNoLongerRegistrable() {
        registrar.sync(app("SAML2", null), null, null, null);
        AppEntity disabled = app("OIDC", oidcConfig("https://crm.example.com/callback"));
        disabled.setStatus("DISABLED");
        registrar.sync(disabled, SECRET, null, null);

        verify(repository, never()).save(any());
        verify(repository, times(2)).findByClientId("nxi_crm");
    }

    @Test
    @DisplayName("缺密钥明文时拒绝注册，不能注册一个永远无法通过认证的客户端")
    void missingSecretRejected() {
        BizException e = assertThrows(BizException.class,
                () -> registrar.sync(app("OIDC", oidcConfig("https://crm.example.com/callback")), null, null, null));
        assertEquals(ErrorCode.OPERATION_NOT_ALLOWED.getCode(), e.getCode());
        verify(repository, never()).save(any());
    }

    @Test
    @DisplayName("注销时一并删除授权与同意记录，且不修改其他来源写下的行")
    void removeDeletesAuthorizationsAndSkipsForeignRows() {
        ClientSettings.Builder settings = ClientSettings.builder();
        settings.setting(OidcClientRegistrar.SETTING_APP_ID, "42");
        when(repository.findByClientId("nxi_crm")).thenReturn(RegisteredClient.withId("internal-id")
                .clientId("nxi_crm")
                .clientName("CRM 门户")
                .scope("openid")
                .authorizationGrantType(AuthorizationGrantType.AUTHORIZATION_CODE)
                .redirectUri("https://crm.example.com/callback")
                .clientSettings(settings.build())
                .build());

        registrar.remove("nxi_crm");

        verify(jdbcTemplate).update("DELETE FROM oauth2_authorization WHERE registered_client_id = ?", "internal-id");
        verify(jdbcTemplate).update(
                "DELETE FROM oauth2_authorization_consent WHERE registered_client_id = ?", "internal-id");
        verify(jdbcTemplate).update("DELETE FROM oauth2_registered_client WHERE id = ?", "internal-id");
    }

    @Test
    @DisplayName("注销遇到没有归属标记的行时不执行任何操作")
    void removeSkipsRowsItDidNotWrite() {
        when(repository.findByClientId("nxi_console")).thenReturn(RegisteredClient.withId("internal")
                .clientId("nxi_console")
                .clientName("NexusIAM 控制台")
                .scope("openid")
                .authorizationGrantType(AuthorizationGrantType.CLIENT_CREDENTIALS)
                .build());

        registrar.remove("nxi_console");

        verifyNoInteractions(jdbcTemplate);
    }

    @Test
    @DisplayName("_credential 是内部凭据键，不会被当作协议参数读入注册客户端")
    void credentialKeyIsNotProtocolConfig() {
        Map<String, Object> config = oidcConfig("https://crm.example.com/callback");
        config.put("_credential", Map.of("secretHash", "internal-hash", "scopes", List.of("leaked")));

        registrar.sync(app("OIDC", config), SECRET, null, null);

        RegisteredClient client = saved();
        assertFalse(client.getScopes().contains("leaked"));
        assertFalse(client.getScopes().contains("internal-hash"));
    }

    @Test
    @DisplayName("落库的 client_secret 不是明文，但能用明文校验通过")
    void storedSecretIsVerifiableButNotPlaintext() {
        registrar.sync(app("OIDC", oidcConfig("https://crm.example.com/callback")), SECRET, null, null);

        String stored = saved().getClientSecret();
        assertFalse(stored.contains(SECRET));
        // matches 对带前缀的值完全自洽，不调用 delegate，因此传入 mock 即可
        assertTrue(new AppClientSecretEncoder(mock(PasswordEncoder.class)).matches(SECRET, stored));
    }

    @Test
    @DisplayName("词表外的追加声明名被拒绝，消息中列出可用取值：保存后会产生签发时无消费方的声明")
    void unknownExtraClaimRejected() {
        Map<String, Object> config = oidcConfig("https://crm.example.com/callback");
        config.put("accessTokenExtraClaims", List.of("nickname", "social_security_no"));

        BizException e = assertThrows(BizException.class,
                () -> registrar.sync(app("OIDC", config), SECRET, null, null));

        assertEquals(ErrorCode.BAD_REQUEST.getCode(), e.getCode());
        assertTrue(e.getMessage().contains("access_token 追加声明"), e.getMessage());
        assertTrue(e.getMessage().contains("social_security_no"), e.getMessage());
        assertTrue(e.getMessage().contains("nickname"), e.getMessage());
        verify(repository, never()).save(any());
    }

    @Test
    @DisplayName("默认下发的声明不接受再次配置：勾选与否都不改变令牌，界面却显示为可以取消")
    void alwaysSentClaimCannotBeSelected() {
        Map<String, Object> config = oidcConfig("https://crm.example.com/callback");
        config.put("idTokenExtraClaims", List.of("sub", "nickname"));

        BizException e = assertThrows(BizException.class,
                () -> registrar.sync(app("OIDC", config), SECRET, null, null));

        assertTrue(e.getMessage().contains("由签发器自己决定"), e.getMessage());
        assertTrue(e.getMessage().contains("sub"), e.getMessage());
        // 报错只指出默认下发的那个名字，合法的 nickname 不应被一并拒绝
        assertFalse(e.getMessage().contains("[sub, nickname]"), e.getMessage());
        verify(repository, never()).save(any());
    }

    @Test
    @DisplayName("拒绝消息说明那六个标准声明由 scope 决定、已在三处放行，否则管理员会误判仍需自行追加")
    void rejectionExplainsStandardClaimsAreScopeGated() {
        Map<String, Object> config = oidcConfig("https://crm.example.com/callback");
        config.put("accessTokenExtraClaims", List.of("email"));

        BizException e = assertThrows(BizException.class,
                () -> registrar.sync(app("OIDC", config), SECRET, null, null));

        assertTrue(e.getMessage().contains("access_token 追加声明"), e.getMessage());
        // 此处不断言「access_token 里没有它们」：该表述仅在六个标准声明只随 id_token 下发时成立。
        // 两种令牌按同一份 scope 判定放行，断言该表述会把缺陷固化为规格。
        assertTrue(e.getMessage().contains("scope"), e.getMessage());
        assertTrue(e.getMessage().contains("/userinfo"), e.getMessage());
        // 仅说明「不生效」不足：必须给出替代方案，否则管理员只能查阅文档
        assertTrue(e.getMessage().contains("可用取值"), e.getMessage());
        verify(repository, never()).save(any());
    }

    @Test
    @DisplayName("脱敏的租户属性不在词表里：值在控制台已脱敏，进入令牌等于绕过脱敏")
    void maskedAttributeIsNotSelectable() {
        Map<String, Object> config = oidcConfig("https://crm.example.com/callback");
        config.put("idTokenExtraClaims", List.of("id_card_no"));

        BizException e = assertThrows(BizException.class,
                () -> registrar.sync(app("OIDC", config), SECRET, null, null));

        assertTrue(e.getMessage().contains("id_card_no"), e.getMessage());
        assertFalse(e.getMessage().contains("身份证号"), e.getMessage());
    }

    @Test
    @DisplayName("只属于 access_token 的声明配置在 id_token 上被拒绝，且消息指出应配置的位置")
    void claimLimitedToOneTokenTypeIsRejectedOnTheOther() {
        Map<String, Object> config = oidcConfig("https://crm.example.com/callback");
        config.put("idTokenExtraClaims", List.of("permissions", "nickname"));

        BizException e = assertThrows(BizException.class,
                () -> registrar.sync(app("OIDC", config), SECRET, null, null));

        assertEquals(ErrorCode.BAD_REQUEST.getCode(), e.getCode());
        assertTrue(e.getMessage().contains("id_token 追加声明"), e.getMessage());
        // 仅说明「不会有任何效果」时管理员无法确定应配置的位置，消息必须给出正确位置
        assertTrue(e.getMessage().contains("只能配在 access_token 追加声明里"), e.getMessage());
        assertTrue(e.getMessage().contains("permissions"), e.getMessage());
        // 同批中合法的 nickname 不应被一并拒绝
        assertFalse(e.getMessage().contains("nickname"), e.getMessage());
        verify(repository, never()).save(any());

        // 反向必须放行：此处拒绝的是配置位置，不是声明名本身。
        // 缺少这一半时，把 permissions 从词表中删除也能使上面的断言通过
        Map<String, Object> accepted = oidcConfig("https://crm.example.com/callback");
        accepted.put("accessTokenExtraClaims", List.of("permissions"));
        registrar.sync(app("OIDC", accepted), SECRET, null, null);
        verify(repository, times(1)).save(any());
    }

    @Test
    @DisplayName("两组追加声明各自校验，合法值放行，且这两个键不进 TokenSettings")
    void extraClaimsAcceptedForBothTokenTypes() {
        Map<String, Object> config = oidcConfig("https://crm.example.com/callback");
        config.put("idTokenExtraClaims", List.of("nickname", "real_name"));
        config.put("accessTokenExtraClaims", List.of("cost_center"));

        registrar.sync(app("OIDC", config), SECRET, null, null);

        // 声明内容在签发时由 TokenClaimService 从 jwt_config 读取，
        // TokenSettings 不承载它们，四个有效期仍是出厂默认
        TokenSettings settings = saved().getTokenSettings();
        assertEquals(Duration.ofSeconds(3_600), settings.getAccessTokenTimeToLive());
        assertEquals(Duration.ofSeconds(300), settings.getAuthorizationCodeTimeToLive());
    }

    @Test
    @DisplayName("声明名列表去空白、去重，并保持管理员填写的顺序")
    void claimNamesAreTrimmedDeduplicatedAndOrdered() {
        List<String> names = OidcClientRegistrar.claimNames(
                Arrays.asList(" real_name ", "real_name", "", "  ", "nickname", null));

        assertEquals(List.of("real_name", "nickname"), names);
        assertEquals(List.of(), OidcClientRegistrar.claimNames(null));
        assertEquals(List.of(), OidcClientRegistrar.claimNames("nickname"));
    }

    @ParameterizedTest
    @ValueSource(strings = {
            "jwt_bearer", "jwt-bearer", "JWT_BEARER",
            "urn:ietf:params:oauth:grant-type:jwt-bearer",
    })
    @DisplayName("拒绝jwt-bearer 的每种写法都被：SAS 1.3.3 没有它的转换器与处理器，登记后只会恒返回 unsupported_grant_type")
    void jwtBearerGrantTypeRejected(String spelling) {
        Map<String, Object> config = oidcConfig("https://crm.example.com/callback");
        config.put("grantTypes", List.of("authorization_code", spelling));

        BizException e = assertThrows(BizException.class,
                () -> registrar.sync(app("OIDC", config), SECRET, null, null));

        assertEquals(ErrorCode.BAD_REQUEST.getCode(), e.getCode());
        assertTrue(e.getMessage().contains("不支持的授权类型"), e.getMessage());
        // 必须指出具体是哪一项：管理员一次可勾选多项，仅说明「不支持」无法确定应删除哪一项。
        // 变更前保存的应用可能残留该项，消息不明确则无法定位。
        assertTrue(e.getMessage().contains(spelling), e.getMessage());
        verify(repository, never()).save(any());
    }

    @ParameterizedTest
    @ValueSource(strings = {
            "token_exchange", "token-exchange",
            "urn:ietf:params:oauth:grant-type:token-exchange",
    })
    @DisplayName("token-exchange 三种写法均接受：移除 jwt-bearer 不得一并移除它，SAS 无条件注册该类型")
    void tokenExchangeStillResolves(String spelling) {
        Map<String, Object> config = oidcConfig("https://crm.example.com/callback");
        config.put("grantTypes", List.of("authorization_code", spelling));

        registrar.sync(app("OIDC", config), SECRET, null, null);

        assertTrue(saved().getAuthorizationGrantTypes().contains(AuthorizationGrantType.TOKEN_EXCHANGE));
    }

    @Test
    @DisplayName("收录的授权类型恰好是授权服务器可换取令牌的那五种，拒绝消息中列出的也是这五种")
    void acceptedGrantTypesAreExactlyTheOnesSasCanServe() {
        Map<String, Object> config = oidcConfig("https://crm.example.com/callback");
        config.put("grantTypes", List.of("password"));

        BizException e = assertThrows(BizException.class,
                () -> registrar.sync(app("OIDC", config), SECRET, null, null));

        String message = e.getMessage();
        assertTrue(message.contains("可选"), message);
        for (String accepted : List.of("authorization_code", "refresh_token", "client_credentials",
                "device_code", "token_exchange")) {
            assertTrue(message.contains(accepted), message);
        }
        // 反向同样断言：jwt 一旦被加回词表，这份「可选」清单就会列出它，
        // 等于向管理员声明一个必然失败的选项合法
        assertFalse(message.contains("jwt"), message);
    }

    @Test
    @DisplayName("两个登出端点按 SAS 规范键名写进 ClientSettings，单点登出才能读取到它们")
    void logoutEndpointUrisLandInClientSettings() {
        Map<String, Object> config = oidcConfig("https://crm.example.com/callback");
        config.put(AppService.CFG_BACKCHANNEL_LOGOUT_URI, "https://crm.example.com/backchannel-logout");
        config.put(AppService.CFG_FRONTCHANNEL_LOGOUT_URI, "  https://crm.example.com/frontchannel-logout  ");

        registrar.sync(app("OIDC", config), SECRET, null, null);

        Map<String, Object> settings = saved().getClientSettings().getSettings();
        assertEquals("https://crm.example.com/backchannel-logout",
                settings.get(OidcClientRegistrar.SETTING_BACKCHANNEL_LOGOUT_URI));
        // 必须 trim：SingleLogoutService 对带空格的地址仍会发起请求，而对端路由无法匹配
        assertEquals("https://crm.example.com/frontchannel-logout",
                settings.get(OidcClientRegistrar.SETTING_FRONTCHANNEL_LOGOUT_URI));
        // 归属标记不能被本次写入覆盖：remove() 依据它判断该行是否由本服务写入
        assertEquals("42", settings.get(OidcClientRegistrar.SETTING_APP_ID));
    }

    @Test
    @DisplayName("未配置登出端点时不写任何键，不保留空值")
    void logoutEndpointUrisOmittedWhenNotConfigured() {
        registrar.sync(app("OIDC", oidcConfig("https://crm.example.com/callback")), SECRET, null, null);

        Map<String, Object> settings = saved().getClientSettings().getSettings();
        assertFalse(settings.containsKey(OidcClientRegistrar.SETTING_BACKCHANNEL_LOGOUT_URI), settings.toString());
        assertFalse(settings.containsKey(OidcClientRegistrar.SETTING_FRONTCHANNEL_LOGOUT_URI), settings.toString());
    }

    @ParameterizedTest
    @ValueSource(strings = {"", "   "})
    @DisplayName("空白地址等同于未配置：写入空串会被 SingleLogoutService 的 isBlank 排除，但控制台会显示为「已配置空地址」")
    void blankLogoutEndpointUriNotWritten(String blank) {
        Map<String, Object> config = oidcConfig("https://crm.example.com/callback");
        config.put(AppService.CFG_BACKCHANNEL_LOGOUT_URI, blank);

        registrar.sync(app("OIDC", config), SECRET, null, null);

        assertFalse(saved().getClientSettings().getSettings()
                .containsKey(OidcClientRegistrar.SETTING_BACKCHANNEL_LOGOUT_URI));
    }

    @Test
    @DisplayName("更新时清除登出端点，旧的 client_settings 值不得残留并被单点登出读取")
    void logoutEndpointUriRemovedOnUpdate() {
        ClientSettings.Builder settings = ClientSettings.builder();
        settings.setting(OidcClientRegistrar.SETTING_APP_ID, "42");
        settings.setting(OidcClientRegistrar.SETTING_BACKCHANNEL_LOGOUT_URI, "https://old.example.com/logout");
        settings.setting(OidcClientRegistrar.SETTING_FRONTCHANNEL_LOGOUT_URI, "https://old.example.com/front");
        when(repository.findByClientId("nxi_crm")).thenReturn(RegisteredClient.withId("internal-id")
                .clientId("nxi_crm")
                .clientName("CRM 门户")
                .scope("openid")
                .authorizationGrantType(AuthorizationGrantType.AUTHORIZATION_CODE)
                .redirectUri("https://crm.example.com/callback")
                .clientSettings(settings.build())
                .build());

        // 管理员清空后端通道字段、把前端通道改为新地址
        Map<String, Object> config = oidcConfig("https://crm.example.com/callback");
        config.put(AppService.CFG_FRONTCHANNEL_LOGOUT_URI, "https://new.example.com/front");

        registrar.sync(app("OIDC", config), SECRET, null, null);

        Map<String, Object> savedSettings = saved().getClientSettings().getSettings();
        // 仅断言「不写」不足：把 clientSettings 里那两行写入整段删除，该断言仍会通过。
        // 增加一个正向断言，才能同时覆盖「应写未写」与「不应保留却保留」两种回归
        assertEquals("https://new.example.com/front",
                savedSettings.get(OidcClientRegistrar.SETTING_FRONTCHANNEL_LOGOUT_URI));
        assertFalse(savedSettings.containsKey(OidcClientRegistrar.SETTING_BACKCHANNEL_LOGOUT_URI),
                savedSettings.toString());
        assertEquals("42", savedSettings.get(OidcClientRegistrar.SETTING_APP_ID));
    }
}
