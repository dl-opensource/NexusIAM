package com.nexusiam.auth.oidc;

import com.nexusiam.app.entity.AppEntity;
import com.nexusiam.app.mapper.AppMapper;
import com.nexusiam.app.oidc.OidcClaimCatalog;
import com.nexusiam.app.oidc.OidcClaimCatalog.OidcClaimOption;
import com.nexusiam.app.service.OidcClientRegistrar;
import com.nexusiam.authz.spi.AuthorizationQueryPort;
import com.nexusiam.authz.support.SubjectTypes;
import com.nexusiam.common.tenant.TenantFederationDirectory;
import com.nexusiam.common.util.JsonUtils;
import com.nexusiam.identity.entity.UserEntity;
import com.nexusiam.identity.mapper.UserMapper;
import com.nexusiam.identity.principal.UserPrincipal;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.springframework.beans.factory.ObjectProvider;
import org.junit.jupiter.api.Test;
import org.springframework.security.oauth2.core.AuthorizationGrantType;
import org.springframework.security.oauth2.server.authorization.client.RegisteredClient;
import org.springframework.security.oauth2.server.authorization.settings.ClientSettings;

import java.util.Collection;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;

import static org.junit.jupiter.api.Assertions.assertDoesNotThrow;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.verifyNoInteractions;
import static org.mockito.Mockito.when;

/**
 * 令牌追加声明的纯单元测试：不加载 Spring 上下文、不连数据库，mapper、词表与授权端口一律 mock。
 *
 * <p>重点覆盖四条：一是「未配置追加声明的应用不得多查一次库」，这条决定几百个存量应用
 * 是否会因一个新功能整体变慢；二是「追加声明永远不能覆盖协议声明」，
 * 调用方把返回值逐项写进已经含有 {@code sub} / {@code exp} 的 claims builder，
 * 而 {@code claim()} 是覆盖语义，被覆盖即签发一张不过期或归属错误的令牌；
 * 三是 {@code permissions} 的两道门禁与它的失败形态：授权数据进入 bearer 凭据，
 * 门禁缺一道即把整份权限清单发给未申请它的客户端，而取值失败时必须整个不下发该键，
 * 不能下发一个 {@code []}，空数组断言的是「该主体没有任何权限」；
 * 四是 {@code roles} 的命名空间，它与 {@code permissions} 遵循同一条约束，
 * 但失败形态相反（恒定下发，取不到即空列表），两者的差别本身也需断言。</p>
 */
class TokenClaimServiceTest {

    private static final long APP_ID = 42L;
    private static final long TENANT = 7L;
    private static final long USER_ID = 11L;

    private AppMapper appMapper;
    private UserMapper userMapper;
    private OidcClaimCatalog claimCatalog;
    private AuthorizationQueryPort authorizationQueryPort;
    private TokenClaimService service;
    private TenantFederationDirectory federationDirectory;

    @BeforeEach
    void setUp() {
        appMapper = mock(AppMapper.class);
        userMapper = mock(UserMapper.class);
        claimCatalog = mock(OidcClaimCatalog.class);
        authorizationQueryPort = mock(AuthorizationQueryPort.class);
        federationDirectory = mock(TenantFederationDirectory.class);
        ObjectProvider<TenantFederationDirectory> federationProvider = mock(ObjectProvider.class);
        when(federationProvider.getIfAvailable()).thenReturn(federationDirectory);
        service = new TokenClaimService(appMapper, userMapper, claimCatalog, authorizationQueryPort,
                federationProvider);
        when(claimCatalog.selectable(TENANT)).thenReturn(List.of(
                option("nickname", OidcClaimCatalog.SCOPE_PROFILE),
                option("email_verified", OidcClaimCatalog.SCOPE_EMAIL),
                option("real_name", null),
                option("cost_center", null),
                // permissions 由签发器自己取值（OidcClaimCatalog.ISSUER_RESOLVED），
                // 但它在词表里 selectable 得到，这一条照真词表的形状摆进来
                option(OidcClaimCatalog.CLAIM_PERMISSIONS, OidcClaimCatalog.SCOPE_PERMISSIONS,
                        OidcClaimCatalog.TOKEN_TYPE_ACCESS_TOKEN)));
        // 词表取值一律回显请求到的名字，因此返回 map 的键即表示哪些声明通过了过滤。
        // 必须容忍 names 为 null：真正的 resolve 就容忍（OidcClaimCatalogTest 里有一条专门覆盖它），
        // 而 Mockito 重新打桩时会用 null 实参执行一次旧答案，此处 NPE 会覆盖该桩本身要验证的内容
        when(claimCatalog.resolve(any(), any(), any(), any())).thenAnswer(invocation -> {
            Collection<String> names = invocation.getArgument(0);
            Map<String, Object> values = new LinkedHashMap<>();
            if (names != null) {
                names.forEach(name -> values.put(name, "值:" + name));
            }
            return values;
        });
    }

    private static OidcClaimOption option(String claim, String scope) {
        return option(claim, scope, null);
    }

    private static OidcClaimOption option(String claim, String scope, String tokenType) {
        return new OidcClaimOption(claim, claim, "分组", "nxi_user." + claim, scope, false, tokenType);
    }

    private static RegisteredClient client(String appMarker) {
        ClientSettings.Builder settings = ClientSettings.builder();
        if (appMarker != null) {
            settings.setting(OidcClientRegistrar.SETTING_APP_ID, appMarker);
        }
        return RegisteredClient.withId("rc-1")
                .clientId("nxi_crm")
                .clientName("CRM 门户")
                .scope("openid")
                .authorizationGrantType(AuthorizationGrantType.AUTHORIZATION_CODE)
                .redirectUri("https://crm.example.com/callback")
                .clientSettings(settings.build())
                .build();
    }

    private static AppEntity app(Map<String, Object> config) {
        return AppEntity.builder()
                .id(APP_ID)
                .tenantId(TENANT)
                .code("crm-web")
                .jwtConfig(config == null ? null : JsonUtils.toJson(config))
                .build();
    }

    private static UserPrincipal principal() {
        return UserPrincipal.builder()
                .id(USER_ID).tenantId(TENANT).username("zhang")
                .principalType(UserPrincipal.TYPE_USER)
                .build();
    }

    @Test
    @DisplayName("没有归属标记的注册客户端（内置控制台客户端）不追加任何声明，也不查库")
    void builtInClientGetsNothing() {
        assertTrue(service.extraClaims(client(null), TokenClaimService.TOKEN_TYPE_ID_TOKEN,
                Set.of("openid", "profile"), principal()).isEmpty());
        verifyNoInteractions(appMapper, userMapper, claimCatalog, authorizationQueryPort);
    }

    @Test
    @DisplayName("归属标记不是数字时按无配置处理：签发流程不能因为一行脏配置失败")
    void nonNumericAppMarkerGetsNothing() {
        assertTrue(service.extraClaims(client("crm-web"), TokenClaimService.TOKEN_TYPE_ID_TOKEN,
                Set.of("openid"), principal()).isEmpty());
        verifyNoInteractions(appMapper, userMapper, claimCatalog, authorizationQueryPort);
    }

    @Test
    @DisplayName("应用行已经不在了（逻辑删除）时不追加声明，但令牌照常签发")
    void deletedAppRowGetsNothing() {
        when(appMapper.selectById(APP_ID)).thenReturn(null);

        assertTrue(service.extraClaims(client(String.valueOf(APP_ID)), TokenClaimService.TOKEN_TYPE_ID_TOKEN,
                Set.of("openid"), principal()).isEmpty());
        verifyNoInteractions(userMapper, claimCatalog);
    }

    @Test
    @DisplayName("没配追加声明的应用一次都不查 nxi_user：存量应用不该为这个功能付代价")
    void unconfiguredAppNeverTouchesTheUserTable() {
        when(appMapper.selectById(APP_ID)).thenReturn(app(null));
        assertTrue(service.extraClaims(client(String.valueOf(APP_ID)), TokenClaimService.TOKEN_TYPE_ID_TOKEN,
                Set.of("openid"), principal()).isEmpty());

        // jwt_config 里有别的协议参数、但声明列表是空的，同样要在查用户之前早退
        when(appMapper.selectById(APP_ID)).thenReturn(app(Map.of(
                "accessTokenTtlSeconds", 600,
                "idTokenExtraClaims", List.of())));
        assertTrue(service.extraClaims(client(String.valueOf(APP_ID)), TokenClaimService.TOKEN_TYPE_ID_TOKEN,
                Set.of("openid"), principal()).isEmpty());

        verifyNoInteractions(userMapper, claimCatalog);
    }

    @Test
    @DisplayName("没有人类主体（client_credentials / token exchange）时不追加声明")
    void machinePrincipalGetsNothing() {
        when(appMapper.selectById(APP_ID)).thenReturn(app(Map.of(
                OidcClientRegistrar.CFG_ID_TOKEN_EXTRA_CLAIMS, List.of("nickname"))));

        assertTrue(service.extraClaims(client(String.valueOf(APP_ID)), TokenClaimService.TOKEN_TYPE_ID_TOKEN,
                Set.of("openid"), null).isEmpty());
        verifyNoInteractions(userMapper);
    }

    @Test
    @DisplayName("主体在 nxi_user 里查不到时不追加声明，也不抛异常")
    void missingUserRowGetsNothing() {
        when(appMapper.selectById(APP_ID)).thenReturn(app(Map.of(
                OidcClientRegistrar.CFG_ACCESS_TOKEN_EXTRA_CLAIMS, List.of("real_name"))));
        when(userMapper.selectById(USER_ID)).thenReturn(null);

        assertDoesNotThrow(() -> assertTrue(service.extraClaims(client(String.valueOf(APP_ID)),
                TokenClaimService.TOKEN_TYPE_ACCESS_TOKEN, Set.of("openid"), principal()).isEmpty()));
    }

    @Test
    @DisplayName("两种令牌各读各的键，别的令牌类型不读任何配置")
    void eachTokenTypeReadsItsOwnKey() {
        when(appMapper.selectById(APP_ID)).thenReturn(app(Map.of(
                OidcClientRegistrar.CFG_ID_TOKEN_EXTRA_CLAIMS, List.of("nickname"),
                OidcClientRegistrar.CFG_ACCESS_TOKEN_EXTRA_CLAIMS, List.of("real_name", "cost_center"))));
        when(userMapper.selectById(USER_ID)).thenReturn(new UserEntity());
        Set<String> scopes = Set.of("openid", "profile");

        assertEquals(Map.of("nickname", "值:nickname"), service.extraClaims(client(String.valueOf(APP_ID)),
                TokenClaimService.TOKEN_TYPE_ID_TOKEN, scopes, principal()));
        // 顺序沿用管理员配置的顺序
        assertEquals(List.of("real_name", "cost_center"),
                List.copyOf(service.extraClaims(client(String.valueOf(APP_ID)),
                        TokenClaimService.TOKEN_TYPE_ACCESS_TOKEN, scopes, principal()).keySet()));

        assertTrue(service.extraClaims(client(String.valueOf(APP_ID)), "refresh_token", scopes, principal())
                .isEmpty());
    }

    @Test
    @DisplayName("受 scope 约束的标准声明缺 scope 即不下发，与 /userinfo 的校验方式一致")
    void scopeGatedClaimsAreDroppedWithoutTheirScope() {
        when(appMapper.selectById(APP_ID)).thenReturn(app(Map.of(
                OidcClientRegistrar.CFG_ID_TOKEN_EXTRA_CLAIMS,
                List.of("nickname", "email_verified", "real_name"))));
        when(userMapper.selectById(USER_ID)).thenReturn(new UserEntity());

        assertEquals(Map.of("real_name", "值:real_name"), service.extraClaims(client(String.valueOf(APP_ID)),
                TokenClaimService.TOKEN_TYPE_ID_TOKEN, Set.of("openid"), principal()));
        assertEquals(Map.of("nickname", "值:nickname", "real_name", "值:real_name"),
                service.extraClaims(client(String.valueOf(APP_ID)), TokenClaimService.TOKEN_TYPE_ID_TOKEN,
                        Set.of("openid", "profile"), principal()));
        assertEquals(Set.of("nickname", "email_verified", "real_name"),
                service.extraClaims(client(String.valueOf(APP_ID)), TokenClaimService.TOKEN_TYPE_ID_TOKEN,
                        Set.of("openid", "profile", "email"), principal()).keySet());
    }

    @Test
    @DisplayName("协议声明与恒定声明永远不可能出现在返回值里，即使取值环节被塞了进来")
    void mandatoryClaimsCanNeverBeReturned() {
        when(appMapper.selectById(APP_ID)).thenReturn(app(Map.of(
                OidcClientRegistrar.CFG_ID_TOKEN_EXTRA_CLAIMS, List.of("nickname"))));
        when(userMapper.selectById(USER_ID)).thenReturn(new UserEntity());
        Map<String, Object> hostile = new LinkedHashMap<>();
        hostile.put("nickname", "小张");
        hostile.put("sub", "999");
        hostile.put("exp", 4102444800L);
        hostile.put("iss", "https://evil.example.com");
        hostile.put("tenant_id", "别的租户");
        hostile.put("act", Map.of("sub", "999"));
        when(claimCatalog.resolve(any(), any(), any(), any())).thenReturn(hostile);

        Map<String, Object> claims = service.extraClaims(client(String.valueOf(APP_ID)),
                TokenClaimService.TOKEN_TYPE_ID_TOKEN, Set.of("openid", "profile"), principal());

        assertEquals(Map.of("nickname", "小张"), claims);
        for (String mandatory : List.of("sub", "exp", "iss", "tenant_id", "act")) {
            assertFalse(claims.containsKey(mandatory), mandatory + " 被追加声明覆盖");
        }
    }

    @Test
    @DisplayName("词表外的声明名跳过而不是抛异常：历史行里的配置不能让登录失败")
    void unknownClaimNamesAreSkipped() {
        when(appMapper.selectById(APP_ID)).thenReturn(app(Map.of(
                OidcClientRegistrar.CFG_ID_TOKEN_EXTRA_CLAIMS,
                List.of("nickname", "social_security_no", "id_card_no"))));
        when(userMapper.selectById(USER_ID)).thenReturn(new UserEntity());

        Map<String, Object> claims = service.extraClaims(client(String.valueOf(APP_ID)),
                TokenClaimService.TOKEN_TYPE_ID_TOKEN, Set.of("openid", "profile"), principal());

        assertEquals(Map.of("nickname", "值:nickname"), claims);
    }

    @Test
    @DisplayName("全部声明都被过滤掉时返回空 map，不再去取值")
    void everythingFilteredOutMeansNoLookup() {
        when(appMapper.selectById(APP_ID)).thenReturn(app(Map.of(
                OidcClientRegistrar.CFG_ID_TOKEN_EXTRA_CLAIMS, List.of("nickname"))));
        when(userMapper.selectById(USER_ID)).thenReturn(new UserEntity());

        assertTrue(service.extraClaims(client(String.valueOf(APP_ID)), TokenClaimService.TOKEN_TYPE_ID_TOKEN,
                Set.of("openid"), principal()).isEmpty());
        verify(claimCatalog, never()).resolve(any(), any(), any(), any());
    }

    @Test
    @DisplayName("permissions 两道门禁都过才下发：配了它 + 本次真的授予了 permissions scope")
    void permissionsNeedsBothTheConfigAndTheScope() {
        when(appMapper.selectById(APP_ID)).thenReturn(app(Map.of(
                OidcClientRegistrar.CFG_ACCESS_TOKEN_EXTRA_CLAIMS,
                List.of(OidcClaimCatalog.CLAIM_PERMISSIONS))));
        when(userMapper.selectById(USER_ID)).thenReturn(new UserEntity());
        when(authorizationQueryPort.appPermissionCodesOf(any(), any(), any(), any()))
                .thenReturn(new LinkedHashSet<>(List.of("crm:write", "crm:read")));

        // 第二道门禁：没申请到 permissions scope 就不下发，连库都不查
        assertTrue(service.extraClaims(client(String.valueOf(APP_ID)), TokenClaimService.TOKEN_TYPE_ACCESS_TOKEN,
                Set.of("openid"), principal()).isEmpty());
        verifyNoInteractions(authorizationQueryPort);

        Map<String, Object> claims = service.extraClaims(client(String.valueOf(APP_ID)),
                TokenClaimService.TOKEN_TYPE_ACCESS_TOKEN, Set.of("openid", OidcClaimCatalog.SCOPE_PERMISSIONS),
                principal());

        // 排序是为了令牌内容稳定：授权展开出来是无序集合，不排序的话同一个人前后两次的令牌逐字节不同
        assertEquals(List.of("crm:read", "crm:write"), claims.get(OidcClaimCatalog.CLAIM_PERMISSIONS));
        // 命名空间必须是这个应用自己的：传成平台档（app_id = 0）就会把控制台的 role:write 发给业务应用
        verify(authorizationQueryPort).appPermissionCodesOf(TENANT, SubjectTypes.USER, USER_ID, APP_ID);
    }

    @Test
    @DisplayName("permissions 配在 id_token 上完全无效：它只在 access_token 上取值")
    void permissionsOnIdTokenIsInert() {
        when(appMapper.selectById(APP_ID)).thenReturn(app(Map.of(
                OidcClientRegistrar.CFG_ID_TOKEN_EXTRA_CLAIMS,
                List.of(OidcClaimCatalog.CLAIM_PERMISSIONS, "nickname"))));
        when(userMapper.selectById(USER_ID)).thenReturn(new UserEntity());

        Map<String, Object> claims = service.extraClaims(client(String.valueOf(APP_ID)),
                TokenClaimService.TOKEN_TYPE_ID_TOKEN,
                Set.of("openid", "profile", OidcClaimCatalog.SCOPE_PERMISSIONS), principal());

        assertEquals(Map.of("nickname", "值:nickname"), claims);
        verifyNoInteractions(authorizationQueryPort);
    }

    @Test
    @DisplayName("权限码取不到就整个不下发这个键，绝不下发一个空数组")
    void emptyPermissionsOmitTheClaimEntirely() {
        when(appMapper.selectById(APP_ID)).thenReturn(app(Map.of(
                OidcClientRegistrar.CFG_ACCESS_TOKEN_EXTRA_CLAIMS,
                List.of(OidcClaimCatalog.CLAIM_PERMISSIONS, "real_name"))));
        when(userMapper.selectById(USER_ID)).thenReturn(new UserEntity());
        when(authorizationQueryPort.appPermissionCodesOf(any(), any(), any(), any())).thenReturn(Set.of());

        Map<String, Object> claims = service.extraClaims(client(String.valueOf(APP_ID)),
                TokenClaimService.TOKEN_TYPE_ACCESS_TOKEN, Set.of(OidcClaimCatalog.SCOPE_PERMISSIONS), principal());

        // permissions: [] 断言的是「这个人一条权限都没有」，而真相可能只是这次没查出来；
        // 接入方会依据该断言拒绝用户访问，因此不下发该键。
        // 同一次签发里 real_name 照常下发，说明少掉的只是 permissions 这一个键
        assertEquals(Map.of("real_name", "值:real_name"), claims);
        assertFalse(claims.containsKey(OidcClaimCatalog.CLAIM_PERMISSIONS));
    }

    @Test
    @DisplayName("授权端口抛异常时令牌照常签发，只是少一个声明：签发路径上不许抛")
    void failingAuthorizationLookupNeverBreaksIssuance() {
        when(appMapper.selectById(APP_ID)).thenReturn(app(Map.of(
                OidcClientRegistrar.CFG_ACCESS_TOKEN_EXTRA_CLAIMS,
                List.of(OidcClaimCatalog.CLAIM_PERMISSIONS, "real_name"))));
        when(userMapper.selectById(USER_ID)).thenReturn(new UserEntity());
        when(authorizationQueryPort.appPermissionCodesOf(any(), any(), any(), any()))
                .thenThrow(new IllegalStateException("授权库连不上"));

        Map<String, Object> claims = assertDoesNotThrow(() -> service.extraClaims(client(String.valueOf(APP_ID)),
                TokenClaimService.TOKEN_TYPE_ACCESS_TOKEN, Set.of(OidcClaimCatalog.SCOPE_PERMISSIONS), principal()));

        assertEquals(Map.of("real_name", "值:real_name"), claims);
    }

    @Test
    @DisplayName("permissions 永远不交给词表取值：它的值不在 nxi_user 里，词表对它一律不产出")
    void permissionsIsNeverHandedToTheCatalog() {
        when(appMapper.selectById(APP_ID)).thenReturn(app(Map.of(
                OidcClientRegistrar.CFG_ACCESS_TOKEN_EXTRA_CLAIMS,
                List.of(OidcClaimCatalog.CLAIM_PERMISSIONS, "real_name"))));
        when(userMapper.selectById(USER_ID)).thenReturn(new UserEntity());
        when(authorizationQueryPort.appPermissionCodesOf(any(), any(), any(), any()))
                .thenReturn(Set.of("crm:read"));

        service.extraClaims(client(String.valueOf(APP_ID)), TokenClaimService.TOKEN_TYPE_ACCESS_TOKEN,
                Set.of(OidcClaimCatalog.SCOPE_PERMISSIONS), principal());

        verify(claimCatalog).resolve(eq(List.of("real_name")), any(), any(), any());
    }

    @Test
    @DisplayName("roles 按该应用的命名空间现查，租户取主体的，返回值排过序")
    void rolesAreScopedToTheApplicationAndSorted() {
        when(authorizationQueryPort.appRoleCodesOf(any(), any(), any(), any()))
                .thenReturn(new LinkedHashSet<>(List.of("crm-sales", "crm-ops")));

        // 排序是为了令牌内容稳定：展开出来是无序集合，不排序的话同一个人前后两次的令牌逐字节不同
        assertEquals(List.of("crm-ops", "crm-sales"),
                service.appScopedRoleCodes(client(String.valueOf(APP_ID)), principal()));
        // 命名空间必须是这个应用自己的：传成平台档就会把 TENANT_ADMIN 发给业务应用。
        // 租户必须是主体的：角色绑定挂在主体身上，用应用的租户展开会在跨租户代签时判成不存在
        verify(authorizationQueryPort).appRoleCodesOf(TENANT, SubjectTypes.USER, USER_ID, APP_ID);
        // roles 不是追加声明，它不读 nxi_app.jwt_config，也不查 nxi_user 与声明词表。
        // nxi_app 只读一次主键，用来判断这次是不是跨租户联邦登录（联邦要按 allowed_role_codes 收紧角色）；
        // 主体在本应用命名空间里没有角色时连这一次也省掉，见 noRolesMeansNoAppLookupAtAll
        verifyNoInteractions(userMapper, claimCatalog);
        verify(appMapper).selectById(APP_ID);
    }

    /**
     * 内置控制台客户端不是 {@code OidcClientRegistrar} 写下的，身上没有归属标记。
     * {@code appIdOf} 对它返回 null，而端口把 null 归到平台档 —— 于是它拿到的正是那 10 个内置角色。
     * 这条一旦回归，现象是控制台自己的令牌里 {@code roles} 整份空掉，而界面上看不出任何异常。
     */
    @Test
    @DisplayName("没有归属标记的客户端，roles 落到平台档而不是空列表")
    void builtInClientResolvesRolesInThePlatformNamespace() {
        when(authorizationQueryPort.appRoleCodesOf(any(), any(), any(), any()))
                .thenReturn(Set.of("TENANT_ADMIN"));

        assertEquals(List.of("TENANT_ADMIN"), service.appScopedRoleCodes(client(null), principal()));
        verify(authorizationQueryPort).appRoleCodesOf(TENANT, SubjectTypes.USER, USER_ID, null);
    }

    @Test
    @DisplayName("没有人类主体或授权端口抛异常时返回空列表：签发路径上不许抛")
    void roleLookupNeverBreaksIssuance() {
        assertTrue(service.appScopedRoleCodes(client(String.valueOf(APP_ID)), null).isEmpty());
        verifyNoInteractions(authorizationQueryPort);

        when(authorizationQueryPort.appRoleCodesOf(any(), any(), any(), any()))
                .thenThrow(new IllegalStateException("授权库连不上"));
        assertEquals(List.of(), assertDoesNotThrow(
                () -> service.appScopedRoleCodes(client(String.valueOf(APP_ID)), principal())));
    }

    // ======================= 跨租户联邦：角色收紧与归属标记 =======================

    @Test
    @DisplayName("联邦登录的 roles 只保留授权清单内的编码")
    void federatedRolesAreCappedByTheAllowList() {
        stubFederatedApp(Set.of("READER"));
        when(authorizationQueryPort.appRoleCodesOf(any(), any(), any(), any()))
                .thenReturn(Set.of("WRITER", "READER"));

        assertEquals(List.of("READER"), service.appScopedRoleCodes(client(String.valueOf(APP_ID)), principal()));
    }

    @Test
    @DisplayName("角色清单留空表示不限制——与界面上那句 tooltip 一致")
    void aBlankRoleAllowListLeavesRolesAlone() {
        stubFederatedApp(Set.of());
        when(authorizationQueryPort.appRoleCodesOf(any(), any(), any(), any()))
                .thenReturn(Set.of("WRITER", "READER"));

        assertEquals(List.of("READER", "WRITER"),
                service.appScopedRoleCodes(client(String.valueOf(APP_ID)), principal()));
    }

    @Test
    @DisplayName("同租户签发不查联邦授权：绝大多数签发的形状，不能为它付一次库的代价")
    void sameTenantRolesAreNotCapped() {
        when(appMapper.selectById(APP_ID)).thenReturn(app(null));
        when(authorizationQueryPort.appRoleCodesOf(any(), any(), any(), any()))
                .thenReturn(Set.of("WRITER", "READER"));

        assertEquals(List.of("READER", "WRITER"),
                service.appScopedRoleCodes(client(String.valueOf(APP_ID)), principal()));
        verifyNoInteractions(federationDirectory);
    }

    @Test
    @DisplayName("主体在本应用命名空间里没有角色时，连应用那一行都不必读")
    void noRolesMeansNoAppLookupAtAll() {
        when(authorizationQueryPort.appRoleCodesOf(any(), any(), any(), any())).thenReturn(Set.of());

        assertTrue(service.appScopedRoleCodes(client(String.valueOf(APP_ID)), principal()).isEmpty());
        verifyNoInteractions(appMapper, federationDirectory);
    }

    @Test
    @DisplayName("联邦令牌带 federated 与 home_tenant_id：接入方要能分清授权过的联邦访问与配置串台")
    void federatedTokensCarryTheFederationMarkers() {
        stubFederatedApp(Set.of());

        assertEquals(Map.of("federated", true, "home_tenant_id", TENANT),
                service.federationClaims(client(String.valueOf(APP_ID)), principal()));
    }

    @Test
    @DisplayName("同租户令牌不带联邦标记，机器凭据也不带")
    void ordinaryTokensCarryNoFederationMarkers() {
        when(appMapper.selectById(APP_ID)).thenReturn(app(null));

        assertTrue(service.federationClaims(client(String.valueOf(APP_ID)), principal()).isEmpty());
        assertTrue(service.federationClaims(client(String.valueOf(APP_ID)), null).isEmpty());
        assertTrue(service.federationClaims(client(null), principal()).isEmpty());
    }

    /** 应用属于租户 9，主体属于租户 7，两者之间有一条生效联邦授权。 */
    private void stubFederatedApp(Set<String> allowedRoleCodes) {
        when(appMapper.selectById(APP_ID)).thenReturn(AppEntity.builder()
                .id(APP_ID).tenantId(9L).code("crm-web").build());
        when(federationDirectory.active(TENANT, 9L)).thenReturn(Optional.of(
                new TenantFederationDirectory.FederationRef(Set.of(), allowedRoleCodes, 3600)));
    }
}
