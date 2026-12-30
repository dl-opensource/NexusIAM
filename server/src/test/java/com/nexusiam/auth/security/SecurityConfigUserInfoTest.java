package com.nexusiam.auth.security;

import com.nexusiam.app.service.OidcClientRegistrar;
import com.nexusiam.auth.oidc.OidcSubjectResolver;
import com.nexusiam.auth.oidc.TokenClaimService;
import com.nexusiam.crypto.PasswordHasher;
import com.nexusiam.identity.principal.UserPrincipal;
import com.nexusiam.identity.spi.UserDirectoryPort;
import com.nexusiam.sync.scim.ScimSecurityErrorHandler;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.ObjectProvider;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.oauth2.core.AuthorizationGrantType;
import org.springframework.security.oauth2.core.OAuth2AccessToken;
import org.springframework.security.oauth2.core.oidc.OidcIdToken;
import org.springframework.security.oauth2.core.oidc.OidcUserInfo;
import org.springframework.security.oauth2.server.authorization.OAuth2Authorization;
import org.springframework.security.oauth2.server.authorization.client.RegisteredClient;
import org.springframework.security.oauth2.server.authorization.client.RegisteredClientRepository;
import org.springframework.security.oauth2.server.authorization.oidc.authentication.OidcUserInfoAuthenticationContext;
import org.springframework.security.oauth2.server.authorization.oidc.authentication.OidcUserInfoAuthenticationToken;
import org.springframework.security.oauth2.server.authorization.settings.ClientSettings;
import org.springframework.web.cors.CorsConfigurationSource;

import java.security.Principal;
import java.time.Instant;
import java.util.List;
import java.util.Map;
import java.util.Set;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.when;

/**
 * 断言 {@code SecurityConfig.mapUserInfo} 实际返回给 {@code /userinfo} 的那些声明。
 *
 * <p>{@code SecurityConfigTokenCustomizerTest} 覆盖签发侧，而 {@code /userinfo} 是另一条独立路径：
 * 它从 {@code oauth2_authorization} 里存下的 {@code UserPrincipal} 快照重建声明，
 * 按 {@code ALWAYS_RETURNED_CLAIMS} 与 {@code releasesStandard} 过滤，
 * 再把 {@code sub} 与 {@code roles} 这两个按应用才有确定含义的声明按同一个 client 重算覆盖。
 * OIDC Core §5.3.3 要求两条路的放行逻辑一致，否则客户端从 id_token 拿到 uuid、
 * 从 /userinfo 拿到数字主键，而两边都返回 200 且无日志异常。{@code roles} 同理：
 * 快照里是主体的全部生效角色，令牌里是收窄到本应用的那些。</p>
 *
 * <p>{@code mapUserInfo} 是 private，只能反射调用（本仓 src/test 里 {@code setAccessible} 是既有做法）。
 * 十个构造依赖一律用带类型的 mock，唯独 {@code OidcSubjectResolver} 用真实例：
 * {@code sub} 正是本类要断言的对象，mock 掉它会使「解析器返回的值被写进 sub」退化为同义反复。</p>
 */
class SecurityConfigUserInfoTest {

    private static final String UUID = "3f9a1c7b6d5e4f20817a6b5c4d3e2f10";
    private static final String EMAIL = "zhangsan@acme.test";
    private static final String NUMERIC_ID = "11";
    private static final String REGISTERED_CLIENT_ID = "rc-1";
    private static final String CLIENT_ID = "sample-oidc-app";
    private static final Set<String> ALL_SCOPES = Set.of("openid", "profile", "email", "phone");

    /**
     * 打桩的 {@code TokenClaimService.appScopedRoleCodes} 的返回值。
     *
     * <p>刻意与主体夹具里的 {@code roleCodes}（{@code r1}）不同值：/userinfo 有两条路能填出
     * {@code roles} —— 一条是 {@code ALWAYS_RETURNED_CLAIMS} 放行的 {@code toClaims()} 快照，
     * 一条是按 client 现查后的覆盖。两者返回值一样的话，「覆盖到底发生了没有」就断言不出来了。</p>
     */
    private static final List<String> APP_SCOPED_ROLES = List.of("crm-ops", "crm-sales");

    /** 机器对机器那条兜底分支里，签发时就已经收窄好、存进 id_token 的角色。 */
    private static final List<String> ROLES_FROM_ID_TOKEN = List.of("agent-runner");

    /** nxi_user 派生、受 scope 约束的那六个标准声明，与签发侧那份清单逐字一致。 */
    private static final List<String> STANDARD_SIX = List.of(
            "preferred_username", "name", "picture", "locale", "email", "phone_number");

    @Test
    @DisplayName("/userinfo 的 sub 跟着该应用的配置走，与它当初拿到的 id_token 同值")
    void theSubjectFollowsThePerApplicationConfiguration() {
        assertEquals(UUID, userInfo("UUID", ALL_SCOPES, userAuthorization("UUID")).getSubject(),
                "/userinfo 的 sub 没有跟着 subSource=UUID 走：id_token 里是 uuid，"
                        + "这个端点回一个数字主键，两个端点对「这是谁」说法不一致");
        assertEquals(EMAIL, userInfo("EMAIL", ALL_SCOPES, userAuthorization("EMAIL")).getSubject(),
                "/userinfo 的 sub 没有跟着 subSource=EMAIL 走");
        assertEquals(NUMERIC_ID, userInfo("ID", ALL_SCOPES, userAuthorization("ID")).getSubject());
        assertEquals(NUMERIC_ID, userInfo(null, ALL_SCOPES, userAuthorization(null)).getSubject(),
                "没配 sub 来源的应用必须维持数字主键：既有接入方的账号关联会在一次升级里整体断掉");
        assertEquals(UUID, userInfo("  uuid ", ALL_SCOPES, userAuthorization("  uuid ")).getSubject(),
                "配置值的大小写与空白不该由管理员的手感决定");
    }

    @Test
    @DisplayName("uuid 是恒定声明：只授予 openid 也在 /userinfo 的响应里")
    void uuidIsReturnedEvenWhenOnlyOpenidIsGranted() {
        OidcUserInfo info = userInfo("UUID", Set.of("openid"), userAuthorization("UUID"));

        assertEquals(UUID, info.getClaimAsString("uuid"),
                "uuid 不属于 profile / email / phone 任何一族，releasesStandard 那个循环永远不会放行它，"
                        + "所以它必须在 ALWAYS_RETURNED_CLAIMS 里；漏了的话「uuid 在 /userinfo 返回」"
                        + "这条需求对只申请 openid 的应用就是假的");
        assertEquals(UUID, info.getSubject(),
                "/userinfo 的 sub 与它自己的 uuid 声明不一致：前者由 mapUserInfo 末尾那次覆盖产生，"
                        + "后者经 ALWAYS_RETURNED_CLAIMS 原样通过过滤，是两条独立的代码路径。"
                        + "少了那次覆盖，sub 会静默回到 toClaims() 里的数字主键，"
                        + "而 id_token 已经是 uuid —— 两个端点对「这是谁」说法不一致");
    }

    @Test
    @DisplayName("/userinfo 上的标准声明同样一族一族按 scope 放行，与签发侧一致")
    void standardClaimsAreStillScopeGatedHere() {
        OidcUserInfo granted = userInfo(null, ALL_SCOPES, userAuthorization(null));
        for (String name : STANDARD_SIX) {
            assertTrue(granted.getClaims().containsKey(name), "/userinfo 少了标准声明 " + name);
        }
        assertEquals("zhangsan", granted.getClaimAsString("preferred_username"));

        OidcUserInfo openidOnly = userInfo(null, Set.of("openid"), userAuthorization(null));
        for (String name : STANDARD_SIX) {
            assertFalse(openidOnly.getClaims().containsKey(name),
                    name + " 在只授予 openid 时出现在 /userinfo 的响应里，这是越权下发用户资料");
        }

        OidcUserInfo emailOnly = userInfo(null, Set.of("openid", "email"), userAuthorization(null));
        assertEquals(EMAIL, emailOnly.getClaimAsString("email"), "申请了 email 就该拿到 email");
        assertFalse(emailOnly.getClaims().containsKey("preferred_username"),
                "preferred_username 属于 profile 族，只申请了 openid+email 的应用不该拿到它");
        assertFalse(emailOnly.getClaims().containsKey("phone_number"),
                "phone_number 属于 phone 族，未申请 phone 就下发等于越权");
    }

    @Test
    @DisplayName("授权记录里没有人类主体时，sub 保持 id_token 里的原值，不被重新解析")
    void aMachineAuthorizationKeepsTheSubjectItsIdTokenCarried() {
        OidcUserInfo info = userInfo("UUID", Set.of("openid"), machineAuthorization());

        assertEquals("agent:42", info.getSubject(),
                "Token Exchange / 客户端凭据的授权记录里没有 UserPrincipal 快照，"
                        + "sub 在签发那一刻就已经解析对了；在这里拿一个不存在的主体再解析一次，"
                        + "最好的结果是回落成数字主键，最坏的是抛出一个 500");
        assertEquals(ROLES_FROM_ID_TOKEN, info.getClaim("roles"),
                "同一条兜底分支上的 roles 也一样：它在签发那一刻就已经按应用收窄过了。"
                        + "把那次覆盖挪出 if (principal != null)，这里就会被一个空主体的查询结果"
                        + "抹成 []，而这个端点对「这个人有什么角色」的说法会与它自己的 id_token 相反");
    }

    /**
     * /userinfo 与 id_token 必须对 {@code roles} 说同一件事（OIDC Core §5.3.3）。
     *
     * <p>这个端点的声明是从 {@code ALWAYS_RETURNED_CLAIMS} 那道过滤里原样通过的
     * {@code UserPrincipal.toClaims()}，那份是登录时刻的<b>全部</b>生效角色；
     * 而 id_token 里的 {@code roles} 已经按 client 收窄过。少了这次覆盖，
     * 一个同时持有 {@code TENANT_ADMIN} 与若干业务应用角色的主体，
     * 调一次 /userinfo 就把 IAM 自己的管理角色交给了业务应用。</p>
     */
    @Test
    @DisplayName("/userinfo 的 roles 与 id_token 同口径：按应用收窄，不是主体快照里的全部角色")
    void rolesAreScopedToTheApplicationHereToo() {
        OidcUserInfo info = userInfo("UUID", ALL_SCOPES, userAuthorization("UUID"));

        assertEquals(APP_SCOPED_ROLES, info.getClaim("roles"),
                "/userinfo 的 roles 仍是主体快照里那份全量角色：id_token 已经按应用收窄，"
                        + "这个端点没有，两个端点对「这个人有什么角色」说法不一致，"
                        + "而多出来的正是 IAM 平台自己的管理角色");
    }

    // ============================== 夹具 ==============================

    /**
     * 跑一次真正的 {@code mapUserInfo}。
     *
     * @param subSource 该应用在 {@code ClientSettings} 里的 {@code nexusiam.sub_source} 标记；
     *                  null 表示根本没有这个键（内置控制台客户端就是这一类）
     */
    private static OidcUserInfo userInfo(String subSource, Set<String> scopes, OAuth2Authorization authorization) {
        SecurityConfig config = newSecurityConfig();
        RegisteredClient client = client(subSource);
        RegisteredClientRepository repository = mock(RegisteredClientRepository.class);
        when(repository.findById(REGISTERED_CLIENT_ID)).thenReturn(client);

        OidcUserInfoAuthenticationContext context = OidcUserInfoAuthenticationContext
                .with(new OidcUserInfoAuthenticationToken(
                        new UsernamePasswordAuthenticationToken(CLIENT_ID, null, List.of())))
                .authorization(authorization)
                .accessToken(new OAuth2AccessToken(OAuth2AccessToken.TokenType.BEARER, "at-value",
                        Instant.now().minusSeconds(10), Instant.now().plusSeconds(300), scopes))
                .build();
        return invokeMapUserInfo(config, context, repository);
    }

    private static OidcUserInfo invokeMapUserInfo(SecurityConfig config, OidcUserInfoAuthenticationContext context,
                                                 RegisteredClientRepository repository) {
        try {
            java.lang.reflect.Method method = SecurityConfig.class.getDeclaredMethod("mapUserInfo",
                    OidcUserInfoAuthenticationContext.class, RegisteredClientRepository.class);
            method.setAccessible(true);
            return (OidcUserInfo) method.invoke(config, context, repository);
        } catch (ReflectiveOperationException e) {
            Throwable cause = e.getCause() == null ? e : e.getCause();
            throw new IllegalStateException("mapUserInfo 没能跑起来: " + cause, cause);
        }
    }

    private static SecurityConfig newSecurityConfig() {
        TokenClaimService claimService = mock(TokenClaimService.class);
        // 必须打桩：未打桩的 mock 返回 null，紧接着的 claims.putAll 就是 NPE，
        // 而失败现象会读起来像「/userinfo 崩了」，掩盖真正要断言的东西
        when(claimService.extraClaims(any(), any(), any(), any())).thenReturn(Map.of());
        // roles 现在由这次按应用的现查产出，未打桩就是 null，覆盖上去会让断言读起来像「声明丢了」
        when(claimService.appScopedRoleCodes(any(), any())).thenReturn(APP_SCOPED_ROLES);
        // 目录 provider 返回空：本类的主体夹具带着 uuid 与邮箱，三档取值都不需要补查。
        // 补查那条路（旧授权快照缺字段）由 OidcSubjectResolverTest 专门钉，这里不重复。
        ObjectProvider<UserDirectoryPort> directory = mock(ObjectProvider.class);
        return new SecurityConfig(
                mock(RestAuthenticationEntryPoint.class),
                mock(RestAccessDeniedHandler.class),
                mock(ScimSecurityErrorHandler.class),
                mock(MachineCredentialFilter.class),
                mock(ApiPermissionAuthorizationManager.class),
                mock(PasswordHasher.class),
                mock(JdbcTemplate.class),
                mock(CorsConfigurationSource.class),
                claimService,
                new OidcSubjectResolver(directory));
    }

    /** 一条带人类主体的授权记录：属性里存的是登录时那个 UserPrincipal 的快照。 */
    private static OAuth2Authorization userAuthorization(String subSource) {
        return OAuth2Authorization.withRegisteredClient(client(subSource))
                .principalName("zhangsan")
                .authorizationGrantType(AuthorizationGrantType.AUTHORIZATION_CODE)
                .attribute(Principal.class.getName(), new UsernamePasswordAuthenticationToken(
                        userPrincipal(), null, List.of()))
                .build();
    }

    /** 一条机器对机器的授权记录：没有 Principal 属性，sub 与 roles 只能从存下来的 id_token 里取。 */
    private static OAuth2Authorization machineAuthorization() {
        return OAuth2Authorization.withRegisteredClient(client("UUID"))
                .principalName(CLIENT_ID)
                .authorizationGrantType(AuthorizationGrantType.CLIENT_CREDENTIALS)
                .token(new OidcIdToken("id-token-value", Instant.now().minusSeconds(10),
                        Instant.now().plusSeconds(300), Map.of("sub", "agent:42", "aud", CLIENT_ID,
                                "roles", ROLES_FROM_ID_TOKEN)))
                .build();
    }

    /**
     * 一个带着（或不带）{@code nexusiam.sub_source} 标记的注册客户端。
     *
     * <p>{@code subSource == null} 时刻意<b>不写</b>那个键，而不是写一个 null 进去：
     * 内置控制台客户端不是 {@code OidcClientRegistrar} 写下的，它身上根本没有这个标记。</p>
     */
    private static RegisteredClient client(String subSource) {
        ClientSettings.Builder settings = ClientSettings.builder();
        if (subSource != null) {
            settings.setting(OidcClientRegistrar.SETTING_SUB_SOURCE, subSource);
        }
        return RegisteredClient.withId(REGISTERED_CLIENT_ID)
                .clientId(CLIENT_ID)
                .clientName("示例应用")
                .scope("openid")
                .authorizationGrantType(AuthorizationGrantType.AUTHORIZATION_CODE)
                .redirectUri("https://app.example.com/callback")
                .clientSettings(settings.build())
                .build();
    }

    /** 六个标准声明的取值来源字段全部填上，少一个就会让对应的断言变成空转。 */
    private static UserPrincipal userPrincipal() {
        return UserPrincipal.builder()
                .id(11L)
                .uuid(UUID)
                .tenantId(7L)
                .tenantCode("acme")
                .username("zhangsan")
                .displayName("张三")
                .email(EMAIL)
                .mobile("13800000000")
                .avatar("https://cdn.acme.test/a.png")
                .locale("zh-CN")
                .principalType(UserPrincipal.TYPE_USER)
                .primaryOrgId(3L)
                .orgIds(List.of(3L))
                .groupCodes(List.of("g1"))
                .roleCodes(List.of("r1"))
                .build();
    }
}
