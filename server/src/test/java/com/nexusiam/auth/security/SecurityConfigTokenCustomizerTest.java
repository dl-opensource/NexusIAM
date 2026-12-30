package com.nexusiam.auth.security;

import com.nexusiam.app.service.OidcClientRegistrar;
import com.nexusiam.auth.oidc.OidcSubjectResolver;
import com.nexusiam.auth.oidc.TokenClaimService;
import com.nexusiam.config.SecurityGraphObjectMappers;
import com.nexusiam.crypto.PasswordHasher;
import com.nexusiam.identity.principal.UserPrincipal;
import com.nexusiam.identity.spi.UserDirectoryPort;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.nexusiam.sync.scim.ScimSecurityErrorHandler;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.ObjectProvider;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.core.Authentication;
import org.springframework.security.oauth2.core.AuthorizationGrantType;
import org.springframework.security.oauth2.jose.jws.SignatureAlgorithm;
import org.springframework.security.oauth2.jwt.JwsHeader;
import org.springframework.security.oauth2.jwt.JwtClaimsSet;
import org.springframework.security.oauth2.server.authorization.OAuth2TokenType;
import org.springframework.security.oauth2.server.authorization.client.RegisteredClient;
import org.springframework.security.oauth2.server.authorization.settings.ClientSettings;
import org.springframework.security.oauth2.server.authorization.token.JwtEncodingContext;
import org.springframework.web.cors.CorsConfigurationSource;

import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.atomic.AtomicReference;

import static org.junit.jupiter.api.Assertions.assertDoesNotThrow;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.ArgumentMatchers.same;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

/**
 * 断言 {@link SecurityConfig#tokenCustomizer()} 实际写进令牌的那些声明。
 *
 * <p>{@code SecurityConfigClaimScopesTest} 覆盖 {@code releasesStandard} 那张「哪一族声明由哪个
 * scope 释放」的表，但不覆盖签发本身：把标准声明整段限定在 {@code if (idToken)} 里、
 * 访问令牌一个都取不到时，只覆盖分类表的测试仍全部通过。本类直接驱动那个 lambda，令牌类型是入参，
 * 因此「哪种令牌带哪些声明」是断言出来的，而非读代码推断。</p>
 *
 * <p>{@code roles} 是一个刻意的例外：它对着 {@code TokenClaimService} 的<b>打桩返回值</b>断言。
 * 这不违背上面那条「mock 掉即退化为同义反复」：按应用收窄本身由
 * {@code TokenClaimServiceTest} 与 {@code AuthzQueryServiceTest} 逐层断言，
 * 本类验证的是另一件事：定制器把 {@code roles} 交给了那次按应用的实时查询，
 * 并且传入的是本次签发用的那个注册客户端，而不是继续读 {@code principal.getRoleCodes()}
 * 这份登录时的全量快照。两种实现都会使令牌里含有 roles，只有一种不会把 IAM 的
 * 平台管理角色发给业务应用。</p>
 *
 * <p>不起 Spring 上下文（本仓测试一律不起），改为手工构造 {@code JwtEncodingContext}：
 * {@code JwtEncodingContext.with(...)} 是公开工厂，十个构造依赖全部 mock，
 * 用带类型的 mock 而不是 null，使后续给 {@code SecurityConfig} 增删依赖或调换顺序时
 * 这里编译失败，而不是用一串 null 静默地继续通过。唯一的例外是
 * {@code OidcSubjectResolver}：{@code sub} 正是本类要断言的对象，把它也 mock 掉，
 * 「解析器返回的值被写进了 sub」即退化为同义反复。</p>
 */
class SecurityConfigTokenCustomizerTest {

    private static final OAuth2TokenType ID_TOKEN =
            new OAuth2TokenType(TokenClaimService.TOKEN_TYPE_ID_TOKEN);

    /** nxi_user 派生、受 scope 约束的那六个标准声明。 */
    private static final List<String> STANDARD_SIX = List.of(
            "preferred_username", "name", "picture", "locale", "email", "phone_number");

    /** 不受 scope 约束的 IAM 自有声明，两种令牌都恒定带着。 */
    private static final List<String> IAM_CLAIMS =
            List.of("sub", "uuid", "tenant_id", "tenant_code", "principal_type", "roles", "groups", "org_ids");

    /** 主体的 uuid，32 位十六进制，与 {@code CodecUtils.uuid()} 的形状一致。 */
    private static final String UUID = "3f9a1c7b6d5e4f20817a6b5c4d3e2f10";

    /**
     * 打桩的 {@code TokenClaimService.appScopedRoleCodes} 的返回值。
     *
     * <p>刻意与主体夹具里的 {@code roleCodes}（{@code r1}）不同值：两者相同时，
     * 「令牌里的 roles 来自按应用实时查询的那一次调用」与「来自登录时的快照」这两种实现
     * 都会使同一条断言通过，而后者正是要阻止的回归。</p>
     */
    private static final List<String> APP_SCOPED_ROLES = List.of("crm-ops", "crm-sales");

    private static final String EMAIL = "zhangsan@acme.test";

    private static final Set<String> ALL_SCOPES = Set.of("openid", "profile", "email", "phone");

    @Test
    @DisplayName("access_token 在拿到对应 scope 时带齐那六个标准声明")
    void accessTokenCarriesTheStandardClaimsItsScopesRelease() {
        Map<String, Object> claims = claimsFor(OAuth2TokenType.ACCESS_TOKEN, ALL_SCOPES, userPrincipal());

        for (String name : STANDARD_SIX) {
            assertTrue(claims.containsKey(name),
                    "access_token 少了标准声明 " + name + "：资源服务器拿着一张 scope 齐备的访问令牌"
                            + "却不知道用户是谁，只能再调一次 /userinfo。这六个键被 OidcClaimCatalog 归入"
                            + "「默认下发、不接受按应用配置」，追加声明那条路同样走不通");
        }
        // 值也要匹配，否则 containsKey 通过而内容是空串也算通过
        assertEquals("zhangsan", claims.get("preferred_username"));
        assertEquals("张三", claims.get("name"));
        assertEquals("zhangsan@acme.test", claims.get("email"));
        assertEquals("13800000000", claims.get("phone_number"));
        assertEquals("https://cdn.acme.test/a.png", claims.get("picture"));
        assertEquals("zh-CN", claims.get("locale"));
    }

    @Test
    @DisplayName("access_token 上的标准声明仍然一族一族按 scope 放行")
    void accessTokenIsStillScopeGatedFamilyByFamily() {
        Map<String, Object> claims = claimsFor(OAuth2TokenType.ACCESS_TOKEN, Set.of("openid", "email"),
                userPrincipal());

        assertEquals("zhangsan@acme.test", claims.get("email"), "申请了 email 就该拿到 email");
        for (String name : List.of("preferred_username", "name", "picture", "locale")) {
            assertFalse(claims.containsKey(name),
                    name + " 属于 profile 族，只申请了 openid+email 的应用不该在访问令牌里拿到它："
                            + "同意页上没有这一项，用户没同意过");
        }
        assertFalse(claims.containsKey("phone_number"),
                "phone_number 属于 phone 族，未申请 phone 就下发等于越权");
    }

    @Test
    @DisplayName("只请求 openid 的应用，access_token 里一个标准声明都没有")
    void openidAlonePutsNoStandardClaimIntoTheAccessToken() {
        Map<String, Object> claims = claimsFor(OAuth2TokenType.ACCESS_TOKEN, Set.of("openid"), userPrincipal());

        for (String name : STANDARD_SIX) {
            assertFalse(claims.containsKey(name),
                    name + " 在只授予 openid 时进了访问令牌，这是越权下发用户资料");
        }
    }

    /**
     * 标准声明是<b>扩展</b>到 access_token，不是从 id_token 搬走。
     * 少了这条，把整段限定在 id_token 的改法也能让上面几条通过。
     */
    @Test
    @DisplayName("id_token 仍带这六个声明")
    void idTokenStillCarriesThem() {
        Map<String, Object> claims = claimsFor(ID_TOKEN, ALL_SCOPES, userPrincipal());

        for (String name : STANDARD_SIX) {
            assertTrue(claims.containsKey(name), "id_token 丢了标准声明 " + name + "：改动应当是扩展而不是搬移");
        }
    }

    @Test
    @DisplayName("IAM 自有声明不受 scope 约束，两种令牌都恒定下发")
    void iamClaimsAreOnBothTokenTypesRegardlessOfScope() {
        for (OAuth2TokenType tokenType : List.of(OAuth2TokenType.ACCESS_TOKEN, ID_TOKEN)) {
            Map<String, Object> claims = claimsFor(tokenType, Set.of("openid"), userPrincipal());
            for (String name : IAM_CLAIMS) {
                assertTrue(claims.containsKey(name),
                        tokenType.getValue() + " 少了 IAM 自有声明 " + name
                                + "：接入方做授权判断靠的就是它们，而 scope 词表里没有对应项，"
                                + "一旦受 scope 约束就再也发不出去了");
            }
        }
    }

    /**
     * roles 必须是「按这个 client 现查的应用命名空间角色」，不是登录时快照里的全部生效角色。
     *
     * <p>夹具里的主体带着 {@code r1}，打桩的解析器返回 {@link #APP_SCOPED_ROLES}，两者不同值 ——
     * 令牌里出现哪一个，直接说明定制器读的是哪一路。少掉这次委派，
     * 一个同时持有 {@code TENANT_ADMIN} 与若干业务应用角色的主体，会把 IAM 自己的管理角色
     * 一并端进业务应用的 access_token，而下游 PEP 是照着 {@code roles} 判权的。</p>
     */
    @Test
    @DisplayName("roles 来自按应用现查的那一次调用，且递进去的是本次签发的注册客户端")
    void rolesComeFromTheAppScopedLookupNotThePrincipalSnapshot() {
        for (OAuth2TokenType tokenType : List.of(OAuth2TokenType.ACCESS_TOKEN, ID_TOKEN)) {
            TokenClaimService claimService = stubbedClaimService();
            RegisteredClient registeredClient = client("UUID");

            Map<String, Object> claims =
                    runCustomizer(tokenType, ALL_SCOPES, userPrincipal(), claimService, registeredClient);

            assertEquals(APP_SCOPED_ROLES, claims.get("roles"),
                    tokenType.getValue() + " 的 roles 不是按应用现查出来的那一份："
                            + "定制器又回去读 principal.getRoleCodes() 这份登录时的全量快照了");
            // 客户端必须真的递进去：命名空间就是从它身上的归属标记解析出来的，
            // 递一个 null 会让每个应用都落到平台档，业务应用仍拿到 TENANT_ADMIN
            verify(claimService).appScopedRoleCodes(same(registeredClient), any(UserPrincipal.class));
        }
    }

    /**
     * 回归断言：写进令牌的集合声明必须能在授权服务器那份带白名单的 ObjectMapper 下完整往返。
     *
     * <p>签发时 SAS 把这些 claims 原样存进 oauth2_authorization 的令牌 metadata 列，「回显令牌明文」
     * 这类路径再用 {@link SecurityGraphObjectMappers#authorizationServerCompatible()} 读回。而
     * {@code appScopedRoleCodes} 在「本应用命名空间里没有角色」时返回的正是 {@code List.of()}，
     * 序列化后是 {@code java.util.ImmutableCollections$ListN} —— 既不在白名单里也没有公开构造器，
     * 读回时直接抛 {@code not in the allowlist}，管理员收到「读取授权失败」，令牌明文永远无法回显。
     * 定制器必须在写入声明的这道边界把集合复制成 ArrayList / LinkedHashMap。</p>
     *
     * <p>夹具里的 {@code org_ids} / {@code groups} 也是 {@code List.of(...)}（不可变），
     * 一并被这条断言覆盖：它们目前来自 {@code UserDirectoryPortImpl#mutable} 已是 ArrayList，
     * 但其他主体装配路径未必如此，这条边界不应依赖每个取值来源各自处理。</p>
     */
    @Test
    @DisplayName("令牌里的集合声明可被授权服务器的白名单 mapper 反序列化（回显令牌明文那条路）")
    void claimCollectionsSurviveTheAuthorizationServerMapperRoundTrip() throws Exception {
        TokenClaimService claimService = mock(TokenClaimService.class);
        when(claimService.extraClaims(any(), any(), any(), any())).thenReturn(Map.of());
        // 正是触发缺陷的取值：这个用户在本次签发的应用命名空间里没有任何角色
        when(claimService.appScopedRoleCodes(any(), any())).thenReturn(List.of());

        Map<String, Object> claims =
                runCustomizer(OAuth2TokenType.ACCESS_TOKEN, ALL_SCOPES, userPrincipal(), claimService, null);

        ObjectMapper mapper = SecurityGraphObjectMappers.authorizationServerCompatible();
        String json = mapper.writeValueAsString(claims);
        Map<?, ?> roundTripped = assertDoesNotThrow(() -> mapper.readValue(json, Map.class),
                "令牌 metadata 里出现了白名单不放行、或没有公开构造器的集合类型：「回显令牌明文」"
                        + "读取授权时会抛 not in the allowlist，令牌明文永远回显不出来");

        assertEquals(List.of(), roundTripped.get("roles"), "空的 roles 往返后内容变了");
        assertEquals(List.of(3L), roundTripped.get("org_ids"), "org_ids 往返后内容变了");
        assertEquals(List.of("g1"), roundTripped.get("groups"), "groups 往返后内容变了");
    }

    /**
     * sub 是账号关联的锚点：SAS 默认用 {@code principal.getName()}（登录名）填充它，
     * 而登录名可改可复用。覆盖取值由该应用的「sub 来源」配置决定，
     * 未配置时为数字主键，即本特性引入前所有应用的行为，升级不得隐式改变它。
     */
    @Test
    @DisplayName("没配 sub 来源的应用，两种令牌的 sub 仍是数字主键，不是登录名")
    void subDefaultsToTheNumericUserIdOnBothTokenTypes() {
        for (OAuth2TokenType tokenType : List.of(OAuth2TokenType.ACCESS_TOKEN, ID_TOKEN)) {
            assertEquals("11", claimsFor(tokenType, ALL_SCOPES, userPrincipal()).get("sub"),
                    tokenType.getValue() + " 的 sub 不是数字主键：既有应用的账号关联会在一次升级里整体断掉");
        }
        // 有注册客户端、但 ClientSettings 里没有那个标记（内置控制台客户端就是这一类）同样走默认档
        for (OAuth2TokenType tokenType : List.of(OAuth2TokenType.ACCESS_TOKEN, ID_TOKEN)) {
            assertEquals("11", claimsForClient(tokenType, ALL_SCOPES, userPrincipal(), null).get("sub"),
                    tokenType.getValue() + " 的 sub 在「客户端没有 sub 来源标记」时变了");
        }
    }

    /**
     * 三档取值必须真的落进两种令牌的 {@code sub}，而且两种令牌同值。
     *
     * <p>分开钉「配置被读到」与「值被写进 sub」是不够的：签发路径上任何一处早退
     * （{@code tokenCustomizer} 开头那两个 return、{@code principal.getUuid() == null}）
     * 都会让配置读到了却没生效，而现象只是令牌里静静躺着数字主键。</p>
     */
    @Test
    @DisplayName("sub 跟着该应用的配置走：UUID 档是 uuid，EMAIL 档是邮箱，两种令牌同值")
    void subFollowsThePerApplicationConfiguration() {
        for (OAuth2TokenType tokenType : List.of(OAuth2TokenType.ACCESS_TOKEN, ID_TOKEN)) {
            assertEquals(UUID, claimsForClient(tokenType, ALL_SCOPES, userPrincipal(), "UUID").get("sub"),
                    tokenType.getValue() + " 的 sub 没有跟着 subSource=UUID 走");
            assertEquals(EMAIL, claimsForClient(tokenType, ALL_SCOPES, userPrincipal(), "EMAIL").get("sub"),
                    tokenType.getValue() + " 的 sub 没有跟着 subSource=EMAIL 走");
            assertEquals("11", claimsForClient(tokenType, ALL_SCOPES, userPrincipal(), "ID").get("sub"),
                    tokenType.getValue() + " 的 sub 在显式 ID 档下变了");
        }
    }

    /**
     * 配置值来自 {@code jwt_config}（JSON）与 {@code ClientSettings}（同样是序列化过的），
     * 大小写与空白都不该由管理员的手感决定。
     */
    @Test
    @DisplayName("sub 来源取值大小写与空白不敏感，认不出来就回落默认档")
    void subSourceIsNormalizedBeforeItIsUsed() {
        assertEquals(UUID, claimsForClient(OAuth2TokenType.ACCESS_TOKEN, ALL_SCOPES, userPrincipal(),
                "  uuid ").get("sub"), "小写带空格的配置值没有被归一化");
        assertEquals("11", claimsForClient(OAuth2TokenType.ACCESS_TOKEN, ALL_SCOPES, userPrincipal(),
                "USERNAME").get("sub"),
                "认不出来的取值必须回落默认档，而不是让 sub 变成 null 或那个字符串本身");
    }

    /**
     * uuid 不属于 profile / email / phone 任何一族，{@code releasesStandard} 那个循环
     * 永远不会放行它，所以它必须由 {@code tokenCustomizer} 显式写一行。
     * 少了这一行，界面上「uuid 恒定下发」的承诺就是假的。
     */
    @Test
    @DisplayName("uuid 是恒定声明：只授予 openid 也在，而且值就是主体的 uuid")
    void uuidIsReleasedEvenWhenOnlyOpenidIsGranted() {
        for (OAuth2TokenType tokenType : List.of(OAuth2TokenType.ACCESS_TOKEN, ID_TOKEN)) {
            assertEquals(UUID, claimsFor(tokenType, Set.of("openid"), userPrincipal()).get("uuid"),
                    tokenType.getValue() + " 里的 uuid 声明缺席或不对：它是恒定下发的 IAM 自有声明，"
                            + "不受 scope 约束，接入方要靠它做跨系统的账号关联");
        }
    }

    @Test
    @DisplayName("刷新令牌不经过声明定制，一个键都不写")
    void refreshTokenIsLeftAlone() {
        Map<String, Object> claims = claimsFor(OAuth2TokenType.REFRESH_TOKEN, ALL_SCOPES, userPrincipal());

        assertTrue(claims.isEmpty(),
                "刷新令牌被写进了声明：" + claims.keySet()
                        + "。它不是供资源服务器使用的凭据，写入用户资料只会扩大 PII 的散落范围");
    }

    /**
     * client_credentials 与 token_exchange 的机器分支里没有人类主体，
     * 此时既不该抛异常（这条 lambda 跑在终端用户的令牌请求里），也不该写任何用户声明。
     */
    @Test
    @DisplayName("没有人类主体时两种令牌都原样放过，不抛异常")
    void aMachinePrincipalGetsNoUserClaims() {
        Authentication client = new UsernamePasswordAuthenticationToken("sample-oidc-app", null, List.of());

        assertTrue(claimsFor(OAuth2TokenType.ACCESS_TOKEN, ALL_SCOPES, client).isEmpty(),
                "机器对机器的访问令牌里出现了用户声明");
        assertTrue(claimsFor(ID_TOKEN, ALL_SCOPES, client).isEmpty(),
                "机器对机器的 id_token 里出现了用户声明");
    }

    /**
     * 按应用追加的声明分 id_token / access_token 两套配置，
     * {@code TokenClaimService.configKey()} 靠传进去的这个字符串选用哪一套。
     *
     * <p>传错不会报错，只会静默读取另一套：管理员在「访问令牌追加字段」里勾选的内容出现在 id_token 上，
     * 反之亦然，而两边都有值，呈现为配置已生效。</p>
     */
    @Test
    @DisplayName("追加声明按当前令牌类型取配置，不是恒定取 id_token 那一套")
    void extraClaimsAreRequestedForTheTokenTypeBeingIssued() {
        TokenClaimService claimService = mock(TokenClaimService.class);
        when(claimService.extraClaims(any(), any(), any(), any())).thenReturn(Map.of());

        claimsFor(OAuth2TokenType.ACCESS_TOKEN, ALL_SCOPES, userPrincipal(), claimService);
        verify(claimService).extraClaims(any(), eq(TokenClaimService.TOKEN_TYPE_ACCESS_TOKEN), any(), any());

        claimsFor(ID_TOKEN, ALL_SCOPES, userPrincipal(), claimService);
        verify(claimService).extraClaims(any(), eq(TokenClaimService.TOKEN_TYPE_ID_TOKEN), any(), any());
    }

    // ============================== 夹具 ==============================

    /**
     * 跑一次真正的定制器，返回它写进 claims builder 的全部内容。
     *
     * @param principal 放进 SecurityContext 的那个对象；传非 UserPrincipal 即模拟机器流程
     */
    private static Map<String, Object> claimsFor(OAuth2TokenType tokenType, Set<String> scopes,
                                                 Object principal) {
        return runCustomizer(tokenType, scopes, principal, stubbedClaimService(), null);
    }

    /** 同上，但由调用方提供 {@code TokenClaimService}，以便事后核对定制器向它要了什么。 */
    private static Map<String, Object> claimsFor(OAuth2TokenType tokenType, Set<String> scopes,
                                                 Object principal, TokenClaimService claimService) {
        return runCustomizer(tokenType, scopes, principal, claimService, null);
    }

    /**
     * 同上，但由调用方指定该应用配的 sub 来源。
     *
     * <p>刻意不叫 {@code claimsFor}：与上面那个四参重载同名，传字面量 {@code null} 时
     * 两个重载都匹配，编译期就是歧义错误；而「这个 null 是没有客户端」这层意思也该由方法名说出来。</p>
     */
    private static Map<String, Object> claimsForClient(OAuth2TokenType tokenType, Set<String> scopes,
                                                      Object principal, String subSource) {
        return runCustomizer(tokenType, scopes, principal, stubbedClaimService(), client(subSource));
    }

    private static TokenClaimService stubbedClaimService() {
        TokenClaimService claimService = mock(TokenClaimService.class);
        // 必须打桩：未打桩的 mock 返回 null，紧接着的 forEach 就是 NPE，
        // 而失败现象会读起来像「签发路径崩了」，掩盖真正要断言的东西
        when(claimService.extraClaims(any(), any(), any(), any())).thenReturn(Map.of());
        // roles 同样要打桩：它现在由这次按应用的现查产出，未打桩就是 null，
        // 于是「roles 恒定下发」那条会读起来像声明丢了，而不是像它真正要说的东西
        when(claimService.appScopedRoleCodes(any(), any())).thenReturn(APP_SCOPED_ROLES);
        return claimService;
    }

    private static Map<String, Object> runCustomizer(OAuth2TokenType tokenType, Set<String> scopes,
                                                     Object principal, TokenClaimService claimService,
                                                     RegisteredClient registeredClient) {
        // 目录 provider 返回空：本类的主体夹具带着 uuid 与邮箱，三档取值都不需要补查。
        // 补查那条路（旧授权快照缺字段）由 OidcSubjectResolverTest 专门钉，这里不重复。
        ObjectProvider<UserDirectoryPort> directory = mock(ObjectProvider.class);
        SecurityConfig config = new SecurityConfig(
                mock(RestAuthenticationEntryPoint.class),
                mock(RestAccessDeniedHandler.class),
                mock(ScimSecurityErrorHandler.class),
                mock(MachineCredentialFilter.class),
                mock(ApiPermissionAuthorizationManager.class),
                mock(PasswordHasher.class),
                mock(JdbcTemplate.class),
                mock(CorsConfigurationSource.class),
                claimService,
                // 真的解析器而不是 mock：sub 正是本类要断言的东西，mock 掉它，
                // 「解析器返回的值被写进了 sub」即退化为同义反复
                new OidcSubjectResolver(directory));

        // build() 会在 claims 为空时抛 IllegalArgument("claims cannot be empty")，
        // 而「定制器什么都没写」正是下面两条用例要断言的结果，不能拿一个异常当断言的替身。
        // Builder.claims(Consumer) 是立刻用内部那张活的 map 回调的，从这里把它接出来直接读。
        AtomicReference<Map<String, Object>> sink = new AtomicReference<>();
        JwtClaimsSet.Builder claims = JwtClaimsSet.builder();
        claims.claims(sink::set);
        // JwsHeader 没有 builder()，公开工厂是 with(JwsAlgorithm)，而 RS256 挂在实现类
        // SignatureAlgorithm 上。算法本身不参与任何断言 —— 定制器只读 claims，不读 header
        JwtEncodingContext.Builder context =
                JwtEncodingContext.with(JwsHeader.with(SignatureAlgorithm.RS256), claims)
                        .tokenType(tokenType)
                        .principal(principal instanceof Authentication authentication
                                ? authentication
                                : new UsernamePasswordAuthenticationToken(principal, null, List.of()))
                        .authorizedScopes(scopes);
        if (registeredClient != null) {
            context.registeredClient(registeredClient);
        }

        config.tokenCustomizer().customize(context.build());
        // 用 LinkedHashMap 而不是 Map.copyOf：后者遇到 null 值会抛 NPE，
        // 那样「某个声明的值是 null」这条真实缺陷就会读起来像夹具崩了
        return new LinkedHashMap<>(sink.get());
    }

    /**
     * 一个带着（或不带）{@code nexusiam.sub_source} 标记的注册客户端。
     *
     * <p>{@code subSource == null} 时刻意<b>不写</b>那个键，而不是写一个 null 进去：
     * 内置控制台客户端不是 {@code OidcClientRegistrar} 写的，它身上根本没有这个标记，
     * 而「没有标记」与「标记的值是 null」在 {@code sourceOf} 里必须走同一条默认档。</p>
     */
    private static RegisteredClient client(String subSource) {
        ClientSettings.Builder settings = ClientSettings.builder();
        if (subSource != null) {
            settings.setting(OidcClientRegistrar.SETTING_SUB_SOURCE, subSource);
        }
        return RegisteredClient.withId("rc-1")
                .clientId("sample-oidc-app")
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
