package com.nexusiam.auth.oidc;

import com.nexusiam.authz.support.AppAccessGuard;
import com.nexusiam.common.api.ErrorCode;
import com.nexusiam.common.tenant.AppTenantDirectory;
import com.nexusiam.common.tenant.TenantContext;
import com.nexusiam.common.tenant.TenantFederationDirectory;
import com.nexusiam.identity.principal.UserPrincipal;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.ObjectProvider;
import org.springframework.security.authentication.AnonymousAuthenticationToken;
import org.springframework.security.authentication.AuthenticationProvider;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.core.Authentication;
import org.springframework.security.core.authority.SimpleGrantedAuthority;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.security.oauth2.core.OAuth2AuthenticationException;
import org.springframework.security.oauth2.server.authorization.authentication.OAuth2AuthorizationCodeRequestAuthenticationException;
import org.springframework.security.oauth2.server.authorization.authentication.OAuth2AuthorizationCodeRequestAuthenticationToken;

import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertSame;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.ArgumentMatchers.isNull;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.verifyNoInteractions;
import static org.mockito.Mockito.when;

/**
 * 授权端点上的两道断言（纯 Mockito，不起 Spring Security 链）：租户等值 + 应用授权模式。
 *
 * <p>租户等值覆盖的缺口：协议端点按 {@code client_id} 解析出租户、并把该租户送到浏览器登录页，
 * 这两步只保证「对的人登进对的租户」。真正阻止跨租户签发的是本断言 ——
 * 令牌里的 {@code tenant_id} 是<b>主体的</b>租户，issuer 又是单一全局值，
 * 少了它，租户 A 的用户登录后即可拿到租户 B 应用的令牌，而 B 的应用从协议层看不出异常。</p>
 *
 * <p>授权模式覆盖另一条：{@code nxi_app.authorization_mode} 必须在授权码路径上也被读取，
 * 否则无论配 EXPLICIT 还是 ALL 都照签。两条断言都在委派<b>之前</b>：
 * {@code OAuth2AuthorizationCodeRequestAuthenticationProvider} 成功时会把授权写进库并签发授权码，
 * 事后检查已经太晚。</p>
 */
class OidcTenantIsolationProviderTest {

    private static final String CLIENT_ID = "tenant-b-app";
    private static final Long USER_TENANT = 7L;
    private static final Long APP_TENANT = 9L;
    private static final Long APP_ID = 31L;
    private static final String APP_CODE = "tenant-b-app";
    private static final String GRANT_DENIED = "你没有访问应用 tenant-b-app 的权限："
            + "该应用的授权模式为 EXPLICIT，需要在「应用授权」中把用户、用户组、角色或组织授予这个应用";

    private static final AppAccessGuard.Verdict ALLOW = new AppAccessGuard.Verdict(true, null, null);

    private AuthenticationProvider delegate;
    private AppTenantDirectory appTenantDirectory;
    private AppAccessGuard appAccessGuard;
    private OidcTenantIsolationProvider provider;
    private TenantFederationDirectory federationDirectory;
    private ObjectProvider<TenantFederationDirectory> federationProvider;

    @BeforeEach
    @SuppressWarnings("unchecked")
    void setUp() {
        delegate = mock(AuthenticationProvider.class);
        appTenantDirectory = mock(AppTenantDirectory.class);
        appAccessGuard = mock(AppAccessGuard.class);
        when(appAccessGuard.check(any(), any(), any(), any(), any(), any(), any())).thenReturn(ALLOW);
        ObjectProvider<AppTenantDirectory> objectProvider = mock(ObjectProvider.class);
        when(objectProvider.getIfAvailable()).thenReturn(appTenantDirectory);
        federationDirectory = mock(TenantFederationDirectory.class);
        federationProvider = mock(ObjectProvider.class);
        when(federationProvider.getIfAvailable()).thenReturn(federationDirectory);
        provider = new OidcTenantIsolationProvider(delegate, objectProvider, appAccessGuard, federationProvider);
        loginAs(USER_TENANT);
    }

    @AfterEach
    void tearDown() {
        SecurityContextHolder.clearContext();
        TenantContext.clear();
    }

    @Test
    @DisplayName("主体与应用同租户：原样委派，结果一字不改")
    void sameTenantIsDelegatedUntouched() {
        when(appTenantDirectory.appOfClient(CLIENT_ID)).thenReturn(Optional.of(appOf(USER_TENANT)));
        Authentication request = authorizationRequest();
        Authentication expected = mock(Authentication.class);
        when(delegate.authenticate(request)).thenReturn(expected);

        assertSame(expected, provider.authenticate(request));
        verify(delegate).authenticate(request);
    }

    @Test
    @DisplayName("主体与应用不同租户：拒绝，且委派方一次都没被调到")
    void crossTenantIsRejectedBeforeTheDelegateRuns() {
        when(appTenantDirectory.appOfClient(CLIENT_ID)).thenReturn(Optional.of(appOf(APP_TENANT)));

        OAuth2AuthenticationException e = assertThrows(OAuth2AuthenticationException.class,
                () -> provider.authenticate(authorizationRequest()));

        assertEquals("access_denied", e.getError().getErrorCode(),
                "失败语义要走协议自己的错误码，由 SAS 的失败处理器落地；"
                        + "自己拼一个跳回 RP 的地址就是开放重定向——redirect_uri 此刻还没经过校验");
        verifyNoInteractions(delegate);
    }

    @Test
    @DisplayName("拒绝抛的是 SAS 失败处理器 checkcast 的那个子类：抛基类用户拿到的是 500")
    void theRejectionIsTheSubtypeTheFailureHandlerCastsTo() {
        when(appTenantDirectory.appOfClient(CLIENT_ID)).thenReturn(Optional.of(appOf(APP_TENANT)));

        OAuth2AuthenticationException e = assertThrows(OAuth2AuthenticationException.class,
                () -> provider.authenticate(authorizationRequest()));

        assertTrue(e instanceof OAuth2AuthorizationCodeRequestAuthenticationException,
                "OAuth2AuthorizationEndpointFilter 捕获的是基类 OAuth2AuthenticationException，"
                        + "但它的默认失败处理器 sendErrorResponse 第一条指令就是 "
                        + "checkcast OAuth2AuthorizationCodeRequestAuthenticationException。"
                        + "抛基类必然 ClassCastException，用户看到的是一个 500 而不是协议错误");
    }

    @Test
    @DisplayName("拒绝时不带请求令牌：sendErrorResponse 拿到 redirect_uri 就 302 出去，且从不复核它注册过没有")
    void theRejectionCarriesNoRequestToken() {
        when(appTenantDirectory.appOfClient(CLIENT_ID)).thenReturn(Optional.of(appOf(APP_TENANT)));

        OAuth2AuthorizationCodeRequestAuthenticationException e = assertThrows(
                OAuth2AuthorizationCodeRequestAuthenticationException.class,
                () -> provider.authenticate(authorizationRequest()));

        assertNull(e.getAuthorizationCodeRequestAuthentication(),
                "令牌非空且带 redirect_uri 时，sendErrorResponse 直接 "
                        + "UriComponentsBuilder.fromUriString(token.getRedirectUri()) 拼上 error/state 后 302，"
                        + "中间没有任何一次对注册客户端的校验。此刻 redirect_uri 还没经过 SAS 校验，"
                        + "把它交出去就是一条开放重定向；传 null 才会走 sendError(400) 那一支");
        assertEquals("登录账号与应用不属于同一个租户", e.getError().getDescription(),
                "这段描述会原样进 400 的响应体，必须是本文件的固定字面量，不能夹带任何请求内容");
        assertEquals(OidcAuthorizeDenyReason.CROSS_TENANT.uri(), e.getError().getUri(),
                "跨租户与授权模式两条拒绝共用 access_denied，只有这个标记能把它们区分开");
    }

    @Test
    @DisplayName("比较用的是主体身上的租户，不是 TenantContext 里那个")
    void thePrincipalTenantIsComparedNotTheContextTenant() {
        // 协议端点上 TenantContext 是 TenantResolveFilter 按 client_id 解析出来的，
        // 也就是「应用自己的租户」。拿它跟应用的租户比恒等，这道断言就成了装饰
        TenantContext.Ctx ctx = TenantContext.Ctx.builder().tenantId(APP_TENANT).build();
        ctx.setTenantCode("tenantb");
        TenantContext.set(ctx);
        when(appTenantDirectory.appOfClient(CLIENT_ID)).thenReturn(Optional.of(appOf(APP_TENANT)));

        assertThrows(OAuth2AuthenticationException.class, () -> provider.authenticate(authorizationRequest()));
        verifyNoInteractions(delegate);
    }

    @Test
    @DisplayName("client_id 查不到归属应用：交给 SAS 自己拒绝非法客户端，这里不抢它的话")
    void anUnknownClientIsLeftToTheAuthorizationServer() {
        when(appTenantDirectory.appOfClient(CLIENT_ID)).thenReturn(Optional.empty());
        Authentication request = authorizationRequest();
        when(delegate.authenticate(request)).thenReturn(null);

        provider.authenticate(request);

        verify(delegate).authenticate(request);
        verifyNoInteractions(appAccessGuard);
    }

    @Test
    @DisplayName("拒绝主体没有租户时跳过断言而不是：等值断言防的是「A 的人拿到 B 的令牌」，无租户主体不构成它")
    void aPrincipalWithoutATenantIsLetThrough() {
        loginAs(null);
        Authentication request = authorizationRequest();
        when(delegate.authenticate(request)).thenReturn(null);

        provider.authenticate(request);

        verify(delegate).authenticate(request);
        verify(appTenantDirectory, never()).appOfClient(any());
        verifyNoInteractions(appAccessGuard);
    }

    @Test
    @DisplayName("未登录的浏览器命中授权端点：静默跳过，不打那条每发起一次 SSO 就刷一行的 WARN")
    void anAnonymousRequestIsSkippedWithoutLookup() {
        // 真实链路：OAuth2AuthorizationEndpointFilter 排在 ExceptionTranslationFilter 的入口点之前，
        // 所以每个未登录的 SSO 第一跳都会先走到这里，此时 SecurityContext 里是匿名令牌
        SecurityContextHolder.getContext().setAuthentication(new AnonymousAuthenticationToken(
                "nexusiam", "anonymousUser", List.of(new SimpleGrantedAuthority("ROLE_ANONYMOUS"))));
        Authentication request = authorizationRequest();
        when(delegate.authenticate(request)).thenReturn(null);

        provider.authenticate(request);

        verify(delegate).authenticate(request);
        verify(appTenantDirectory, never()).appOfClient(any());
        verifyNoInteractions(appAccessGuard);
    }

    @Test
    @DisplayName("AppTenantDirectory 缺席时跳过：一个可选依赖不该让整台授权服务器起不来")
    @SuppressWarnings("unchecked")
    void aMissingDirectoryBeanIsNotFatal() {
        ObjectProvider<AppTenantDirectory> empty = mock(ObjectProvider.class);
        when(empty.getIfAvailable()).thenReturn(null);
        OidcTenantIsolationProvider withoutDirectory =
                new OidcTenantIsolationProvider(delegate, empty, appAccessGuard, mock(ObjectProvider.class));
        Authentication request = authorizationRequest();
        when(delegate.authenticate(request)).thenReturn(null);

        withoutDirectory.authenticate(request);

        verify(delegate).authenticate(request);
        verifyNoInteractions(appAccessGuard);
    }

    @Test
    @DisplayName("不是授权码请求的认证类型直接穿过，不去查应用归属")
    void otherAuthenticationTypesPassStraightThrough() {
        Authentication other = new UsernamePasswordAuthenticationToken("zhangsan", "n/a", List.of());
        when(delegate.authenticate(other)).thenReturn(other);

        assertSame(other, provider.authenticate(other));
        verifyNoInteractions(appTenantDirectory);
        verifyNoInteractions(appAccessGuard);
    }

    @Test
    @DisplayName("supports 由被装饰的 provider 决定：包装不能改变它认哪些认证类型")
    void supportsIsDelegated() {
        when(delegate.supports(OAuth2AuthorizationCodeRequestAuthenticationToken.class)).thenReturn(true);
        when(delegate.supports(UsernamePasswordAuthenticationToken.class)).thenReturn(false);

        assertTrue(provider.supports(OAuth2AuthorizationCodeRequestAuthenticationToken.class));
        assertFalse(provider.supports(UsernamePasswordAuthenticationToken.class));
    }

    // ======================= 应用授权模式（authorization_mode） =======================

    @Test
    @DisplayName("拒绝同租户但授权模式：一样在委派之前拒绝，文案原样进 400 响应体")
    void theGrantVerdictIsEnforcedBeforeTheDelegateRuns() {
        when(appTenantDirectory.appOfClient(CLIENT_ID)).thenReturn(Optional.of(appOf(USER_TENANT)));
        when(appAccessGuard.check(any(), any(), any(), any(), any(), any(), any()))
                .thenReturn(new AppAccessGuard.Verdict(false, ErrorCode.FORBIDDEN, GRANT_DENIED));

        OAuth2AuthorizationCodeRequestAuthenticationException e = assertThrows(
                OAuth2AuthorizationCodeRequestAuthenticationException.class,
                () -> provider.authenticate(authorizationRequest()));

        assertEquals("access_denied", e.getError().getErrorCode());
        assertEquals(GRANT_DENIED, e.getError().getDescription(),
                "授权模式拒绝必须复用 AppAccessGuard 产出的固定文案，这样五条协议入口对同一次拒绝"
                        + "给出的是同一句话；也保证描述里不含任何请求内容");
        assertNull(e.getAuthorizationCodeRequestAuthentication(),
                "这条分支和跨租户那条一样不能带请求令牌，否则 sendErrorResponse 会拿未校验的 redirect_uri 去 302");
        assertEquals(OidcAuthorizeDenyReason.GRANT_REQUIRED.uri(), e.getError().getUri(),
                "拒绝原因靠 error_uri 上的标记传给错误页：生产上真出过日志是同租户的 EXPLICIT 拒绝"
                        + "（tenantId=1 errorCode=FORBIDDEN），页面却说「账号与应用不属于同一个租户」");
        verifyNoInteractions(delegate);
    }

    @Test
    @DisplayName("guard 返回一个没预料到的错误码：不给它编原因，让错误页回落到通用文案")
    void anUnmappedGuardCodeCarriesNoReasonMark() {
        when(appTenantDirectory.appOfClient(CLIENT_ID)).thenReturn(Optional.of(appOf(USER_TENANT)));
        when(appAccessGuard.check(any(), any(), any(), any(), any(), any(), any()))
                .thenReturn(new AppAccessGuard.Verdict(false, ErrorCode.TENANT_FORBIDDEN, "固定文案"));

        OAuth2AuthorizationCodeRequestAuthenticationException e = assertThrows(
                OAuth2AuthorizationCodeRequestAuthenticationException.class,
                () -> provider.authenticate(authorizationRequest()));

        assertNull(e.getError().getUri(),
                "页面上只给一句结论优于为 guard 的新分支推测成因：错误的成因会把处置引向错误方向");
        verifyNoInteractions(delegate);
    }

    @Test
    @DisplayName("租户等值先于授权判定：跨租户时不把「本应用没授权」讲给别的租户的人听")
    void tenantEqualityIsDecidedBeforeTheGrantVerdict() {
        when(appTenantDirectory.appOfClient(CLIENT_ID)).thenReturn(Optional.of(appOf(APP_TENANT)));

        assertThrows(OAuth2AuthenticationException.class, () -> provider.authenticate(authorizationRequest()));

        verifyNoInteractions(appAccessGuard);
    }

    @Test
    @DisplayName("判定用的是应用自己的 tenantId / appId / code，PEP 来源是 OIDC，且不拿会话里的 clientIp 兜底")
    void theVerdictReceivesTheAppIdentityAndTheOidcPepSource() {
        when(appTenantDirectory.appOfClient(CLIENT_ID)).thenReturn(Optional.of(appOf(USER_TENANT)));
        Authentication request = authorizationRequest();
        when(delegate.authenticate(request)).thenReturn(null);

        provider.authenticate(request);

        verify(appAccessGuard).check(eq(USER_TENANT), eq(APP_ID), eq(APP_CODE), eq("EXPLICIT"),
                any(UserPrincipal.class), isNull(), eq(AppAccessGuard.PEP_OIDC));
    }

    // ======================= 跨租户联邦（租户等值唯一的例外） =======================

    @Test
    @DisplayName("有生效联邦且应用在清单里：放行，且不再走 guest 租户的授权模式")
    void anActiveFederationLetsTheHomeTenantUserIntoTheGuestApp() {
        when(appTenantDirectory.appOfClient(CLIENT_ID)).thenReturn(Optional.of(appOf(APP_TENANT)));
        allowFederation(Set.of(APP_ID));
        Authentication request = authorizationRequest();
        Authentication expected = mock(Authentication.class);
        when(delegate.authenticate(request)).thenReturn(expected);

        assertSame(expected, provider.authenticate(request));

        verifyNoInteractions(appAccessGuard);
    }

    @Test
    @DisplayName("联邦清单里没有这个应用：拒绝，且原因与「未配置联邦」区分，换账号重登对该情形无效")
    void aFederationWithoutThisAppInTheAllowListIsRejectedWithItsOwnReason() {
        when(appTenantDirectory.appOfClient(CLIENT_ID)).thenReturn(Optional.of(appOf(APP_TENANT)));
        allowFederation(Set.of(999L));

        OAuth2AuthorizationCodeRequestAuthenticationException e = assertThrows(
                OAuth2AuthorizationCodeRequestAuthenticationException.class,
                () -> provider.authenticate(authorizationRequest()));

        assertEquals(OidcAuthorizeDenyReason.FEDERATION_APP_DENIED.uri(), e.getError().getUri());
        assertNull(e.getAuthorizationCodeRequestAuthentication(),
                "联邦拒绝与另外两条拒绝走同一个出口，同样不能带请求令牌");
        verifyNoInteractions(delegate);
    }

    @Test
    @DisplayName("清单留空表示不限制应用——界面上就是这么写的")
    void aBlankAppAllowListMeansUnrestricted() {
        when(appTenantDirectory.appOfClient(CLIENT_ID)).thenReturn(Optional.of(appOf(APP_TENANT)));
        allowFederation(Set.of());
        Authentication request = authorizationRequest();
        when(delegate.authenticate(request)).thenReturn(null);

        provider.authenticate(request);

        verify(delegate).authenticate(request);
    }

    @Test
    @DisplayName("查的方向是 home→guest，不可交换：A 授权 B 的人进来不等于 B 授权 A 的人进来")
    void theFederationIsLookedUpInTheHomeToGuestDirection() {
        when(appTenantDirectory.appOfClient(CLIENT_ID)).thenReturn(Optional.of(appOf(APP_TENANT)));
        allowFederation(Set.of());
        Authentication request = authorizationRequest();
        when(delegate.authenticate(request)).thenReturn(null);

        provider.authenticate(request);

        verify(federationDirectory).active(USER_TENANT, APP_TENANT);
        verify(federationDirectory, never()).active(APP_TENANT, USER_TENANT);
    }

    @Test
    @DisplayName("拒绝没有联邦授权时跨租户仍：例外只由平台管理员显式签发的那条记录打开")
    void withoutAFederationCrossTenantIsStillRejected() {
        when(appTenantDirectory.appOfClient(CLIENT_ID)).thenReturn(Optional.of(appOf(APP_TENANT)));
        when(federationDirectory.active(USER_TENANT, APP_TENANT)).thenReturn(Optional.empty());

        OAuth2AuthenticationException e = assertThrows(OAuth2AuthenticationException.class,
                () -> provider.authenticate(authorizationRequest()));

        assertEquals(OidcAuthorizeDenyReason.CROSS_TENANT.uri(), e.getError().getUri());
        verifyNoInteractions(delegate);
    }

    @Test
    @DisplayName("拒绝联邦目录缺席时跨租户仍：可选依赖缺席只能让功能消失，不得放宽守卫条件")
    @SuppressWarnings("unchecked")
    void aMissingFederationBeanStillRejectsCrossTenant() {
        when(appTenantDirectory.appOfClient(CLIENT_ID)).thenReturn(Optional.of(appOf(APP_TENANT)));
        ObjectProvider<TenantFederationDirectory> absent = mock(ObjectProvider.class);
        when(absent.getIfAvailable()).thenReturn(null);
        OidcTenantIsolationProvider withoutFederation =
                new OidcTenantIsolationProvider(delegate, appTenantProvider(), appAccessGuard, absent);

        assertThrows(OAuth2AuthenticationException.class,
                () -> withoutFederation.authenticate(authorizationRequest()));
        verifyNoInteractions(delegate);
    }

    @Test
    @DisplayName("同租户签发一次都不查联邦目录：绝大多数部署没有联邦，不能为它付一次库的代价")
    void aSameTenantLoginNeverConsultsTheFederationDirectory() {
        when(appTenantDirectory.appOfClient(CLIENT_ID)).thenReturn(Optional.of(appOf(USER_TENANT)));
        Authentication request = authorizationRequest();
        when(delegate.authenticate(request)).thenReturn(null);

        provider.authenticate(request);

        verifyNoInteractions(federationDirectory);
    }

    // ============================== 夹具 ==============================

    private void allowFederation(Set<Long> allowedAppIds) {
        when(federationDirectory.active(USER_TENANT, APP_TENANT)).thenReturn(Optional.of(
                new TenantFederationDirectory.FederationRef(allowedAppIds, Set.of(), 3600)));
    }

    @SuppressWarnings("unchecked")
    private ObjectProvider<AppTenantDirectory> appTenantProvider() {
        ObjectProvider<AppTenantDirectory> objectProvider = mock(ObjectProvider.class);
        when(objectProvider.getIfAvailable()).thenReturn(appTenantDirectory);
        return objectProvider;
    }

    /** 一次查询返回的同一行快照：租户、主键、编码、授权模式。 */
    private static AppTenantDirectory.AppRef appOf(Long tenantId) {
        return new AppTenantDirectory.AppRef(tenantId, APP_ID, APP_CODE, "EXPLICIT");
    }

    /**
     * 授权端点收到的那种 token：SAS 的转换器产出，clientId 已经解析好挂在上面。
     * clientPrincipal 非空是 SAS 构造器里的硬断言，转换器取的正是 SecurityContext 里那个认证对象。
     */
    private static OAuth2AuthorizationCodeRequestAuthenticationToken authorizationRequest() {
        return new OAuth2AuthorizationCodeRequestAuthenticationToken(
                "https://idp.example.com/oauth2/authorize", CLIENT_ID,
                SecurityContextHolder.getContext().getAuthentication(),
                "https://b.example.com/callback", "state-xyz", Set.of("openid"), Map.of());
    }

    private static void loginAs(Long tenantId) {
        SecurityContextHolder.getContext().setAuthentication(new UsernamePasswordAuthenticationToken(
                UserPrincipal.builder()
                        .id(42L)
                        .tenantId(tenantId)
                        .username("zhangsan")
                        .principalType(UserPrincipal.TYPE_USER)
                        .build(),
                null, List.of()));
    }
}
