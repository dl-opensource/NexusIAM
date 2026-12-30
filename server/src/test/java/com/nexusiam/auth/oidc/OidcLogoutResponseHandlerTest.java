package com.nexusiam.auth.oidc;

import com.nexusiam.auth.LoginOrchestrator;
import com.nexusiam.common.tenant.TenantContext;
import com.nexusiam.identity.principal.UserPrincipal;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.mockito.ArgumentCaptor;
import org.mockito.InOrder;
import org.springframework.mock.web.MockHttpServletRequest;
import org.springframework.mock.web.MockHttpServletResponse;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.core.Authentication;
import org.springframework.security.core.authority.AuthorityUtils;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.security.oauth2.core.oidc.OidcIdToken;
import org.springframework.security.oauth2.server.authorization.oidc.authentication.OidcLogoutAuthenticationToken;
import org.springframework.security.web.RedirectStrategy;

import java.time.Instant;
import java.util.List;
import java.util.Map;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertSame;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.doThrow;
import static org.mockito.Mockito.inOrder;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.verifyNoInteractions;

/**
 * RP-Initiated Logout 响应处理器（纯 Mockito + {@code MockHttpServletRequest/Response}，不起 Spring）。
 *
 * <p>四件事必须断言：</p>
 * <ol>
 *   <li><b>本平台的会话台账要在重定向之前关闭。</b>{@code sendRedirect} 提交响应之后，
 *       清可信设备 Cookie 的那个 {@code Set-Cookie} 头无法再写入；
 *       而 SAS 的默认实现完全不感知 {@code nxi_session}，不补这一步就会留下失效会话。</li>
 *   <li><b>重定向目标只认已认证令牌上那一个。</b>回读请求参数即构成开放重定向，
 *       provider 校验的是令牌上那份，攻击者修改的是请求上那份。</li>
 *   <li><b>关闭台账失败不能把浏览器会话留在登录态。</b>那属于安全控制上的 fail-open。</li>
 *   <li><b>没有浏览器会话时不得关闭其他会话。</b>服务端到服务端调用该端点时无会话可关。</li>
 * </ol>
 */
class OidcLogoutResponseHandlerTest {

    private static final String CLIENT_ID = "sample-oidc-app";
    private static final String APP_REDIRECT = "https://app.example.com/after-logout";
    private static final String PORTAL_LOGIN = "http://localhost:5173/login";
    private static final String SESSION_ID = "session-1";

    private LoginOrchestrator loginOrchestrator;
    private RedirectStrategy redirectStrategy;

    @BeforeEach
    void setUp() {
        loginOrchestrator = mock(LoginOrchestrator.class);
        redirectStrategy = mock(RedirectStrategy.class);
        SecurityContextHolder.clearContext();
    }

    @AfterEach
    void tearDown() {
        SecurityContextHolder.clearContext();
    }

    // ============================== 顺序：先关账，再重定向 ==============================

    @Test
    @DisplayName("先关自家的账再重定向：sendRedirect 会提交响应，之后 Set-Cookie 就加不上去了")
    void localLedgerIsClosedBeforeTheRedirectIsCommitted() throws Exception {
        MockHttpServletRequest request = request(true);
        MockHttpServletResponse response = new MockHttpServletResponse();

        handler(PORTAL_LOGIN).onAuthenticationSuccess(request, response, authenticated(APP_REDIRECT, "xyz"));

        InOrder order = inOrder(loginOrchestrator, redirectStrategy);
        order.verify(loginOrchestrator).logout(eq(request), eq(response), eq(OidcLogoutResponseHandler.REASON));
        order.verify(redirectStrategy).sendRedirect(eq(request), eq(response), eq(APP_REDIRECT + "?state=xyz"));
    }

    @Test
    @DisplayName("登出原因用 RP_LOGOUT：与门户自助登出分开，事后才看得出这一次是应用发起的")
    void logoutCarriesADistinctReason() throws Exception {
        handler(PORTAL_LOGIN).onAuthenticationSuccess(request(true), new MockHttpServletResponse(),
                authenticated(APP_REDIRECT, null));

        verify(loginOrchestrator).logout(any(), any(), eq("RP_LOGOUT"));
    }

    // ============================== 开放重定向 ==============================

    @Test
    @DisplayName("重定向目标取自已认证令牌，不回读请求参数：否则就是一个开放重定向")
    void redirectTargetComesFromTheAuthenticatedTokenNotFromTheRequest() throws Exception {
        MockHttpServletRequest request = request(true);
        // 攻击者能改的只有请求上这一份；provider 校验的是令牌上那一份
        request.setParameter("post_logout_redirect_uri", "https://evil.example.com/phish");

        handler(PORTAL_LOGIN).onAuthenticationSuccess(request, new MockHttpServletResponse(),
                authenticated(APP_REDIRECT, null));

        assertEquals(APP_REDIRECT, redirectedTo(request));
    }

    @Test
    @DisplayName("state 原样带回去，并按 SAS 的语义先做 UTF-8 编码")
    void stateIsAppendedAndUrlEncoded() throws Exception {
        MockHttpServletRequest request = request(true);

        handler(PORTAL_LOGIN).onAuthenticationSuccess(request, new MockHttpServletResponse(),
                authenticated(APP_REDIRECT, "a b"));

        assertEquals(APP_REDIRECT + "?state=a%20b", redirectedTo(request));
    }

    @Test
    @DisplayName("回调地址自带查询串时 state 用 & 追加，不覆盖原参数")
    void stateIsAppendedToAnExistingQueryString() throws Exception {
        MockHttpServletRequest request = request(true);

        handler(PORTAL_LOGIN).onAuthenticationSuccess(request, new MockHttpServletResponse(),
                authenticated(APP_REDIRECT + "?x=1", "xyz"));

        assertEquals(APP_REDIRECT + "?x=1&state=xyz", redirectedTo(request));
    }

    // ============================== 没有 post_logout_redirect_uri ==============================

    @Test
    @DisplayName("RP 没登记 post_logout_redirect_uri 时回门户登录页：后端根路径上没有页面，SAS 的默认 \"/\" 会是 404")
    void absentRedirectUriFallsBackToThePortalLoginPage() throws Exception {
        MockHttpServletRequest request = request(true);

        handler(PORTAL_LOGIN).onAuthenticationSuccess(request, new MockHttpServletResponse(),
                authenticated(null, null));

        assertEquals(PORTAL_LOGIN, redirectedTo(request));
    }

    @Test
    @DisplayName("回门户登录页时要带上解析出的租户：否则用户登出后落在默认租户的登录页上")
    void thePortalFallbackCarriesTheResolvedTenant() throws Exception {
        MockHttpServletRequest request = request(true);
        TenantContext.Ctx ctx = TenantContext.Ctx.builder().tenantId(9L).build();
        ctx.setTenantCode("tenantb");
        try {
            TenantContext.set(ctx);

            handler(PORTAL_LOGIN).onAuthenticationSuccess(request, new MockHttpServletResponse(),
                    authenticated(null, null));

            assertEquals(PORTAL_LOGIN + "?tenant=tenantb", redirectedTo(request),
                    "浏览器是从应用侧过来的，路径前缀与 X-Tenant-Code 两个租户入口都用不了；"
                            + "少了这个参数，登出之后看到的是默认租户的品牌与登录表单");
        } finally {
            TenantContext.clear();
        }
    }

    @Test
    @DisplayName("门户地址也没配时退回 SAS 的默认落点，而不是原地不动")
    void blankPortalUrlFallsBackToRoot() throws Exception {
        MockHttpServletRequest request = request(true);

        handler("").onAuthenticationSuccess(request, new MockHttpServletResponse(), authenticated(null, null));

        assertEquals("/", redirectedTo(request));
    }

    // ============================== 关账失败：不能把浏览器会话留在登录态 ==============================

    @Test
    @DisplayName("关账抛异常时仍然清掉浏览器会话：登出是安全控制，这一支必须 fail closed")
    void ledgerFailureStillClearsTheBrowserSession() throws Exception {
        MockHttpServletRequest request = request(true);
        UserPrincipal user = UserPrincipal.builder().id(7L).tenantId(1L).username("zhangsan").build();
        SecurityContextHolder.getContext().setAuthentication(authenticatedAs(user));
        doThrow(new IllegalStateException("audit down")).when(loginOrchestrator).logout(any(), any(), any());

        handler(PORTAL_LOGIN).onAuthenticationSuccess(request, new MockHttpServletResponse(),
                authenticated(APP_REDIRECT, null));

        assertNull(SecurityContextHolder.getContext().getAuthentication(),
                "关账失败也不能把浏览器会话留在登录态");
        verify(redirectStrategy).sendRedirect(eq(request), any(), eq(APP_REDIRECT));
    }

    // ============================== 无浏览器会话：无账可关 ==============================

    @Test
    @DisplayName("只带 id_token_hint、没有浏览器会话时不去关账，但重定向照常")
    void withoutABrowserSessionThereIsNothingOfOursToClose() throws Exception {
        MockHttpServletRequest request = request(true);

        handler(PORTAL_LOGIN).onAuthenticationSuccess(request, new MockHttpServletResponse(),
                authenticated(APP_REDIRECT, null, null));

        verifyNoInteractions(loginOrchestrator);
        assertEquals(APP_REDIRECT, redirectedTo(request));
    }

    @Test
    @DisplayName("principal 未认证时同样不去关账")
    void withAnUnauthenticatedPrincipalThereIsNothingOfOursToClose() throws Exception {
        MockHttpServletRequest request = request(true);
        Authentication anonymous = new UsernamePasswordAuthenticationToken("nobody", "n/a");
        OidcLogoutAuthenticationToken token = new OidcLogoutAuthenticationToken(
                idToken(), anonymous, SESSION_ID, CLIENT_ID, APP_REDIRECT, null);

        handler(PORTAL_LOGIN).onAuthenticationSuccess(request, new MockHttpServletResponse(), token);

        verifyNoInteractions(loginOrchestrator);
        assertEquals(APP_REDIRECT, redirectedTo(request));
    }

    // ============================== 交给观测过滤器的归属信息 ==============================

    @Test
    @DisplayName("把已认证令牌挂回 request：观测过滤器靠它才能将该阶段归属到正确的应用与用户")
    void theAuthenticatedTokenIsExposedToTheObservationFilter() throws Exception {
        MockHttpServletRequest request = request(true);
        OidcLogoutAuthenticationToken token = authenticated(APP_REDIRECT, null);

        handler(PORTAL_LOGIN).onAuthenticationSuccess(request, new MockHttpServletResponse(), token);

        assertSame(token, request.getAttribute(OidcRequestContext.ATTR_LOGOUT_TOKEN));
    }

    @Test
    @DisplayName("权威客户端取自 id_token 的 aud，不是可选的 client_id 参数")
    void clientIdComesFromTheIdTokenAudience() {
        assertEquals(CLIENT_ID, OidcLogoutResponseHandler.clientIdOf(authenticated(APP_REDIRECT, null)));
    }

    // ============================== 辅助 ==============================

    private OidcLogoutResponseHandler handler(String portalLoginUrl) {
        return new OidcLogoutResponseHandler(loginOrchestrator, redirectStrategy, portalLoginUrl);
    }

    private String redirectedTo(MockHttpServletRequest request) throws Exception {
        ArgumentCaptor<String> captor = ArgumentCaptor.forClass(String.class);
        verify(redirectStrategy).sendRedirect(eq(request), any(), captor.capture());
        return captor.getValue();
    }

    private static MockHttpServletRequest request(boolean withSession) {
        MockHttpServletRequest request = new MockHttpServletRequest("GET", "/connect/logout");
        if (withSession) {
            request.getSession(true);
        }
        return request;
    }

    private static OidcLogoutAuthenticationToken authenticated(String postLogoutRedirectUri, String state) {
        return authenticated(postLogoutRedirectUri, state, SESSION_ID);
    }

    private static OidcLogoutAuthenticationToken authenticated(String postLogoutRedirectUri, String state,
                                                               String sessionId) {
        UserPrincipal user = UserPrincipal.builder().id(7L).tenantId(1L).username("zhangsan").build();
        return new OidcLogoutAuthenticationToken(idToken(), authenticatedAs(user), sessionId,
                CLIENT_ID, postLogoutRedirectUri, state);
    }

    private static Authentication authenticatedAs(UserPrincipal user) {
        return new UsernamePasswordAuthenticationToken(user, "n/a", AuthorityUtils.NO_AUTHORITIES);
    }

    private static OidcIdToken idToken() {
        Instant now = Instant.now();
        return new OidcIdToken("id-token-value", now.minusSeconds(60), now.plusSeconds(3600), Map.of(
                "iss", "http://localhost:8080",
                "sub", "7",
                "aud", List.of(CLIENT_ID),
                "iat", now.minusSeconds(60).getEpochSecond(),
                "exp", now.plusSeconds(3600).getEpochSecond()));
    }
}
