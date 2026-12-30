package com.nexusiam.auth.oidc;

import com.nexusiam.identity.principal.UserPrincipal;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.mockito.ArgumentCaptor;
import org.springframework.mock.web.MockHttpServletRequest;
import org.springframework.mock.web.MockHttpServletResponse;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.core.authority.AuthorityUtils;
import org.springframework.security.oauth2.core.oidc.OidcIdToken;
import org.springframework.security.oauth2.server.authorization.oidc.authentication.OidcLogoutAuthenticationToken;

import java.time.Instant;
import java.util.List;
import java.util.Map;
import java.util.concurrent.atomic.AtomicBoolean;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.doThrow;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.verifyNoInteractions;
import static org.mockito.Mockito.when;

/**
 * 端点观测过滤器（{@code MockHttpServletRequest/Response}，不起 Spring、不用 MockMvc）。
 *
 * <p>这一层存在的唯一理由是覆盖装饰器看不到的部分：失败请求、内省、落空的吊销。
 * 三件事必须断言：</p>
 * <ol>
 *   <li><b>授权端点的失败是 302，不是 4xx。</b>{@code OAuth2AuthorizationEndpointFilter} 对可重定向的
 *       错误一律 {@code sendRedirect} 回 {@code redirect_uri?error=…}。只按响应状态判定
 *       会把所有授权失败都记为成功，而这正是本层最需要捕获的情形。</li>
 *   <li><b>{@code /oauth2/revoke} 恒 200。</b>RFC 7009 要求「令牌不存在」也返回 200，
 *       因此「吊销成功」与「吊销了一个不存在的令牌」在 HTTP 层完全同形，
 *       只能靠装饰器把命中与否写回 request 属性来区分。</li>
 *   <li><b>{@code client_secret_basic} 里的密钥绝不能出现在任何记录字段里。</b>
 *       过滤器为取得 client_id 必须解析该头，解析结果是 {@code id:secret}，
 *       只取冒号前那一段；把整串写进流水等于把一份仍然有效的客户端凭据落库。</li>
 * </ol>
 */
class OidcEndpointObservationFilterTest {

    private static final String CLIENT_ID = "sample-oidc-app";
    private static final String CLIENT_SECRET = "super-secret-value";

    private OidcTokenRecordService recorder;
    private OidcTokenProperties properties;
    private OidcEndpointObservationFilter filter;

    @BeforeEach
    void setUp() {
        recorder = mock(OidcTokenRecordService.class);
        properties = mock(OidcTokenProperties.class);
        when(properties.isEnabled()).thenReturn(true);
        filter = new OidcEndpointObservationFilter(recorder, properties);
    }

    // ============================== 授权端点：失败是 302 ==============================

    @Test
    @DisplayName("授权失败是 302 重定向：必须去 Location 里找 error=，只看状态码会记成成功")
    void authorizeFailureHiddenBehindARedirectIsStillAFailure() throws Exception {
        MockHttpServletRequest request = get("/oauth2/authorize?client_id=" + CLIENT_ID + "&scope=openid");
        MockHttpServletResponse response = new MockHttpServletResponse();
        response.setStatus(302);
        response.setHeader("Location",
                "https://app.example.com/cb?error=invalid_scope&error_description=Unknown%20scope&state=xyz");

        invoke(request, response);

        OidcTokenRecordService.EventDraft draft = captured();
        assertEquals(OidcTokenPhases.AUTHORIZE_FAILED, draft.phase());
        assertEquals("FAILURE", draft.result());
        assertEquals("invalid_scope", draft.errorCode());
        assertEquals("Unknown scope", draft.errorMessage(), "error_description 要 URL 解码后再存");
        assertEquals(OidcEndpointObservationFilter.EVENT_AUTHORIZATION_DENIED, draft.auditEventType());
    }

    @Test
    @DisplayName("用户自己点「拒绝」是正常操作，不占用审计哈希链")
    void userCancellingIsNotAudited() throws Exception {
        MockHttpServletRequest request = get("/oauth2/authorize?client_id=" + CLIENT_ID);
        MockHttpServletResponse response = redirect("https://app.example.com/cb?error=access_denied&state=xyz");

        invoke(request, response);

        OidcTokenRecordService.EventDraft draft = captured();
        assertEquals(OidcTokenPhases.AUTHORIZE_FAILED, draft.phase());
        assertEquals("DENIED", draft.result());
        assertNull(draft.auditEventType(), "每个人点一次拒绝就写一行审计，哈希链会被正常操作灌满");
    }

    @Test
    @DisplayName("授权成功不在这里记：装饰器已经会记 CONSENT_STATE_SAVED 或 CODE_ISSUED")
    void successfulAuthorizeIsLeftToTheDecorator() throws Exception {
        invoke(get("/oauth2/authorize?client_id=" + CLIENT_ID), redirect("https://app.example.com/cb?code=abc"));

        verifyNoInteractions(recorder);
    }

    // ============================== 令牌端点 ==============================

    @Test
    @DisplayName("令牌端点失败：拿得到 client_id 与 grant_type，因为读表单参数是安全的")
    void tokenFailureCarriesTheClientAndTheGrantType() throws Exception {
        MockHttpServletRequest request = post("/oauth2/token");
        request.setParameter("grant_type", "authorization_code");
        request.setParameter("client_id", CLIENT_ID);
        MockHttpServletResponse response = new MockHttpServletResponse();
        response.setStatus(400);

        invoke(request, response);

        OidcTokenRecordService.EventDraft draft = captured();
        assertEquals(OidcTokenPhases.TOKEN_REQUEST_FAILED, draft.phase());
        assertEquals(CLIENT_ID, draft.clientId());
        assertEquals(OidcEndpointObservationFilter.EVENT_TOKEN_DENIED, draft.auditEventType());
        assertTrue(String.valueOf(draft.detail()).contains("authorization_code"));
    }

    @Test
    @DisplayName("401（客户端认证没过）不进审计：那是爆破把手，不是治理信号")
    void clientAuthenticationFailureIsNotAudited() throws Exception {
        MockHttpServletRequest request = post("/oauth2/token");
        request.setParameter("grant_type", "authorization_code");
        request.setParameter("client_id", CLIENT_ID);
        MockHttpServletResponse response = new MockHttpServletResponse();
        response.setStatus(401);

        invoke(request, response);

        OidcTokenRecordService.EventDraft draft = captured();
        assertEquals(OidcTokenPhases.TOKEN_REQUEST_FAILED, draft.phase());
        assertEquals("FAILURE", draft.result());
        // SAS 把 invalid_client 映射成 401、其余映射成 400。401 意味着认证本身没过——
        // 拿错密钥重试或者有人在爆破 client_secret，每一次尝试都上链等于给对方一个灌哈希链的把手
        assertNull(draft.auditEventType());
    }

    @Test
    @DisplayName("令牌端点成功不在这里记")
    void successfulTokenRequestIsLeftToTheDecorator() throws Exception {
        MockHttpServletRequest request = post("/oauth2/token");
        request.setParameter("grant_type", "client_credentials");
        request.setParameter("client_id", CLIENT_ID);

        invoke(request, new MockHttpServletResponse());

        verifyNoInteractions(recorder);
    }

    // ============================== client_secret_basic：密钥绝不能外泄 ==============================

    @Test
    @DisplayName("Basic 头只取冒号前那半段，密钥不出现在任何记录字段里")
    void basicAuthSecretNeverReachesTheRecord() throws Exception {
        MockHttpServletRequest request = post("/oauth2/token");
        String credentials = java.util.Base64.getEncoder()
                .encodeToString((CLIENT_ID + ":" + CLIENT_SECRET).getBytes(java.nio.charset.StandardCharsets.UTF_8));
        request.addHeader("Authorization", "Basic " + credentials);
        MockHttpServletResponse response = new MockHttpServletResponse();
        response.setStatus(400);

        invoke(request, response);

        OidcTokenRecordService.EventDraft draft = captured();
        assertEquals(CLIENT_ID, draft.clientId());
        // 最粗但最有效的一道网：把这一跳会写进库的所有字段拼起来，密钥一个字符都不能出现
        String everything = String.join("|", String.valueOf(draft.clientId()), String.valueOf(draft.detail()),
                String.valueOf(draft.errorMessage()), String.valueOf(draft.errorCode()),
                String.valueOf(draft.principalName()));
        assertFalse(everything.contains(CLIENT_SECRET), "客户端密钥泄漏进流水等于凭据落库");
        assertFalse(everything.contains(credentials), "整个 Basic 头也不能原样落库");
    }

    @Test
    @DisplayName("畸形 Basic 头只当作取不到 client_id，不让请求失败")
    void malformedBasicHeaderIsTolerated() throws Exception {
        assertNull(OidcRequestContext.clientIdOfBasicHeader("Basic !!!not-base64!!!"));
        assertNull(OidcRequestContext.clientIdOfBasicHeader("Bearer abc"));
        assertNull(OidcRequestContext.clientIdOfBasicHeader(null));
        assertEquals("no-colon-here", OidcRequestContext.clientIdOfBasicHeader(
                "Basic " + java.util.Base64.getEncoder().encodeToString("no-colon-here".getBytes(
                        java.nio.charset.StandardCharsets.UTF_8))));
    }

    // ============================== RFC 7009：恒 200 ==============================

    @Test
    @DisplayName("吊销落空：200 但没有命中的授权，与真吊销必须区分开")
    void revocationOfAnUnknownTokenIsRecordedSeparately() throws Exception {
        invoke(post("/oauth2/revoke"), new MockHttpServletResponse());

        OidcTokenRecordService.EventDraft draft = captured();
        assertEquals(OidcTokenPhases.REVOKE_UNKNOWN_TOKEN, draft.phase());
        assertNull(draft.authorizationId(), "与真吊销唯一的区别就是这里为空");
        assertNull(draft.auditEventType(), "吊销一个早就过期的令牌不是攻击信号");
    }

    @Test
    @DisplayName("装饰器已经记过真吊销时，这里不重复记一条")
    void successfulRevocationIsNotRecordedTwice() throws Exception {
        MockHttpServletRequest request = post("/oauth2/revoke");
        invoke(request, new MockHttpServletResponse(),
                () -> request.setAttribute(OidcRequestContext.ATTR_REVOKED_AUTHORIZATION_ID, "auth-1"));

        verifyNoInteractions(recorder);
    }

    @Test
    @DisplayName("吊销被拒是攻击信号，进审计哈希链")
    void deniedRevocationIsAudited() throws Exception {
        MockHttpServletResponse response = new MockHttpServletResponse();
        response.setStatus(401);

        invoke(post("/oauth2/revoke"), response);

        OidcTokenRecordService.EventDraft draft = captured();
        assertEquals(OidcTokenPhases.REVOKE_DENIED_CROSS_CLIENT, draft.phase());
        assertEquals("DENIED", draft.result());
        assertEquals(OidcEndpointObservationFilter.EVENT_REVOCATION_DENIED, draft.auditEventType());
    }

    // ============================== 内省：SAS 从不写库 ==============================

    @Test
    @DisplayName("内省成功也要记：SAS 内省时一次库都不写，只有这一层看得见")
    void introspectionIsRecordedEvenOnSuccess() throws Exception {
        invoke(post("/oauth2/introspect"), new MockHttpServletResponse());

        OidcTokenRecordService.EventDraft draft = captured();
        assertEquals(OidcTokenPhases.INTROSPECTED, draft.phase());
        assertEquals("SUCCESS", draft.result());
    }

    // ============================== RP-Initiated Logout：SAS 从不写库 ==============================

    @Test
    @DisplayName("登出成功也要记：SAS 的登出 provider 一次库都不写，只有这一层看得见")
    void rpLogoutIsRecordedEvenOnSuccess() throws Exception {
        MockHttpServletRequest request = get("/connect/logout?id_token_hint=hint");
        OidcLogoutAuthenticationToken token = logoutToken("zhangsan");

        invoke(request, redirect("https://app.example.com/after-logout"),
                () -> request.setAttribute(OidcRequestContext.ATTR_LOGOUT_TOKEN, token));

        OidcTokenRecordService.EventDraft draft = captured();
        assertEquals(OidcTokenPhases.RP_LOGOUT, draft.phase());
        assertEquals("SUCCESS", draft.result());
        assertNull(draft.auditEventType());
    }

    @Test
    @DisplayName("归属取自已认证令牌：client_id 参数是可选的，aud 与人头才是权威的")
    void rpLogoutAttributionComesFromTheAuthenticatedToken() throws Exception {
        // 请求上什么参数都没带，全靠响应处理器挂回来的令牌
        MockHttpServletRequest request = get("/connect/logout");
        OidcLogoutAuthenticationToken token = logoutToken("zhangsan");

        invoke(request, redirect("https://app.example.com/after-logout"),
                () -> request.setAttribute(OidcRequestContext.ATTR_LOGOUT_TOKEN, token));

        OidcTokenRecordService.EventDraft draft = captured();
        assertEquals(CLIENT_ID, draft.clientId());
        assertEquals("zhangsan", draft.principalName());
        assertEquals("zhangsan", draft.principal().getUsername());
        assertFalse(draft.lookupUserByName(), "已经拿到主体对象，不该再按登录名反查一次");
    }

    @Test
    @DisplayName("令牌属性不在时回落到请求上的 client_id，而不是记成一行没有归属的流水")
    void rpLogoutFallsBackToTheRequestClientId() throws Exception {
        invoke(get("/connect/logout?client_id=" + CLIENT_ID), redirect("https://app.example.com/after-logout"));

        OidcTokenRecordService.EventDraft draft = captured();
        assertEquals(OidcTokenPhases.RP_LOGOUT, draft.phase());
        assertEquals(CLIENT_ID, draft.clientId());
        assertNull(draft.principalName());
    }

    @Test
    @DisplayName("登出失败落到 REQUEST_FAILED，且不进审计哈希链：归属不明，不该往每租户那把锁上排队")
    void rpLogoutFailureIsNotAuditable() throws Exception {
        MockHttpServletResponse response = new MockHttpServletResponse();
        response.setStatus(400);

        invoke(get("/connect/logout?id_token_hint=stale"), response);

        OidcTokenRecordService.EventDraft draft = captured();
        assertEquals(OidcTokenPhases.REQUEST_FAILED, draft.phase());
        assertEquals("FAILURE", draft.result());
        assertNull(draft.auditEventType());
    }

    // ============================== 不该由这一层记的路径 ==============================

    @Test
    @DisplayName("同意页整条跳过：八种错误屏一律 HTTP 200，从响应状态判不出结果")
    void consentPageIsLeftToTheController() throws Exception {
        AtomicBoolean chained = new AtomicBoolean();

        filter.doFilter(get("/oauth2/consent?client_id=" + CLIENT_ID), new MockHttpServletResponse(),
                (request, response) -> chained.set(true));

        assertTrue(chained.get(), "跳过不等于拦下，请求必须照常往下走");
        verifyNoInteractions(recorder);
    }

    @Test
    @DisplayName("/userinfo 交给吊销过滤器，这一层不重复记")
    void userinfoIsLeftToTheRevocationFilter() throws Exception {
        invoke(get("/userinfo"), new MockHttpServletResponse());

        verifyNoInteractions(recorder);
    }

    @Test
    @DisplayName("非协议路径直接放行")
    void unrelatedPathsAreIgnored() throws Exception {
        invoke(get("/api/v1/users"), new MockHttpServletResponse());

        verifyNoInteractions(recorder);
    }

    // ============================== 观测绝不影响协议 ==============================

    @Test
    @DisplayName("记录失败不冒泡：观测失败不得导致令牌签发失败")
    void recordingFailureNeverBreaksTheProtocol() throws Exception {
        doThrow(new IllegalStateException("库炸了")).when(recorder).record(any(), any());
        MockHttpServletResponse response = new MockHttpServletResponse();
        response.setStatus(400);
        AtomicBoolean chained = new AtomicBoolean();

        filter.doFilter(post("/oauth2/token"), response, (request, res) -> chained.set(true));

        assertTrue(chained.get());
        assertEquals(400, response.getStatus(), "响应状态必须原样透传");
    }

    @Test
    @DisplayName("总闸关掉时整条链上什么都不记")
    void disabledMeansNothingIsRecorded() throws Exception {
        when(properties.isEnabled()).thenReturn(false);
        MockHttpServletResponse response = new MockHttpServletResponse();
        response.setStatus(400);

        invoke(post("/oauth2/token"), response);

        verifyNoInteractions(recorder);
    }

    @Test
    @DisplayName("上下文挂在 request 上，装饰器复用同一份，两边不必各解一次 Basic 头")
    void contextIsPublishedForTheDecorator() throws Exception {
        MockHttpServletRequest request = post("/oauth2/token");
        request.setParameter("client_id", CLIENT_ID);
        request.setParameter("grant_type", "refresh_token");

        invoke(request, new MockHttpServletResponse());

        Object attribute = request.getAttribute(OidcRequestContext.ATTRIBUTE);
        assertTrue(attribute instanceof OidcRequestContext);
        OidcRequestContext context = (OidcRequestContext) attribute;
        assertEquals(CLIENT_ID, context.clientId());
        assertEquals("refresh_token", context.grantType());
        assertEquals("/oauth2/token", context.endpoint());
        verify(recorder, never()).observe(any(), any(), any(), any(), any());
    }

    // ============================== 夹具 ==============================

    private void invoke(MockHttpServletRequest request, MockHttpServletResponse response) throws Exception {
        invoke(request, response, () -> {
        });
    }

    /** {@code duringChain} 用来模拟装饰器在链路中途往 request 上挂属性。 */
    private void invoke(MockHttpServletRequest request, MockHttpServletResponse response,
                        Runnable duringChain) throws Exception {
        filter.doFilter(request, response, (req, res) -> duringChain.run());
    }

    private static MockHttpServletRequest get(String uriWithQuery) {
        int question = uriWithQuery.indexOf('?');
        MockHttpServletRequest request = new MockHttpServletRequest("GET",
                question < 0 ? uriWithQuery : uriWithQuery.substring(0, question));
        if (question >= 0) {
            for (String pair : uriWithQuery.substring(question + 1).split("&")) {
                int eq = pair.indexOf('=');
                request.setParameter(pair.substring(0, eq), pair.substring(eq + 1));
            }
        }
        return request;
    }

    private static MockHttpServletRequest post(String uri) {
        MockHttpServletRequest request = new MockHttpServletRequest("POST", uri);
        request.setContentType("application/x-www-form-urlencoded");
        return request;
    }

    private static MockHttpServletResponse redirect(String location) {
        MockHttpServletResponse response = new MockHttpServletResponse();
        response.setStatus(302);
        response.setHeader("Location", location);
        return response;
    }

    private OidcTokenRecordService.EventDraft captured() {
        ArgumentCaptor<OidcTokenRecordService.EventDraft> captor =
                ArgumentCaptor.forClass(OidcTokenRecordService.EventDraft.class);
        verify(recorder).record(captor.capture(), any());
        return captor.getValue();
    }

    /** 造一个已认证的 RP-Initiated Logout 令牌，与 {@code OidcLogoutAuthenticationProvider} 产出的同形。 */
    private static OidcLogoutAuthenticationToken logoutToken(String username) {
        Instant now = Instant.now();
        OidcIdToken idToken = new OidcIdToken("id-token-value", now.minusSeconds(60), now.plusSeconds(3600),
                Map.of("iss", "http://localhost:8080",
                        "sub", "7",
                        "aud", List.of(CLIENT_ID),
                        "iat", now.minusSeconds(60).getEpochSecond(),
                        "exp", now.plusSeconds(3600).getEpochSecond()));
        UserPrincipal user = UserPrincipal.builder().id(7L).tenantId(1L).username(username).build();
        return new OidcLogoutAuthenticationToken(idToken,
                new UsernamePasswordAuthenticationToken(user, "n/a", AuthorityUtils.NO_AUTHORITIES),
                "session-1", CLIENT_ID, "https://app.example.com/after-logout", null);
    }
}
