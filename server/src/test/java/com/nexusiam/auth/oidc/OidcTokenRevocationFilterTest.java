package com.nexusiam.auth.oidc;

import com.nexusiam.auth.oidc.entity.OidcTokenRecordEntity;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.mockito.ArgumentCaptor;
import org.springframework.mock.web.MockHttpServletRequest;
import org.springframework.mock.web.MockHttpServletResponse;

import java.util.concurrent.atomic.AtomicBoolean;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.verifyNoInteractions;
import static org.mockito.Mockito.when;

/**
 * {@code /userinfo} 吊销校验（{@code MockHttpServletRequest/Response}，不起 Spring）。
 *
 * <p>断言三件事：</p>
 * <ol>
 *   <li><b>只处理 {@code /userinfo}。</b>本过滤器挂在授权服务器那条链上，而那条链还服务
 *       {@code /oauth2/*}，那些端点用的是客户端认证而不是 Bearer 令牌，误拦会使整台授权服务器不可用。</li>
 *   <li><b>查不到台账行必须放行。</b>令牌早于本功能签发时台账里没有它，
 *       此时仍由 decoder 校验签名与有效期；把「查不到」判定为「已吊销」会拒绝所有历史令牌。</li>
 *   <li><b>查库失败 fail closed。</b>{@code /userinfo} 返回用户 PII，
 *       「接受一个可能已吊销的令牌」正是本功能要防护的情形，因此这里刻意让可用性让位于安全。</li>
 * </ol>
 */
class OidcTokenRevocationFilterTest {

    private static final String TOKEN = "a-live-looking-jwt";

    private OidcTokenRecordService recorder;
    private OidcTokenProperties properties;
    private OidcTokenRevocationFilter filter;

    @BeforeEach
    void setUp() {
        recorder = mock(OidcTokenRecordService.class);
        properties = mock(OidcTokenProperties.class);
        when(properties.isEnabled()).thenReturn(true);
        when(properties.isUserinfoRevocationCheck()).thenReturn(true);
        filter = new OidcTokenRevocationFilter(recorder, properties);
    }

    @Test
    @DisplayName("已吊销的令牌：401 加 WWW-Authenticate，且不把请求交给下游")
    void revokedTokenIsRejected() throws Exception {
        when(recorder.revokedRecordOf(TOKEN)).thenReturn(revoked(OidcRevokeSource.CONSOLE));
        MockHttpServletResponse response = new MockHttpServletResponse();
        AtomicBoolean chained = new AtomicBoolean();

        filter.doFilter(bearer("/userinfo", TOKEN), response, (req, res) -> chained.set(true));

        assertFalse(chained.get(), "拒了就不能再往下走，否则 PII 仍被吐出去");
        assertEquals(401, response.getStatus());
        assertTrue(response.getHeader("WWW-Authenticate").startsWith("Bearer error=\"invalid_token\""));
        assertEquals("no-store", response.getHeader("Cache-Control"));
        assertTrue(response.getContentAsString().contains("invalid_token"));
    }

    @Test
    @DisplayName("响应体是固定字面量，不含任何请求内容——这是匿名可达端点")
    void rejectionBodyReflectsNothingFromTheRequest() throws Exception {
        String injected = "\"><script>alert(1)</script>";
        when(recorder.revokedRecordOf(anyString())).thenReturn(revoked(OidcRevokeSource.CONSOLE));
        MockHttpServletResponse response = new MockHttpServletResponse();

        filter.doFilter(bearer("/userinfo", injected), response, (req, res) -> {
        });

        String body = response.getContentAsString();
        assertFalse(body.contains(injected), "响应体绝不能回显请求里的任何内容");
        assertFalse(body.contains("alert(1)"));
        assertEquals("{\"error\":\"invalid_token\",\"error_description\":\"The access token has been revoked\"}", body,
                "响应体必须是固定字面量：这是匿名可达端点，任何一处拼接请求内容都会变成反射注入");
    }

    @Test
    @DisplayName("台账里没有这一行：放行，交给 decoder 验签与验期")
    void unknownTokenIsPassedThrough() throws Exception {
        when(recorder.revokedRecordOf(TOKEN)).thenReturn(null);
        AtomicBoolean chained = new AtomicBoolean();

        filter.doFilter(bearer("/userinfo", TOKEN), new MockHttpServletResponse(),
                (req, res) -> chained.set(true));

        assertTrue(chained.get(), "早于本功能签发的令牌台账里没有，不能当成已吊销");
        verify(recorder).revokedRecordOf(TOKEN);
    }

    @Test
    @DisplayName("查库抛异常：fail closed，拒绝并留一条流水")
    void lookupFailureFailsClosed() throws Exception {
        when(recorder.revokedRecordOf(TOKEN)).thenThrow(new IllegalStateException("库炸了"));
        MockHttpServletResponse response = new MockHttpServletResponse();
        AtomicBoolean chained = new AtomicBoolean();

        filter.doFilter(bearer("/userinfo", TOKEN), response, (req, res) -> chained.set(true));

        assertFalse(chained.get(), "/userinfo 返回用户 PII，拒绝请求优于把 PII 交给一个可能已吊销的令牌");
        assertEquals(401, response.getStatus());
        OidcTokenRecordService.EventDraft draft = captured();
        assertEquals(OidcTokenPhases.USERINFO_DENIED_REVOKED, draft.phase());
        assertEquals("DENIED", draft.result());
        assertNull(draft.authorizationId(), "查不到记录，自然挂不回某一条授权");
    }

    @Test
    @DisplayName("拒绝这一跳要挂回对应的授权，链路上才看得见「谁被拒了」")
    void denialIsLinkedBackToTheAuthorization() throws Exception {
        OidcTokenRecordEntity record = revoked(OidcRevokeSource.SESSION_LINKED);
        when(recorder.revokedRecordOf(TOKEN)).thenReturn(record);

        filter.doFilter(bearer("/userinfo", TOKEN), new MockHttpServletResponse(), (req, res) -> {
        });

        OidcTokenRecordService.EventDraft draft = captured();
        assertEquals("auth-1", draft.authorizationId());
        assertEquals("sample-oidc-app", draft.clientId());
        assertTrue(String.valueOf(draft.detail()).contains(OidcRevokeSource.SESSION_LINKED));
    }

    @Test
    @DisplayName("RFC 6750 §2.3 允许用查询参数传令牌，只认请求头就留下一个绕过口子")
    void tokenInAQueryParameterIsAlsoChecked() throws Exception {
        when(recorder.revokedRecordOf(TOKEN)).thenReturn(revoked(OidcRevokeSource.CONSOLE));
        MockHttpServletRequest request = new MockHttpServletRequest("GET", "/userinfo");
        request.setParameter("access_token", TOKEN);
        MockHttpServletResponse response = new MockHttpServletResponse();
        AtomicBoolean chained = new AtomicBoolean();

        filter.doFilter(request, response, (req, res) -> chained.set(true));

        assertFalse(chained.get());
        assertEquals(401, response.getStatus());
    }

    @Test
    @DisplayName("没有 Bearer 令牌时不抢下游的活：交给 decoder 去报 401")
    void missingBearerIsLeftToTheDecoder() throws Exception {
        AtomicBoolean chained = new AtomicBoolean();

        filter.doFilter(new MockHttpServletRequest("GET", "/userinfo"), new MockHttpServletResponse(),
                (req, res) -> chained.set(true));

        assertTrue(chained.get());
        verifyNoInteractions(recorder);
    }

    @Test
    @DisplayName("同一条链还服务 /oauth2/*，那些端点用的是客户端认证，绝不能被误伤")
    void protocolEndpointsAreUntouched() throws Exception {
        AtomicBoolean chained = new AtomicBoolean();

        filter.doFilter(bearer("/oauth2/token", TOKEN), new MockHttpServletResponse(),
                (req, res) -> chained.set(true));

        assertTrue(chained.get());
        verifyNoInteractions(recorder);
    }

    @Test
    @DisplayName("运维逃生阀关掉之后回到「只验签名与有效期」的原状")
    void escapeHatchDisablesTheCheck() throws Exception {
        when(properties.isUserinfoRevocationCheck()).thenReturn(false);
        AtomicBoolean chained = new AtomicBoolean();

        filter.doFilter(bearer("/userinfo", TOKEN), new MockHttpServletResponse(),
                (req, res) -> chained.set(true));

        assertTrue(chained.get());
        verifyNoInteractions(recorder);
    }

    @Test
    @DisplayName("总闸关掉时连查询都不发")
    void disabledMeansNoLookupAtAll() throws Exception {
        when(properties.isEnabled()).thenReturn(false);
        AtomicBoolean chained = new AtomicBoolean();

        filter.doFilter(bearer("/userinfo", TOKEN), new MockHttpServletResponse(),
                (req, res) -> chained.set(true));

        assertTrue(chained.get());
        verifyNoInteractions(recorder);
    }

    // ============================== 夹具 ==============================

    private static MockHttpServletRequest bearer(String uri, String token) {
        MockHttpServletRequest request = new MockHttpServletRequest("GET", uri);
        request.addHeader("Authorization", "Bearer " + token);
        return request;
    }

    private static OidcTokenRecordEntity revoked(String source) {
        OidcTokenRecordEntity record = new OidcTokenRecordEntity();
        record.setAuthorizationId("auth-1");
        record.setClientId("sample-oidc-app");
        record.setStatus(OidcTokenStatus.REVOKED);
        record.setRevokeSource(source);
        return record;
    }

    private OidcTokenRecordService.EventDraft captured() {
        ArgumentCaptor<OidcTokenRecordService.EventDraft> captor =
                ArgumentCaptor.forClass(OidcTokenRecordService.EventDraft.class);
        verify(recorder).record(captor.capture(), any());
        return captor.getValue();
    }
}
