package com.nexusiam.sso.federation.provider;

import com.sun.net.httpserver.HttpServer;
import org.mockito.ArgumentCaptor;
import org.springframework.http.HttpHeaders;
import org.springframework.http.HttpMethod;
import org.springframework.http.ResponseEntity;
import org.springframework.web.client.RestTemplate;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.net.InetSocketAddress;
import java.net.URI;
import java.nio.charset.StandardCharsets;
import java.util.List;
import java.util.Map;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.times;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

/**
 * 重定向逐跳跟随（P1 的回归面，纯 Mockito + 一个本机 HTTP 服务，无 Spring / 无 DB）。
 *
 * <p>要钉的事实只有一条：<b>SSRF 守卫看到的 URL 必须和真正连出去的 URL 是同一批</b>。
 * 修复前守卫只在入口对第一个 URL 生效，而 {@code SimpleClientHttpRequestFactory} 会自己跟完
 * 同协议的 301/302/307——上游回一条指向 {@code 169.254.169.254} 的 {@code Location} 就能绕过检查，
 * 并且这一跳完全不出现在日志里，属于「配了防护但行为与没配一样」的静默失效。</p>
 *
 * <p>最后那条用真实 HTTP 服务而不是替身：禁用自动重定向是传输层的行为，
 * 拿 mock 只能证明本类写的循环，证不了 JDK 那条默认路径已经关掉。</p>
 */
class FederationHttpClientRedirectTest {

    private static final String START = "https://idp.example.com/token";

    // ================================================================== 守卫逐跳重跑

    @Test
    @DisplayName("跟随 302 时第二跳也过一次守卫：这是整个改动存在的理由")
    void everyRedirectHopReRunsTheSsrfGuard() {
        FederationNetworkGuard guard = mock(FederationNetworkGuard.class);
        RestTemplate transport = mock(RestTemplate.class);
        when(transport.exchange(any(URI.class), any(HttpMethod.class), any(), eq(byte[].class)))
                .thenReturn(redirect("https://idp.example.com/landing"), json(200));
        FederationHttpClient client = FederationHttpClient.forTesting(guard, transport, 10_000);

        FederationHttpResponse result = client.getOnce(START, Map.of(), false);

        assertEquals(200, result.status());
        verify(guard).assertAllowed(START, false);
        verify(guard).assertAllowed("https://idp.example.com/landing", false);
        verify(transport, times(2)).exchange(any(URI.class), any(HttpMethod.class), any(), eq(byte[].class));
    }

    @Test
    @DisplayName("跳数有上限：出站请求被用作内网转发时立即停止，而不是跟随到第 N 台")
    void redirectLoopIsAbortedAtTheCap() {
        FederationNetworkGuard guard = mock(FederationNetworkGuard.class);
        RestTemplate transport = mock(RestTemplate.class);
        when(transport.exchange(any(URI.class), any(HttpMethod.class), any(), eq(byte[].class)))
                .thenReturn(redirect("https://hop.example.com/1"), redirect("https://hop.example.com/2"),
                        redirect("https://hop.example.com/3"), redirect("https://hop.example.com/4"),
                        redirect("https://hop.example.com/5"));
        FederationHttpClient client = FederationHttpClient.forTesting(guard, transport, 10_000);

        ProviderException error = assertThrows(ProviderException.class,
                () -> client.getOnce(START, Map.of(), false));

        assertTrue(error.getMessage().contains("重定向超过"), error.getMessage());
        // 入口一次 + 三跳各一次：第四跳在请求发出之前就被上限拦下
        verify(transport, times(4)).exchange(any(URI.class), any(HttpMethod.class), any(), eq(byte[].class));
    }

    // ================================================================== 方法降级与凭据

    @Test
    @DisplayName("303 之后必须降级成 GET 并丢掉请求体：授权码不能跟着跳转被重放到新地址")
    void postIsDowngradedToGetOnSeeOther() {
        FederationNetworkGuard guard = mock(FederationNetworkGuard.class);
        RestTemplate transport = mock(RestTemplate.class);
        when(transport.exchange(any(URI.class), any(HttpMethod.class), any(), eq(byte[].class)))
                .thenReturn(redirect("https://idp.example.com/landing"), json(200));
        FederationHttpClient client = FederationHttpClient.forTesting(guard, transport, 10_000);

        client.postForm(START, Map.of("code", "one-time-code"), Map.of(), false, false);

        ArgumentCaptor<HttpMethod> methods = ArgumentCaptor.forClass(HttpMethod.class);
        ArgumentCaptor<org.springframework.http.HttpEntity> bodies =
                ArgumentCaptor.forClass(org.springframework.http.HttpEntity.class);
        verify(transport, times(2)).exchange(any(URI.class), methods.capture(), bodies.capture(),
                eq(byte[].class));
        assertEquals(HttpMethod.POST, methods.getAllValues().get(0));
        assertEquals(HttpMethod.GET, methods.getAllValues().get(1));
        assertNull(bodies.getAllValues().get(1).getBody(),
                "请求体里是那条一次性授权码，跟着跳到新地址就是一次重放");
    }

    @Test
    @DisplayName("跳到另一台主机时剥掉凭据头：client_secret 只属于原来那台")
    void crossHostRedirectDropsCredentials() {
        FederationNetworkGuard guard = mock(FederationNetworkGuard.class);
        RestTemplate transport = mock(RestTemplate.class);
        when(transport.exchange(any(URI.class), any(HttpMethod.class), any(), eq(byte[].class)))
                .thenReturn(redirect("https://elsewhere.example.net/landing"), json(200));
        FederationHttpClient client = FederationHttpClient.forTesting(guard, transport, 10_000);

        client.getOnce(START, Map.of(HttpHeaders.AUTHORIZATION, "Bearer super-secret"), false);

        ArgumentCaptor<org.springframework.http.HttpEntity> entities =
                ArgumentCaptor.forClass(org.springframework.http.HttpEntity.class);
        verify(transport, times(2)).exchange(any(URI.class), any(HttpMethod.class), entities.capture(),
                eq(byte[].class));
        HttpHeaders second = entities.getAllValues().get(1).getHeaders();
        assertFalse(second.containsKey(HttpHeaders.AUTHORIZATION),
                "跨主机跳转还带着 Authorization，等于把令牌送到另一台服务器：" + second);
    }

    @Test
    @DisplayName("同一台主机上的跳转保留凭据头：否则上游自己做的路径重定向会直接登不进去")
    void sameHostRedirectKeepsCredentials() {
        FederationNetworkGuard guard = mock(FederationNetworkGuard.class);
        RestTemplate transport = mock(RestTemplate.class);
        when(transport.exchange(any(URI.class), any(HttpMethod.class), any(), eq(byte[].class)))
                .thenReturn(redirect("/landing"), json(200));
        FederationHttpClient client = FederationHttpClient.forTesting(guard, transport, 10_000);

        client.getOnce(START, Map.of(HttpHeaders.AUTHORIZATION, "Bearer super-secret"), false);

        ArgumentCaptor<org.springframework.http.HttpEntity> entities =
                ArgumentCaptor.forClass(org.springframework.http.HttpEntity.class);
        verify(transport, times(2)).exchange(any(URI.class), any(HttpMethod.class), entities.capture(),
                eq(byte[].class));
        assertEquals("Bearer super-secret",
                entities.getAllValues().get(1).getHeaders().getFirst(HttpHeaders.AUTHORIZATION));
    }

    // ================================================================== 判定函数

    @Test
    @DisplayName("相对 Location 按当前这一跳解析：多级相对跳转不会在第二跳就走歪")
    void relativeLocationResolvesAgainstTheCurrentHop() {
        URI second = FederationHttpClient.redirectTarget(302, "next-step",
                "https://idp.example.com/auth/start");

        assertEquals(URI.create("https://idp.example.com/auth/next-step"), second);
    }

    @Test
    @DisplayName("不是 3xx、或没有 Location 时不跟随，把原响应交给调用方")
    void nonRedirectResponsesAreNotFollowed() {
        assertNull(FederationHttpClient.redirectTarget(200, "https://x.example.com", START));
        assertNull(FederationHttpClient.redirectTarget(302, null, START));
        assertNull(FederationHttpClient.redirectTarget(302, "   ", START));
        assertNull(FederationHttpClient.redirectTarget(302, "not a uri at all ]", START));
    }

    @Test
    @DisplayName("307/308 保持原方法，301/302/303 才降级：判错方向会静默改变一次 token 交换")
    void onlyTheLegacyStatusesRewritePostToGet() {
        assertTrue(FederationHttpClient.rewritesToGet(301));
        assertTrue(FederationHttpClient.rewritesToGet(302));
        assertTrue(FederationHttpClient.rewritesToGet(303));
        assertFalse(FederationHttpClient.rewritesToGet(307));
        assertFalse(FederationHttpClient.rewritesToGet(308));
    }

    @Test
    @DisplayName("同源判定看协议、主机、端口三者：端口不同就是另一台机器")
    void originComparisonIncludesPortAndScheme() {
        assertTrue(FederationHttpClient.sameOrigin(START, URI.create("https://idp.example.com/other")));
        assertFalse(FederationHttpClient.sameOrigin(START, URI.create("http://idp.example.com/token")));
        assertFalse(FederationHttpClient.sameOrigin(START, URI.create("https://idp.example.com:8443/token")));
        assertFalse(FederationHttpClient.sameOrigin(START, URI.create("https://other.example.com/token")));
    }

    // ================================================================== 传输层实况

    @Test
    @DisplayName("关掉自动重定向确实生效：拿回来的是那条 302，而不是被 JDK 跟完之后最终页面的内容")
    void transportHandsBackTheRedirectInsteadOfFollowingIt() throws Exception {
        HttpServer target = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
        target.createContext("/landed", exchange -> {
            byte[] payload = "landed".getBytes(StandardCharsets.UTF_8);
            exchange.sendResponseHeaders(200, payload.length);
            exchange.getResponseBody().write(payload);
            exchange.close();
        });
        HttpServer source = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
        source.createContext("/start", exchange -> {
            exchange.getResponseHeaders().add(HttpHeaders.LOCATION,
                    "http://127.0.0.1:" + target.getAddress().getPort() + "/landed");
            exchange.sendResponseHeaders(302, -1);
            exchange.close();
        });
        target.start();
        source.start();
        try {
            RestTemplate template = new RestTemplate(new FederationHttpClient.NoRedirectRequestFactory());

            ResponseEntity<byte[]> response = template.exchange(
                    URI.create("http://127.0.0.1:" + source.getAddress().getPort() + "/start"),
                    HttpMethod.GET, null, byte[].class);

            assertEquals(302, response.getStatusCode().value());
            assertEquals(List.of("http://127.0.0.1:" + target.getAddress().getPort() + "/landed"),
                    response.getHeaders().get(HttpHeaders.LOCATION),
                    "第二跳必须交回到 exchange 里，那里才有重跑守卫的机会");
        } finally {
            source.stop(0);
            target.stop(0);
        }
    }

    // ================================================================== 夹具

    private static ResponseEntity<byte[]> redirect(String location) {
        return ResponseEntity.status(302)
                .header(HttpHeaders.LOCATION, location)
                .body(new byte[0]);
    }

    private static ResponseEntity<byte[]> json(int status) {
        return ResponseEntity.status(status)
                .header(HttpHeaders.CONTENT_TYPE, "application/json")
                .body("{\"ok\":true}".getBytes(StandardCharsets.UTF_8));
    }
}
