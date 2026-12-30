package com.nexusiam.sync.connector;

import com.nexusiam.common.security.NoRedirectClientHttpRequestFactory;
import com.sun.net.httpserver.HttpServer;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.springframework.http.HttpHeaders;
import org.springframework.http.MediaType;
import org.springframework.web.client.RestClient;

import java.io.IOException;
import java.io.InputStream;
import java.net.InetSocketAddress;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Collections;
import java.util.List;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * 同步链路的出站重定向：每一跳都重跑地址守卫（真 HTTP 服务，无 Spring / 无 DB）。
 *
 * <p>要钉的事实只有一条：<b>守卫看到的 URL 必须和真正连出去的目标是同一批</b>。
 * 修复前 {@code SimpleClientHttpRequestFactory} 会自己跟完同协议的 301/302/307，
 * 而 {@link SyncEndpointGuard} 只在入口对第一个 URL 生效——上游回一条指向
 * {@code http://169.254.169.254/} 的 {@code Location} 就能绕过检查，而且那一跳完全不出现在日志里。
 * 这类「配了防护但行为与没配一样」的失效不报错，所以这里用真实服务把传输层也一起证了：
 * mock 只能证明本类写的循环，证不了 JDK 那条默认路径已经关掉。</p>
 *
 * <p>测试里的 verifier 是替身（记录并决定放行/拒绝），地址规则本身由
 * {@code OutboundAddressPolicy} 与 {@link SyncEndpointGuard} 的测试负责；
 * 本类只管「每一跳有没有回到闸口」。</p>
 */
class SyncOutboundRedirectTest {

    /** 产生跳转的那一侧；{@code /landed}、{@code /echo} 与 {@code /loop} 都挂在它上面。 */
    private HttpServer source;
    /** 另一台主机（不同端口=不同源），用来验跨源跳转不带凭据。 */
    private HttpServer elsewhere;

    /** 守卫被调用到的 URL，按顺序。 */
    private final List<String> guardSeen = Collections.synchronizedList(new ArrayList<>());
    /** 服务端实际收到的请求，按路径归类。 */
    private final Map<String, List<Received>> received = new ConcurrentHashMap<>();

    private record Received(String method, String body, String authorization) {
    }

    @BeforeEach
    void startServers() throws IOException {
        source = serve(exchange -> {
            String path = exchange.getRequestURI().getPath();
            record(exchange, path);
            switch (path) {
                case "/start" -> respond(exchange, 302, "landed",
                        "http://127.0.0.1:" + source.getAddress().getPort() + "/landed");
                case "/start-relative" -> respond(exchange, 302, "landed", "/landed");
                case "/start-elsewhere" -> respond(exchange, 302, "landed",
                        "http://127.0.0.1:" + elsewhere.getAddress().getPort() + "/landed");
                case "/start-blocked" -> respond(exchange, 302, "landed", "/blocked-target");
                case "/start-loop" -> respond(exchange, 302, "landed", "/start-loop");
                case "/start-307" -> respond(exchange, 307, "landed", "/echo");
                default -> respond(exchange, 200, "landed", null);
            }
        });
        elsewhere = serve(exchange -> {
            record(exchange, exchange.getRequestURI().getPath());
            respond(exchange, 200, "elsewhere", null);
        });
    }

    @AfterEach
    void stopServers() {
        source.stop(0);
        elsewhere.stop(0);
    }

    // ================================================================== 逐跳重跑守卫

    @Test
    @DisplayName("跳转由本类跟随，第二跳也回闸口过一次")
    void everyRedirectHopGoesBackThroughTheGuard() {
        String body = client(url -> guardSeen.add(url))
                .get()
                .uri(uri("/start"))
                .retrieve()
                .body(String.class);

        assertEquals("landed", body);
        // 入口那个 URL 由 restClient() 里的 guardEndpoint(baseUrl) 判（见 SyncEndpointGuard 自己的用例），
        // 本用例只负责传输层：跳转目标必须回到闸口，而且回的就是下一跳真正要连的那个 URL
        assertEquals(List.of(uri("/landed").toString()), guardSeen);
    }

    @Test
    @DisplayName("被闸口拒绝的那一跳，请求根本没有发出去：守卫拦住的和真正连的是同一批地址")
    void aHopRejectedByTheGuardNeverReachesTheServer() {
        RestClient client = client(url -> {
            guardSeen.add(url);
            if (url.endsWith("/blocked-target")) {
                throw ConnectorException.connectFailed("出站地址校验未通过: 解析到环回地址", null);
            }
        });

        ConnectorException error = assertThrows(ConnectorException.class,
                () -> client.get().uri(uri("/start-blocked")).retrieve().body(String.class));

        assertTrue(error.getMessage().contains("环回"), error.getMessage());
        assertTrue(error.isFatal(), "拒地址必须中止整轮任务，而不是当成一条记录失败");
        assertEquals(List.of(uri("/blocked-target").toString()), guardSeen);
        assertTrue(received.getOrDefault("/blocked-target", List.of()).isEmpty(),
                "第二跳真的连出去了——说明守卫只是事后记账，并没有拦住连接");
        assertEquals(1, received.getOrDefault("/start-blocked", List.of()).size());
    }

    @Test
    @DisplayName("跳数有上限：出站请求被用作内网转发时立即停止，而不是跟随到第 N 台")
    void redirectLoopIsAbortedAtTheCap() {
        RestClient client = client(guardSeen::add);

        ConnectorException error = assertThrows(ConnectorException.class,
                () -> client.get().uri(uri("/start-loop")).retrieve().body(String.class));

        assertTrue(error.getMessage().contains("超过"), error.getMessage());
        // 入口一次 + 三跳各一次：第四跳在请求发出之前就被上限拦下
        assertEquals(4, received.getOrDefault("/start-loop", List.of()).size());
        // 上限那次不需要回闸口：它根本不会被连出去
        assertEquals(3, guardSeen.size());
    }

    // ================================================================== 方法降级与凭据

    @Test
    @DisplayName("302 之后必须降级成 GET 并丢掉请求体：SCIM 写入载荷不能跟着跳转重放到新地址")
    void postIsDowngradedToGetAndTheBodyIsNotReplayed() {
        client(url -> guardSeen.add(url))
                .post()
                .uri(uri("/start"))
                .contentType(MediaType.APPLICATION_JSON)
                .body("{\"userName\":\"zhangsan\"}")
                .retrieve()
                .body(String.class);

        List<Received> hops = received.get("/landed");
        assertEquals(1, hops.size());
        assertEquals("GET", hops.get(0).method());
        assertEquals("", hops.get(0).body(), "请求体跟着跳到下一跳，等于把同一次写入做了两遍");
    }

    @Test
    @DisplayName("307 保持原方法与请求体：这是规范的要求，判错方向等于改变了这一次写入的语义")
    void temporaryRedirectKeepsMethodAndBody() {
        client(url -> guardSeen.add(url))
                .post()
                .uri(uri("/start-307"))
                .contentType(MediaType.APPLICATION_JSON)
                .body("{\"userName\":\"lisi\"}")
                .retrieve()
                .body(String.class);

        List<Received> hops = received.get("/echo");
        assertEquals(1, hops.size());
        assertEquals("POST", hops.get(0).method());
        assertEquals("{\"userName\":\"lisi\"}", hops.get(0).body());
    }

    @Test
    @DisplayName("跳到另一台主机时剥掉凭据头：bearer token 只属于原来那台")
    void crossHostRedirectDropsCredentials() {
        client(url -> guardSeen.add(url))
                .get()
                .uri(uri("/start-elsewhere"))
                .headers(h -> h.setBearerAuth("super-secret"))
                .retrieve()
                .body(String.class);

        List<Received> hops = received.get("/landed");
        assertEquals(1, hops.size(), "另一台服务器上的 /landed");
        assertNull(hops.get(0).authorization(),
                "跨主机跳转还带着 Authorization，等于把令牌送到另一台服务器");
    }

    @Test
    @DisplayName("同一台主机上的跳转保留凭据头：否则对方自己做的路径重定向会直接登不进去")
    void sameHostRedirectKeepsCredentials() {
        client(url -> guardSeen.add(url))
                .get()
                .uri(uri("/start-relative"))
                .headers(h -> h.setBearerAuth("super-secret"))
                .retrieve()
                .body(String.class);

        List<Received> hops = received.get("/landed");
        assertEquals(1, hops.size());
        assertEquals("Bearer super-secret", hops.get(0).authorization());
    }

    // ================================================================== 装配

    private String url(String path) {
        return "http://127.0.0.1:" + source.getAddress().getPort() + path;
    }

    private java.net.URI uri(String path) {
        return java.net.URI.create(url(path));
    }

    /** 用真实传输层：本用例要证的正是「JDK 不再自己跟跳转」。 */
    private RestClient client(OutboundRedirectRequestFactory.EndpointVerifier verifier) {
        NoRedirectClientHttpRequestFactory factory = new NoRedirectClientHttpRequestFactory();
        factory.setConnectTimeout(2000);
        factory.setReadTimeout(5000);
        factory.setOutputStreaming(false);
        return RestClient.builder()
                .requestFactory(new OutboundRedirectRequestFactory(factory, verifier))
                .build();
    }

    private static HttpServer serve(com.sun.net.httpserver.HttpHandler handler) throws IOException {
        HttpServer server = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
        server.createContext("/", handler);
        server.setExecutor(null);
        server.start();
        return server;
    }

    private void record(com.sun.net.httpserver.HttpExchange exchange, String path) throws IOException {
        byte[] body;
        try (InputStream in = exchange.getRequestBody()) {
            body = in.readAllBytes();
        }
        Received item = new Received(exchange.getRequestMethod(),
                new String(body, StandardCharsets.UTF_8),
                exchange.getRequestHeaders().getFirst(HttpHeaders.AUTHORIZATION));
        received.computeIfAbsent(path, key -> Collections.synchronizedList(new ArrayList<>())).add(item);
    }

    private static void respond(com.sun.net.httpserver.HttpExchange exchange, int status,
                                String payload, String location) throws IOException {
        if (location != null) {
            exchange.getResponseHeaders().add(HttpHeaders.LOCATION, location);
        }
        byte[] bytes = payload.getBytes(StandardCharsets.UTF_8);
        // 3xx 只报头不带 body：带 body 的跳转响应会让 JDK 把它当成正常页面读进来，掩盖住跳转本身
        exchange.sendResponseHeaders(status, status >= 300 && status < 400 ? -1 : bytes.length);
        if (status < 300 || status >= 400) {
            exchange.getResponseBody().write(bytes);
        }
        exchange.close();
    }
}
