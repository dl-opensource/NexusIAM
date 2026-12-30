package com.nexusiam.sdk.testing;

import com.sun.net.httpserver.Headers;
import com.sun.net.httpserver.HttpExchange;
import com.sun.net.httpserver.HttpServer;

import java.io.IOException;
import java.io.OutputStream;
import java.net.InetSocketAddress;
import java.net.URI;
import java.nio.charset.StandardCharsets;
import java.util.List;
import java.util.Map;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.atomic.AtomicInteger;

/**
 * 使用 JDK 自带的 HttpServer 模拟平台。
 *
 * <p>不引入 MockWebServer 等额外依赖：SDK 仅有 jackson 三个运行时依赖，
 * 测试引入 HTTP mock 框架会使引入 SDK 的依赖成本无法验证。</p>
 */
public final class FakeNexusIam implements AutoCloseable {

    /** 收到的请求快照。{@code path} 为未解码的原始路径，便于验证编码行为。 */
    public record Request(String method, String path, String rawQuery, String body, Map<String, String> headers) {

        public String header(String name) {
            return headers.get(name.toLowerCase());
        }

        public boolean isTokenRequest() {
            return "/oauth2/token".equals(path);
        }

        public String signature() {
            return method + ' ' + path;
        }
    }

    /** 回复。 */
    public record Response(int status, String body) {
    }

    /** 应答策略。 */
    @FunctionalInterface
    public interface Handler {
        Response handle(Request request);
    }

    private final HttpServer server;
    private final List<Request> requests = new CopyOnWriteArrayList<>();
    private final AtomicInteger tokenRequests = new AtomicInteger();
    private volatile Handler handler;

    public FakeNexusIam() throws IOException {
        server = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
        server.createContext("/", this::dispatch);
        server.setExecutor(null);
        server.start();
    }

    public String baseUrl() {
        return "http://127.0.0.1:" + server.getAddress().getPort();
    }

    public FakeNexusIam onRequest(Handler handler) {
        this.handler = handler;
        return this;
    }

    public List<Request> requests() {
        return List.copyOf(requests);
    }

    /** 仅统计开放 API 请求，排除换令牌请求。 */
    public List<Request> openApiRequests() {
        return requests.stream().filter(r -> !r.isTokenRequest()).toList();
    }

    public Request lastOpenApiRequest() {
        List<Request> open = openApiRequests();
        return open.isEmpty() ? null : open.get(open.size() - 1);
    }

    public int tokenRequestCount() {
        return tokenRequests.get();
    }

    public void reset() {
        requests.clear();
        tokenRequests.set(0);
    }

    private void dispatch(HttpExchange exchange) throws IOException {
        String method = exchange.getRequestMethod();
        URI uri = exchange.getRequestURI();
        byte[] raw = exchange.getRequestBody().readAllBytes();
        Request request = new Request(method, uri.getRawPath(), uri.getRawQuery(),
                new String(raw, StandardCharsets.UTF_8), headersOf(exchange.getRequestHeaders()));
        requests.add(request);
        if (request.isTokenRequest()) {
            tokenRequests.incrementAndGet();
        }

        Handler current = handler;
        Response response = current == null ? defaultResponse(request) : current.handle(request);
        byte[] out = response.body().getBytes(StandardCharsets.UTF_8);
        exchange.getResponseHeaders().add("Content-Type", "application/json;charset=UTF-8");
        exchange.sendResponseHeaders(response.status(), out.length);
        try (OutputStream stream = exchange.getResponseBody()) {
            stream.write(out);
        }
        exchange.close();
    }

    /** 各字段均有值的默认应答，可覆盖全部接口。 */
    private static Response defaultResponse(Request request) {
        if (request.isTokenRequest()) {
            return new Response(200, """
                    {"access_token":"fake-access-token","token_type":"Bearer","expires_in":3600,"scope":"openid"}""");
        }
        return new Response(200, "{\"code\":0,\"message\":\"ok\",\"data\":" + dataFor(request) + '}');
    }

    private static String dataFor(Request request) {
        String path = request.path();
        if ("/open/v1/me".equals(path)) {
            return """
                    {"tenantId":7,"tenantCode":"hzy","appId":9,"appCode":"sample","appName":"Sample",
                     "clientId":"sample-client","protocol":"oidc","scopes":["openid"]}""";
        }
        if ("/open/v1/me/grants".equals(path)) {
            return "{\"tenantId\":7,\"tenantCode\":\"hzy\",\"appCode\":\"sample\",\"clientId\":\"sample-client\","
                    + "\"permissions\":[\"user:read\"]}";
        }
        if ("GET".equals(request.method())) {
            if (path.startsWith("/open/v1/directory/")) {
                // 目录同步一次性返回数组，不是分页封套；落入下方兜底分支会导致反序列化失败
                return "[]";
            }
            if (path.matches("/open/v1/roles/\\d+/permissions")) {
                return "{\"roleId\":1,\"permissions\":[]}";
            }
            if (path.matches("/open/v1/users/\\d+/orgs")) {
                return "{\"userId\":1,\"orgIds\":[]}";
            }
            if ("/open/v1/orgs".equals(path) || "/open/v1/permissions/tree".equals(path)) {
                return "[]";
            }
            return "{\"records\":[],\"total\":0,\"pageNum\":1,\"pageSize\":20,\"pages\":0}";
        }
        return "{\"id\":1,\"groupId\":1,\"roleId\":1,\"deleted\":true,\"orgIds\":[],"
                + "\"added\":2,\"removed\":3,\"granted\":[],\"revoked\":[]}";
    }

    private static Map<String, String> headersOf(Headers headers) {
        Map<String, String> flat = new java.util.HashMap<>();
        headers.forEach((name, values) -> flat.put(name.toLowerCase(),
                values.isEmpty() ? "" : values.get(0)));
        return Map.copyOf(flat);
    }

    @Override
    public void close() {
        server.stop(0);
    }
}
