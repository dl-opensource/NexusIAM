package com.nexusiam.sdk.auth;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.nexusiam.sdk.NexusIamSettings;
import com.nexusiam.sdk.exception.NexusIamAuthException;
import com.nexusiam.sdk.exception.NexusIamTransportException;

import java.io.IOException;
import java.net.URI;
import java.net.URLEncoder;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.time.Instant;
import java.util.ArrayList;
import java.util.Collections;
import java.util.List;

/**
 * 使用 {@code client_credentials} 获取令牌，并在本地缓存至临近过期。
 *
 * <p>获取令牌使用 {@code client_secret_basic}：凭据经表单编码后置于
 * {@code Authorization: Basic} 头，不放入请求体。凭据因此不会出现在请求体日志中，
 * 也符合服务端对机密客户端的默认要求。</p>
 */
public final class ClientCredentialsTokenProvider implements TokenProvider {

    private static final String GRANT_TYPE = "client_credentials";

    private final NexusIamSettings settings;
    private final HttpClient httpClient;
    private final ObjectMapper mapper;

    /**
     * 缓存槽。{@code volatile} 使快路径（令牌仍有效）不进入锁，
     * 否则每个读请求都会在同一监视器上排队。
     */
    private volatile AccessToken cached;

    public ClientCredentialsTokenProvider(NexusIamSettings settings, HttpClient httpClient, ObjectMapper mapper) {
        this.settings = settings;
        this.httpClient = httpClient;
        this.mapper = mapper;
    }

    @Override
    public AccessToken currentToken() {
        AccessToken token = cached;
        if (usable(token)) {
            return token;
        }
        synchronized (this) {
            // 双重检查：等待锁期间可能已有其他线程完成换取
            token = cached;
            if (usable(token)) {
                return token;
            }
            AccessToken fresh = requestToken();
            cached = fresh;
            return fresh;
        }
    }

    @Override
    public void invalidate() {
        cached = null;
    }

    private boolean usable(AccessToken token) {
        return token != null && !token.isExpired(settings.tokenRefreshSkew());
    }

    private AccessToken requestToken() {
        String form = "grant_type=" + GRANT_TYPE
                + "&scope=" + encode(settings.scope());

        HttpRequest request = HttpRequest.newBuilder(URI.create(settings.tokenEndpoint()))
                .timeout(settings.readTimeout())
                .header("Content-Type", "application/x-www-form-urlencoded")
                .header("Accept", "application/json")
                .header("Authorization", "Basic " + basic(settings.clientId(), settings.clientSecret()))
                .header("User-Agent", settings.userAgent())
                .POST(HttpRequest.BodyPublishers.ofString(form, StandardCharsets.UTF_8))
                .build();

        HttpResponse<String> response;
        try {
            response = httpClient.send(request, HttpResponse.BodyHandlers.ofString(StandardCharsets.UTF_8));
        } catch (IOException e) {
            throw new NexusIamTransportException(
                    "换取令牌失败，无法连接 " + settings.tokenEndpoint() + ": " + e.getMessage(), e);
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            throw new NexusIamTransportException("换取令牌的过程被中断", e);
        }

        String raw = response.body() == null ? "" : response.body();
        if (response.statusCode() == 200) {
            return parseToken(raw);
        }
        throw failure(response.statusCode(), raw);
    }

    private AccessToken parseToken(String raw) {
        JsonNode body;
        try {
            body = mapper.readTree(raw);
        } catch (IOException e) {
            throw new NexusIamAuthException("换取令牌失败：响应不是合法 JSON: " + snippet(raw), e);
        }
        String value = text(body, "access_token");
        if (value == null || value.isBlank()) {
            throw new NexusIamAuthException("换取令牌失败：响应中缺少 access_token: " + snippet(raw));
        }
        long expiresIn = body.path("expires_in").asLong(0L);
        // expires_in 缺失或非正数时使用 AccessToken 的保守兜底值
        Instant expiresAt = expiresIn > 0 ? Instant.now().plusSeconds(expiresIn) : null;
        return new AccessToken(value, expiresAt, splitScopes(text(body, "scope")));
    }

    private NexusIamAuthException failure(int status, String raw) {
        String error = null;
        String description = null;
        try {
            JsonNode body = mapper.readTree(raw);
            if (body != null) {
                error = text(body, "error");
                description = text(body, "error_description");
                if (error == null && body.path("code").asInt(0) != 0) {
                    // 由统一异常处理器接管时返回 R 信封而非 OAuth2 错误体
                    error = body.path("code").asText();
                    description = text(body, "message");
                }
            }
        } catch (IOException ignored) {
            // 网关返回 HTML 时进入此分支，后续按原始片段兜底
        }
        StringBuilder message = new StringBuilder("换取令牌失败: httpStatus=").append(status);
        if (error != null) {
            message.append(", error=").append(error);
        }
        if (description != null) {
            message.append(", description=").append(description);
        }
        String hint = hintOf(error);
        if (hint != null) {
            message.append("。").append(hint);
        } else if (raw != null && !raw.isBlank()) {
            message.append(", body=").append(snippet(raw));
        }
        return new NexusIamAuthException(message.toString());
    }

    /**
     * 将 OAuth2 错误码转换为可执行的处置提示。
     *
     * <p>这些错误码覆盖集成期的多数失败原因，原始错误串不具备处置指向性。</p>
     */
    private static String hintOf(String error) {
        if (error == null) {
            return null;
        }
        return switch (error) {
            case "invalid_client" -> "client_id 或 client_secret 不正确，或该应用没有登记 client_credentials 授权模式";
            case "unauthorized_client" -> "该应用未登记 client_credentials 授权模式，请在控制台的应用授权里开启";
            case "invalid_scope" -> "scope 不在该应用已登记的范围内，请核对配置里的 scope";
            case "invalid_request" -> "请求缺少必填参数，请确认 client_id 与 scope 都非空";
            default -> null;
        };
    }

    private static String basic(String clientId, String clientSecret) {
        // RFC 6749 3.2.1 要求凭据先做表单编码再置于 Basic 头
        String raw = encode(clientId) + ":" + encode(clientSecret);
        return java.util.Base64.getEncoder().encodeToString(raw.getBytes(StandardCharsets.UTF_8));
    }

    private static String encode(String value) {
        return URLEncoder.encode(value, StandardCharsets.UTF_8);
    }

    private static List<String> splitScopes(String scope) {
        if (scope == null || scope.isBlank()) {
            return Collections.emptyList();
        }
        List<String> scopes = new ArrayList<>();
        for (String part : scope.trim().split("\\s+")) {
            if (!part.isBlank()) {
                scopes.add(part);
            }
        }
        return scopes;
    }

    private static String text(JsonNode node, String field) {
        JsonNode value = node == null ? null : node.get(field);
        if (value == null || value.isNull()) {
            return null;
        }
        String text = value.asText();
        return text == null || text.isBlank() ? null : text;
    }

    private static String snippet(String raw) {
        if (raw == null) {
            return "";
        }
        String text = raw.strip();
        return text.length() <= 300 ? text : text.substring(0, 300) + "...";
    }
}
