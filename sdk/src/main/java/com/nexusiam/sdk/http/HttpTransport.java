package com.nexusiam.sdk.http;

import com.fasterxml.jackson.core.JsonProcessingException;
import com.fasterxml.jackson.core.type.TypeReference;
import com.fasterxml.jackson.databind.JavaType;
import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.nexusiam.sdk.NexusIamSettings;
import com.nexusiam.sdk.auth.AccessToken;
import com.nexusiam.sdk.auth.TokenProvider;
import com.nexusiam.sdk.exception.NexusIamApiException;
import com.nexusiam.sdk.exception.NexusIamTransportException;
import com.nexusiam.sdk.model.PageResult;

import java.io.IOException;
import java.net.URI;
import java.net.URLEncoder;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Collection;
import java.util.List;
import java.util.Map;

/**
 * HTTP 请求的执行入口：构造 URL、附加令牌、解析信封、将业务错误转换为异常。
 *
 * <p>所有接口门面均经过本类，以下约定在此统一实现：</p>
 * <ul>
 *   <li>判断成功看信封里的 {@code code}，不看 HTTP 状态码；</li>
 *   <li>401 时由 {@link TokenProvider} 作废令牌并重试一次（令牌可能已被轮换）；</li>
 *   <li>网络异常仅对 GET 重试一次，写接口重试可能造成重复创建；</li>
 *   <li>不发送 {@code X-Tenant-Code}：租户由令牌反查，调用方无权也无法声明租户；</li>
 *   <li>DELETE 的请求体一定发送（JDK HttpClient 保留请求体，部分客户端会丢弃）。</li>
 * </ul>
 */
public final class HttpTransport {

    private static final TypeReference<Map<String, Object>> MAP_TYPE = new TypeReference<>() {
    };

    private final NexusIamSettings settings;
    private final HttpClient httpClient;
    private final ObjectMapper mapper;
    private final TokenProvider tokenProvider;

    public HttpTransport(NexusIamSettings settings, HttpClient httpClient,
                         ObjectMapper mapper, TokenProvider tokenProvider) {
        this.settings = settings;
        this.httpClient = httpClient;
        this.mapper = mapper;
        this.tokenProvider = tokenProvider;
    }

    // ============================== 对外方法 ==============================

    public <T> T get(String path, Map<String, Object> query, Class<T> type) {
        return convert(execute("GET", path, query, null), type);
    }

    public <T> List<T> getList(String path, Map<String, Object> query, Class<T> elementType) {
        return convert(execute("GET", path, query, null), listOf(elementType));
    }

    public <T> PageResult<T> getPage(String path, Map<String, Object> query, Class<T> recordType) {
        return convert(execute("GET", path, query, null), pageOf(recordType));
    }

    public <T> T post(String path, Object body, Class<T> type) {
        return convert(execute("POST", path, null, body), type);
    }

    public void postIgnoreResponse(String path, Object body) {
        execute("POST", path, null, body);
    }

    public <T> T put(String path, Object body, Class<T> type) {
        return convert(execute("PUT", path, null, body), type);
    }

    public void putIgnoreResponse(String path, Object body) {
        execute("PUT", path, null, body);
    }

    /** 带请求体的 DELETE。{@code body} 为 null 时为普通 DELETE。 */
    public void delete(String path, Object body) {
        execute("DELETE", path, null, body);
    }

    /**
     * 按任意方法调用并映射响应，供 SDK 尚未覆盖的接口（含自定义接口）使用。
     */
    public <T> T call(String method, String path, Map<String, Object> query, Object body, Class<T> type) {
        return convert(execute(method, path, query, body), type);
    }

    /**
     * 直接拿信封里的 {@code data} 节点。
     *
     * <p>用于仅关注一至两个标量字段的接口（创建返回 {@code {id}}、删除返回 {@code {id,deleted}}）。
     * 为此类响应各建一个 record 会扩大 SDK 的公开类型集合，而节点解析在此处是稳定的。</p>
     */
    public JsonNode nodeGet(String path, Map<String, Object> query) {
        return execute("GET", path, query, null);
    }

    /** 同 {@link #nodeGet}，用于 POST / PUT / DELETE。 */
    public JsonNode nodeSend(String method, String path, Object body) {
        return execute(method, path, null, body);
    }

    /**
     * 将查询对象展开为查询参数。
     *
     * <p>依赖序列化配置中的跳过 null：未赋值字段不会形成 {@code ?status=} 形式的空参数，
     * 否则服务端会将空串作为真实过滤值，返回非预期结果。</p>
     */
    public Map<String, Object> queryOf(Object query) {
        if (query == null) {
            return Map.of();
        }
        return mapper.convertValue(query, MAP_TYPE);
    }

    // ============================== 请求执行 ==============================

    /**
     * 执行一次调用并返回信封里的 {@code data} 节点。
     *
     * @return {@code data} 为 null 时返回 null（删除类接口可能如此）
     */
    private JsonNode execute(String method, String path, Map<String, Object> query, Object body) {
        URI uri = buildUri(path, query);
        String payload = serialize(body);
        boolean idempotent = "GET".equals(method);

        HttpResponse<String> response = null;
        for (int attempt = 0; attempt < 2; attempt++) {
            AccessToken token = tokenProvider.currentToken();
            HttpRequest request = buildRequest(method, uri, token, payload);
            try {
                response = httpClient.send(request, HttpResponse.BodyHandlers.ofString(StandardCharsets.UTF_8));
            } catch (IOException e) {
                // 写接口不重试：请求可能已到达服务端，重发会造成重复创建
                if (attempt == 0 && idempotent) {
                    continue;
                }
                throw new NexusIamTransportException(
                        method + " " + uri + " 失败: " + e.getMessage(), e);
            } catch (InterruptedException e) {
                Thread.currentThread().interrupt();
                throw new NexusIamTransportException(method + " " + uri + " 被中断", e);
            }
            if (response.statusCode() == 401 && attempt == 0) {
                // 令牌可能已被轮换或提前作废，重新换取后重试一次
                tokenProvider.invalidate();
                continue;
            }
            break;
        }
        if (response == null) {
            // 逻辑上不可达：循环每一轮均执行 continue、break 或抛出异常
            throw new NexusIamTransportException(0, method + " " + uri + " 重试后仍未拿到响应");
        }
        return unwrap(method, uri, response);
    }

    private HttpRequest buildRequest(String method, URI uri, AccessToken token, String payload) {
        HttpRequest.Builder builder = HttpRequest.newBuilder(uri)
                .timeout(settings.readTimeout())
                .header("Authorization", "Bearer " + token.value())
                .header("Accept", "application/json")
                .header("User-Agent", settings.userAgent());
        if (payload != null) {
            builder.header("Content-Type", "application/json; charset=utf-8");
            builder.method(method, HttpRequest.BodyPublishers.ofString(payload, StandardCharsets.UTF_8));
        } else {
            builder.method(method, HttpRequest.BodyPublishers.noBody());
        }
        return builder.build();
    }

    /**
     * 解信封。
     *
     * <p>三种情况分别报错，对应不同的检查项：业务错误检查权限码与参数，
     * 非信封响应检查网关，空响应检查服务端过滤器是否异常终止。</p>
     */
    private JsonNode unwrap(String method, URI uri, HttpResponse<String> response) {
        String raw = response.body();
        JsonNode root = null;
        if (raw != null && !raw.isBlank()) {
            try {
                root = mapper.readTree(raw);
            } catch (JsonProcessingException ignored) {
                // 网关错误页为 HTML，统一按非信封响应报错
            }
        }
        if (root == null || !root.isObject() || !root.has("code")) {
            throw new NexusIamTransportException(response.statusCode(),
                    method + " " + uri + " 的响应不是平台信封: httpStatus=" + response.statusCode()
                            + ", body=" + snippet(raw));
        }
        int code = root.path("code").asInt();
        String traceId = text(root, "traceId");
        if (code != NexusIamApiException.SUCCESS) {
            throw new NexusIamApiException(code, text(root, "message"), traceId, response.statusCode());
        }
        JsonNode data = root.get("data");
        return data == null || data.isNull() ? null : data;
    }

    // ============================== 辅助 ==============================

    private URI buildUri(String path, Map<String, Object> query) {
        StringBuilder url = new StringBuilder(settings.openApiBase());
        if (!path.startsWith("/")) {
            url.append('/');
        }
        url.append(path);

        if (query != null && !query.isEmpty()) {
            List<String> pairs = new ArrayList<>();
            for (Map.Entry<String, Object> entry : query.entrySet()) {
                Object value = entry.getValue();
                if (value == null) {
                    continue;
                }
                if (value instanceof Collection<?> items) {
                    // 空集合不产生参数：URL 查询串无法表达空数组，
                    // 需要清空语义的接口一律使用请求体，不使用查询参数
                    for (Object item : items) {
                        if (item != null) {
                            pairs.add(entry.getKey() + '=' + encode(String.valueOf(item)));
                        }
                    }
                } else {
                    pairs.add(entry.getKey() + '=' + encode(String.valueOf(value)));
                }
            }
            if (!pairs.isEmpty()) {
                url.append('?').append(String.join("&", pairs));
            }
        }
        return URI.create(url.toString());
    }

    private String serialize(Object body) {
        if (body == null) {
            return null;
        }
        try {
            return mapper.writeValueAsString(body);
        } catch (JsonProcessingException e) {
            throw new NexusIamTransportException("请求体序列化失败: " + e.getMessage(), e);
        }
    }

    private <T> T convert(JsonNode data, Class<T> type) {
        return convert(data, mapper.getTypeFactory().constructType(type));
    }

    @SuppressWarnings("unchecked")
    private <T> T convert(JsonNode data, JavaType type) {
        if (data == null) {
            return null;
        }
        try {
            return (T) mapper.treeToValue(data, type);
        } catch (JsonProcessingException e) {
            throw new NexusIamTransportException(
                    "响应数据无法映射到 " + type.getRawClass().getSimpleName() + ": " + e.getMessage(), e);
        }
    }

    private JavaType listOf(Class<?> elementType) {
        return mapper.getTypeFactory().constructCollectionType(List.class, elementType);
    }

    private JavaType pageOf(Class<?> recordType) {
        return mapper.getTypeFactory().constructParametricType(PageResult.class, recordType);
    }

    /**
     * 对路径变量做 URL 编码。
     *
     * <p>路径段中出现 {@code /}、{@code ?}、{@code #} 会将一个参数拆成两段路径，
     * 服务端返回 404，调用方收到的错误表现为接口不存在，难以定位到传入的 ID。
     * 此处统一编码，编码后 {@code /} 变为 {@code %2F}。</p>
     *
     * <p><b>不能直接使用 {@link #encode}</b>：该方法为表单编码，空格编为 {@code +}。
     * {@code +} 仅在 {@code application/x-www-form-urlencoded} 查询串中表示空格，
     * 在路径段中是字面量加号，服务端收到 {@code a+b} 而非 {@code a b}，路径无法匹配。
     * 路径段必须使用 {@code %20}。</p>
     */
    public static String segment(Object value) {
        return encodePath(String.valueOf(value));
    }

    private static String encode(String value) {
        // URLEncoder 产出 form 编码（空格变 +），用于查询串时服务端按 form 语义解码，两侧一致。
        // 路径段不使用本方法，改用 encodePath
        return URLEncoder.encode(value, StandardCharsets.UTF_8);
    }

    /**
     * 路径段编码：与表单编码的唯一区别是空格编成 {@code %20} 而不是 {@code +}。
     *
     * <p>仅替换 {@code +} 是安全的：输入中的真实加号已由 {@code URLEncoder} 编为
     * {@code %2B}，剩余的 {@code +} 全部来自空格。</p>
     */
    private static String encodePath(String value) {
        return encode(value).replace("+", "%20");
    }

    private static String text(JsonNode node, String field) {
        JsonNode value = node.get(field);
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
        return text.length() <= 400 ? text : text.substring(0, 400) + "...";
    }
}
