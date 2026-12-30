package com.nexusiam.sso.federation.provider;

import com.nexusiam.common.util.JsonUtils;

import java.net.URLDecoder;
import java.nio.charset.StandardCharsets;
import java.util.LinkedHashMap;
import java.util.Locale;
import java.util.Map;

/**
 * 上游 HTTP 响应的归一化视图。
 *
 * <p>刻意不依赖 Spring 的消息转换器：各家上游的响应 {@code Content-Type} 不统一
 * （GitHub 的 token 端点是 {@code application/x-www-form-urlencoded}，QQ 的 me 端点是
 * {@code text/javascript} 包着 JSONP，微信是 {@code text/plain} 装着 JSON），
 * 按 Content-Type 反序列化会解析失败，因此这里统一取原始文本再按需解析。</p>
 */
public class FederationHttpResponse {

    /** 上游错误原文写进审计/错误页时的最大长度。 */
    private static final int SNIPPET_MAX = 800;

    private final int status;
    private final String contentType;
    private final String body;
    private final long latencyMs;
    private final String endpoint;
    private final String location;

    public FederationHttpResponse(int status, String contentType, String body, long latencyMs, String endpoint) {
        this(status, contentType, body, latencyMs, endpoint, null);
    }

    /**
     * 带重定向目标的完整构造。
     *
     * @param location 3xx 响应里 {@code Location} 头的原值，未做任何解析；非重定向响应传 null。
     *                 客户端已关闭自动重定向，每一跳都要回到 {@code exchange} 里重新执行
     *                 SSRF 守卫，因此这个值必须在响应对象上传递，不能被传输层丢弃。
     */
    public FederationHttpResponse(int status, String contentType, String body, long latencyMs, String endpoint,
                                  String location) {
        this.status = status;
        this.contentType = contentType == null ? "" : contentType.toLowerCase(Locale.ROOT);
        this.body = body == null ? "" : body;
        this.latencyMs = latencyMs;
        this.endpoint = endpoint;
        this.location = location;
    }

    public int status() {
        return status;
    }

    public String body() {
        return body;
    }

    public String contentType() {
        return contentType;
    }

    public long latencyMs() {
        return latencyMs;
    }

    /** 去掉查询串的端点，用于回显——查询串里常常带着 client_secret。 */
    public String endpoint() {
        return endpoint;
    }

    /** {@code Location} 头的原值，可能是一个相对地址；没有则为 null。 */
    public String location() {
        return location;
    }

    /** 返回一个只把 location 换成新值的副本，用于客户端补齐相对地址的解析结果。 */
    public FederationHttpResponse withLocation(String newLocation) {
        return new FederationHttpResponse(status, contentType, body, latencyMs, endpoint, newLocation);
    }

    public boolean is2xx() {
        return status >= 200 && status < 300;
    }

    /** 按 JSON 解析响应体；解析失败抛 {@link ProviderException} 并带上原文片段。 */
    public Map<String, Object> json() {
        String text = body.trim();
        if (text.isEmpty()) {
            throw new ProviderException("上游返回了空响应体", status, "empty body", endpoint);
        }
        try {
            Map<String, Object> parsed = JsonUtils.toMap(text);
            return parsed == null ? new LinkedHashMap<>() : parsed;
        } catch (RuntimeException e) {
            throw new ProviderException("上游响应不是合法 JSON: " + snippet(), status, snippet(), endpoint);
        }
    }

    /** 按 JSON 数组解析响应体（GitHub 的 {@code /user/emails} 返回的是数组）。 */
    public java.util.List<Map<String, Object>> jsonArray() {
        String text = body.trim();
        if (text.isEmpty()) {
            throw new ProviderException("上游返回了空响应体", status, "empty body", endpoint);
        }
        try {
            java.util.List<Map<String, Object>> parsed = JsonUtils.parse(text,
                    new com.fasterxml.jackson.core.type.TypeReference<java.util.List<Map<String, Object>>>() {
                    });
            return parsed == null ? java.util.List.of() : parsed;
        } catch (RuntimeException e) {
            throw new ProviderException("上游响应不是合法的 JSON 数组: " + snippet(), status, snippet(), endpoint);
        }
    }

    /**
     * 按 JSON 解析，容忍 JSONP 包裹。
     *
     * <p>QQ 的 {@code /oauth2.0/me} 返回 {@code callback( {"client_id":"..","openid":".."} );}，
     * 必须剥壳；这里同时兼容纯 JSON，避免为格式差异各写一套。</p>
     */
    public Map<String, Object> jsonOrJsonp() {
        String text = body.trim();
        int open = text.indexOf('{');
        int close = text.lastIndexOf('}');
        if (open < 0 || close <= open) {
            throw new ProviderException("上游响应中找不到 JSON 对象: " + snippet(), status, snippet(), endpoint);
        }
        try {
            Map<String, Object> parsed = JsonUtils.toMap(text.substring(open, close + 1));
            return parsed == null ? new LinkedHashMap<>() : parsed;
        } catch (RuntimeException e) {
            throw new ProviderException("上游响应不是合法 JSON/JSONP: " + snippet(), status, snippet(), endpoint);
        }
    }

    /** 按 {@code application/x-www-form-urlencoded} 解析响应体。 */
    public Map<String, String> form() {
        Map<String, String> result = new LinkedHashMap<>();
        String text = body.trim();
        if (text.isEmpty()) {
            return result;
        }
        for (String pair : text.split("&")) {
            if (pair.isEmpty()) {
                continue;
            }
            int eq = pair.indexOf('=');
            String key = eq < 0 ? pair : pair.substring(0, eq);
            String value = eq < 0 ? "" : pair.substring(eq + 1);
            result.put(URLDecoder.decode(key, StandardCharsets.UTF_8),
                    URLDecoder.decode(value, StandardCharsets.UTF_8));
        }
        return result;
    }

    /**
     * 智能解析：先试 JSON，再试 form，最后试 JSONP。
     *
     * <p>GitHub 的 token 端点会按请求的 {@code Accept} 头返回 JSON 或 form-urlencoded，
     * 而历史配置和中间代理都可能改变这一点，因此两边都要能吃。</p>
     */
    public Map<String, Object> anyStructured() {
        String text = body.trim();
        if (text.startsWith("{")) {
            return json();
        }
        if (text.contains("{")) {
            return jsonOrJsonp();
        }
        Map<String, Object> result = new LinkedHashMap<>();
        form().forEach(result::put);
        if (result.isEmpty()) {
            throw new ProviderException("无法解析上游响应: " + snippet(), status, snippet(), endpoint);
        }
        return result;
    }

    /** 截断后的响应体片段，用于错误信息与审计（已移除 URL 查询串，因此不会带出凭据）。 */
    public String snippet() {
        String text = FederationHttpClient.scrubUrls(body.trim()).replaceAll("\\s+", " ");
        return text.length() <= SNIPPET_MAX ? text : text.substring(0, SNIPPET_MAX) + "...";
    }

    /** 从任意结构化响应里取字符串字段。 */
    public static String pick(Map<String, Object> source, String... keys) {
        if (source == null) {
            return null;
        }
        for (String key : keys) {
            Object value = source.get(key);
            if (value != null && !String.valueOf(value).isBlank()) {
                return String.valueOf(value).trim();
            }
        }
        return null;
    }
}
