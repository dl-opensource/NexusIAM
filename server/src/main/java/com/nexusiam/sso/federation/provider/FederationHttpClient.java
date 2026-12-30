package com.nexusiam.sso.federation.provider;

import com.nexusiam.common.security.NoRedirectClientHttpRequestFactory;
import com.nexusiam.common.security.OutboundRedirects;
import lombok.extern.slf4j.Slf4j;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.http.HttpHeaders;
import org.springframework.http.HttpMethod;
import org.springframework.http.MediaType;
import org.springframework.http.ResponseEntity;
import org.springframework.http.client.ClientHttpResponse;
import org.springframework.http.client.SimpleClientHttpRequestFactory;
import org.springframework.stereotype.Component;
import org.springframework.web.client.ResourceAccessException;
import org.springframework.web.client.ResponseErrorHandler;
import org.springframework.web.client.RestTemplate;
import org.springframework.web.util.UriComponentsBuilder;

import java.net.URI;
import java.nio.charset.StandardCharsets;
import java.util.LinkedHashMap;
import java.util.Map;

/**
 * 联邦登录专用的出站 HTTP 客户端。
 *
 * <p>四条不可让步的约束，缺一条都会在生产上出事：</p>
 * <ol>
 *   <li><b>必须设超时。</b>{@link RestTemplate} 默认无连接/读取超时，一个上游抖动就能把 Tomcat
 *       线程池耗尽，进而影响整个 IAM，包括本机用户的口令登录。</li>
 *   <li><b>重试不超过一次，且授权码换取一律不重试。</b>授权码是一次性凭证，
 *       重放第二次必然拿到 {@code invalid_grant}，把真正的失败原因盖掉。</li>
 *   <li><b>4xx/5xx 不抛异常。</b>微信/企业微信/飞书的业务错误是 HTTP 200 + body 里的错误码，
 *       而 GitHub/QQ 的错误是 4xx + form 或 JSONP；统一交给调用方按 body 判断，
 *       才能把上游的原始说法完整带回来。</li>
 *   <li><b>SSRF 拦截。</b>见 {@link FederationNetworkGuard}。</li>
 *   <li><b>重定向由本类逐跳跟随，不交给传输层。</b>{@link java.net.HttpURLConnection} 会自己跟随同协议的
 *       301/302/307，而守卫只能在请求入口对第一个 URL 生效：放任它跳转，上游只要回一条指向
 *       内网元数据地址的 {@code Location}，守卫检查的和真正连上的就不是同一个地址，而且整个跳转
 *       发生在日志之外。每一跳都重新过一次守卫，跳数有上限。</li>
 * </ol>
 */
@Slf4j
@Component
public class FederationHttpClient {

    private RestTemplate restTemplate;
    private final FederationNetworkGuard networkGuard;
    private final int readTimeoutMs;

    public FederationHttpClient(FederationNetworkGuard networkGuard,
                                @Value("${nexusiam.federation.connect-timeout-ms:5000}") int connectTimeoutMs,
                                @Value("${nexusiam.federation.read-timeout-ms:10000}") int readTimeoutMs) {
        this.networkGuard = networkGuard;
        this.readTimeoutMs = readTimeoutMs;
        SimpleClientHttpRequestFactory factory = new NoRedirectClientHttpRequestFactory();
        factory.setConnectTimeout(connectTimeoutMs);
        factory.setReadTimeout(readTimeoutMs);
        factory.setOutputStreaming(false);
        this.restTemplate = new RestTemplate(factory);
        // 上游的 4xx/5xx 是业务信号而非传输故障，必须拿到 body 才能给出可读结论
        this.restTemplate.setErrorHandler(new ResponseErrorHandler() {
            @Override
            public boolean hasError(ClientHttpResponse response) {
                return false;
            }

            @Override
            public void handleError(ClientHttpResponse response) {
                // 永不触发：hasError 恒为 false
            }
        });
    }

    /** GET，网络故障或 5xx 时重试一次。 */
    public FederationHttpResponse get(String url, Map<String, String> headers, boolean builtIn) {
        return exchange(HttpMethod.GET, url, headers(headers), null, builtIn, true);
    }

    /** GET，不重试。 */
    public FederationHttpResponse getOnce(String url, Map<String, String> headers, boolean builtIn) {
        return exchange(HttpMethod.GET, url, headers(headers), null, builtIn, false);
    }

    /**
     * POST {@code application/x-www-form-urlencoded}。
     *
     * <p>{@code allowRetry} 只对不含一次性凭证的调用（如换取应用级 access_token）传 true；
     * 携带授权码的调用必须传 false。</p>
     */
    public FederationHttpResponse postForm(String url, Map<String, String> form,
                                           Map<String, String> headers, boolean builtIn, boolean allowRetry) {
        HttpHeaders merged = headers(headers);
        merged.setContentType(MediaType.APPLICATION_FORM_URLENCODED);
        return exchange(HttpMethod.POST, url, merged, encodeForm(form).getBytes(StandardCharsets.UTF_8),
                builtIn, allowRetry);
    }

    /** POST {@code application/json}。 */
    public FederationHttpResponse postJson(String url, Object body, Map<String, String> headers,
                                           boolean builtIn, boolean allowRetry) {
        HttpHeaders merged = headers(headers);
        merged.setContentType(MediaType.APPLICATION_JSON);
        String payload = body instanceof String text ? text : com.nexusiam.common.util.JsonUtils.toJson(body);
        return exchange(HttpMethod.POST, url, merged, payload.getBytes(StandardCharsets.UTF_8),
                builtIn, allowRetry);
    }

    /**
     * 只用于测试的装配入口：把传输层换成替身，用于固定「重定向的每一跳都重跑一次 SSRF 守卫」这条顺序。
     *
     * <p>{@code restTemplate} 字段因此不是 {@code final}。除了这里没有其他写入点，
     * 而 Spring 走的仍是上面那个公开构造。</p>
     */
    static FederationHttpClient forTesting(FederationNetworkGuard networkGuard, RestTemplate restTemplate,
                                           int readTimeoutMs) {
        FederationHttpClient client = new FederationHttpClient(networkGuard, 1000, readTimeoutMs);
        client.restTemplate = restTemplate;
        return client;
    }

    /**
     * 只做一件事：把测试装配需要的类型名留住。
     *
     * <p>实现已上收到 {@link NoRedirectClientHttpRequestFactory}（关掉 JDK 的自动跳转），
     * 与同步链路用的是同一个：传输层分叉一次，安全边界的强度就会跟着分叉。</p>
     */
    static class NoRedirectRequestFactory extends NoRedirectClientHttpRequestFactory {
    }

    /** 跟随上游重定向的跳数上限；真实集成里最多一两跳，超过即构成以内网为目标的出站请求转发。 */
    private static final int MAX_REDIRECTS = OutboundRedirects.MAX_HOPS;

    private FederationHttpResponse exchange(HttpMethod method, String url, HttpHeaders headers, byte[] body,
                                            boolean builtIn, boolean allowRetry) {
        networkGuard.assertAllowed(url, builtIn);
        HttpMethod currentMethod = method;
        HttpHeaders currentHeaders = headers;
        byte[] currentBody = body;
        String currentUrl = url;
        for (int hop = 0; ; hop++) {
            FederationHttpResponse result = exchangeOnce(currentMethod, currentUrl, currentHeaders, currentBody,
                    allowRetry);
            URI target = redirectTarget(result.status(), result.location(), currentUrl);
            if (target == null) {
                return result;
            }
            if (hop >= MAX_REDIRECTS) {
                throw new ProviderException("上游重定向超过 " + MAX_REDIRECTS + " 跳，已停止跟随: "
                        + safeEndpoint(target));
            }
            // 每一跳都重新过一次守卫，这是这个方法存在的唯一理由
            networkGuard.assertAllowed(target.toString(), builtIn);
            if (currentMethod == HttpMethod.POST && rewritesToGet(result.status())) {
                /*
                 * 301/302/303 对 POST 的既定处理是降级为 GET 并丢掉请求体；307/308 则明确要求
                 * 保持原方法与请求体。一次性凭证（授权码、SAML 报文）跟着跳转走会变成对新地址的一次重放。
                 */
                currentMethod = HttpMethod.GET;
                currentBody = null;
            }
            if (!sameOrigin(currentUrl, target)) {
                // 跳到了另一台服务器：上一条连接上的凭据与新地址无关，带着走就是往外送密钥
                currentHeaders = stripCredentials(currentHeaders);
            }
            currentUrl = target.toString();
        }
    }

    /** 单次出站请求（不含重定向），按 {@code allowRetry} 决定是否在传输故障或非 2xx 时重试一次。 */
    private FederationHttpResponse exchangeOnce(HttpMethod method, String url, HttpHeaders headers, byte[] body,
                                                boolean allowRetry) {
        URI uri = URI.create(url);
        String safeEndpoint = safeEndpoint(uri);
        ProviderException lastFailure = null;
        int attempts = allowRetry ? 2 : 1;
        for (int attempt = 1; attempt <= attempts; attempt++) {
            long started = System.currentTimeMillis();
            try {
                ResponseEntity<byte[]> response = restTemplate.exchange(uri, method,
                        new org.springframework.http.HttpEntity<>(body, headers), byte[].class);
                long latency = System.currentTimeMillis() - started;
                String text = response.getBody() == null
                        ? "" : new String(response.getBody(), StandardCharsets.UTF_8);
                FederationHttpResponse result = new FederationHttpResponse(
                        response.getStatusCode().value(),
                        response.getHeaders().getFirst(HttpHeaders.CONTENT_TYPE),
                        text, latency, safeEndpoint,
                        response.getHeaders().getFirst(HttpHeaders.LOCATION));
                if (result.is2xx() || !allowRetry || attempt == attempts) {
                    return result;
                }
                log.warn("[federation] 上游返回 {} ，准备重试 {}/{}: {}", result.status(), attempt, attempts,
                        safeEndpoint);
                lastFailure = new ProviderException("上游返回 HTTP " + result.status(),
                        result.status(), result.snippet(), safeEndpoint);
            } catch (ResourceAccessException e) {
                long latency = System.currentTimeMillis() - started;
                String reason = e.getCause() instanceof java.net.SocketTimeoutException
                        ? "上游响应超时（读取超时 " + readTimeoutMs + "ms）"
                        : "无法连接上游: " + rootMessage(e);
                log.warn("[federation] 出站请求失败 {}/{} {}: {}", attempt, attempts, safeEndpoint, reason);
                if (!allowRetry || attempt == attempts) {
                    throw new ProviderException(reason + "（耗时 " + latency + "ms）", e);
                }
                lastFailure = new ProviderException(reason, e);
            } catch (RuntimeException e) {
                throw new ProviderException("调用上游失败: " + rootMessage(e), e);
            }
        }
        throw lastFailure == null
                ? new ProviderException("调用上游失败: " + safeEndpoint) : lastFailure;
    }

    /**
     * 解析出可跟随的重定向目标，规则本体在 {@link OutboundRedirects#target}。
     *
     * <p>包内可见且保留这层薄壳，是因为本仓的测试全是纯 Mockito：无法启动一个能被守卫放行的
     * 真实上游（环回地址一律拒绝），只能把这些判定拆成不依赖网络、可由单测直接覆盖的函数。
     * 同步链路的 {@code OutboundRedirectRequestFactory} 直接调用同一个方法，
     * 两条链路的跟随行为不会分叉。</p>
     *
     * <p>返回 {@code null} 表示「不跟随」：不是 3xx、没有 {@code Location}、或它解析不出一个地址。
     * 最后一种情况不报错而是把那条 3xx 原样交给调用方，因为上游返回格式非法的 Location
     * 属于上游的集成问题，不应被替换成「无法连接上游」而掩盖真正的原因。</p>
     *
     * <p>{@code Location} 允许是相对地址（规范明确允许），因此必须基于当前这一跳的 URL
     * 而不是最初那个来解析，否则多级相对跳转会在第二跳解析错误。</p>
     */
    static URI redirectTarget(int status, String location, String fromUrl) {
        return OutboundRedirects.target(status, location, fromUrl);
    }

    /** 301/302/303 会让 POST 变成 GET；307/308 要求保持原方法与请求体。 */
    static boolean rewritesToGet(int status) {
        return OutboundRedirects.rewritesToGet(status);
    }

    /** 协议、主机、端口三者全同才算同一源；判不了时按「不同源」处理，宁少带一个头。 */
    static boolean sameOrigin(String fromUrl, URI target) {
        return OutboundRedirects.sameOrigin(fromUrl, target);
    }

    /** 跳到了另一台服务器时剥掉凭据头：token 与 client_secret 只属于原来那台。 */
    static HttpHeaders stripCredentials(HttpHeaders source) {
        return OutboundRedirects.stripCredentials(source);
    }

    private HttpHeaders headers(Map<String, String> headers) {
        HttpHeaders result = new HttpHeaders();
        result.setAcceptCharset(java.util.List.of(StandardCharsets.UTF_8));
        if (headers != null) {
            headers.forEach((key, value) -> {
                if (key != null && value != null) {
                    result.set(key, value);
                }
            });
        }
        return result;
    }

    public static String encodeForm(Map<String, String> form) {
        StringBuilder sb = new StringBuilder();
        if (form != null) {
            form.forEach((key, value) -> {
                if (key == null || value == null) {
                    return;
                }
                if (!sb.isEmpty()) {
                    sb.append('&');
                }
                sb.append(urlEncode(key)).append('=').append(urlEncode(value));
            });
        }
        return sb.toString();
    }

    public static String urlEncode(String value) {
        return java.net.URLEncoder.encode(value, StandardCharsets.UTF_8);
    }

    /** 拼查询串；值为空的参数直接跳过，避免上游把 {@code scope=} 当成非法请求。 */
    public static String withQuery(String baseUrl, Map<String, String> params) {
        UriComponentsBuilder builder = UriComponentsBuilder.fromUriString(baseUrl);
        if (params != null) {
            params.forEach((key, value) -> {
                if (key != null && value != null && !value.isEmpty()) {
                    builder.queryParam(key, value);
                }
            });
        }
        return builder.build().encode(StandardCharsets.UTF_8).toUriString();
    }

    /**
     * 移除文本中所有 http/https URL 的查询串。
     *
     * <p>微信/企业微信/QQ 的凭据放在<b>查询串</b>里传递，而 Spring 的
     * {@code ResourceAccessException} 会把完整请求 URL 写进异常消息。不移除时，
     * appSecret 会经错误页与审计明细泄露。</p>
     */
    public static String scrubUrls(String text) {
        if (text == null || text.isEmpty()) {
            return text;
        }
        return URL_QUERY_PATTERN.matcher(text).replaceAll("$1?<redacted>");
    }

    private static final java.util.regex.Pattern URL_QUERY_PATTERN =
            java.util.regex.Pattern.compile("(https?://[^\\s\"'<>]+?)\\?[^\\s\"'<>]*");

    /** 去掉查询串的端点，用于日志/审计/错误页回显。 */
    public static String safeEndpoint(URI uri) {
        StringBuilder sb = new StringBuilder();
        if (uri.getScheme() != null) {
            sb.append(uri.getScheme()).append("://");
        }
        if (uri.getHost() != null) {
            sb.append(uri.getHost());
        }
        if (uri.getPort() > 0) {
            sb.append(':').append(uri.getPort());
        }
        if (uri.getPath() != null) {
            sb.append(uri.getPath());
        }
        return sb.toString();
    }

    public static Map<String, String> userAgentHeader(String extra) {
        Map<String, String> headers = new LinkedHashMap<>();
        // GitHub 强制要求 User-Agent，缺失直接 403；其余上游带上便于对方定位来源
        headers.put(HttpHeaders.USER_AGENT, "NexusIAM/1.0 Federation" + (extra == null ? "" : " " + extra));
        return headers;
    }

    private static String rootMessage(Throwable throwable) {
        Throwable current = throwable;
        while (current.getCause() != null && current.getCause() != current) {
            current = current.getCause();
        }
        String message = scrubUrls(current.getMessage());
        if (message == null || message.isBlank()) {
            return current.getClass().getSimpleName();
        }
        return message.length() > 300 ? message.substring(0, 300) : message;
    }
}
