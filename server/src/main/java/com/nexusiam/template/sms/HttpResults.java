package com.nexusiam.template.sms;

import com.nexusiam.common.util.JsonUtils;
import com.nexusiam.template.mail.MailModels;
import org.springframework.http.MediaType;
import org.springframework.http.client.SimpleClientHttpRequestFactory;
import org.springframework.web.client.RestClient;

import java.net.URLEncoder;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.util.Map;

/**
 * 短信服务商 HTTP 往返与响应解析辅助。
 *
 * <p>阿里云 RPC JSON 与腾讯云 TC3 JSON 的响应形态是固定的，解析留在本类；华为云与自定义网关的
 * 响应字段由各自契约/管理员配置决定，因此本类只提供 {@link #postForm} 与 {@link #post} 两个
 * 返回原始状态码与响应体的入口，把解析权交给发送器。</p>
 *
 * <p>必须显式装配 {@link SimpleClientHttpRequestFactory} 并设置超时：短信发送在业务线程上同步执行
 * （验证码、口令重置链路），默认工厂不带任何超时上限，一次 DNS 无响应或对端半开连接即可使
 * 请求线程长期阻塞。超时值与 {@code HttpConnectorSupport} / {@code WebhookDispatcher} 的量级一致。</p>
 */
final class HttpResults {

    private static final Duration CONNECT_TIMEOUT = Duration.ofSeconds(5);
    private static final Duration READ_TIMEOUT = Duration.ofSeconds(10);

    private static final RestClient CLIENT = RestClient.builder()
            .requestFactory(requestFactory())
            .build();

    private HttpResults() {
    }

    private static SimpleClientHttpRequestFactory requestFactory() {
        SimpleClientHttpRequestFactory factory = new SimpleClientHttpRequestFactory();
        factory.setConnectTimeout(CONNECT_TIMEOUT);
        factory.setReadTimeout(READ_TIMEOUT);
        return factory;
    }

    /** 一次 HTTP 往返的原始结果：状态码与响应体，由各服务商实现按自家契约判定成败。 */
    record RawResponse(int status, String body) {

        boolean is2xx() {
            return status >= 200 && status < 300;
        }
    }

    static MailModels.SendOutcome getJson(String url, String provider, String idField,
                                          String codeField, String successCode) {
        return CLIENT.get().uri(url).exchange((req, res) -> {
            String body = new String(res.getBody().readAllBytes(), StandardCharsets.UTF_8);
            return parse(body, res.getStatusCode().is2xxSuccessful(), res.getStatusCode().value(),
                    provider, idField, codeField, successCode);
        });
    }

    static MailModels.SendOutcome postJson(String url, Map<String, String> headers, String payload, String provider) {
        var spec = CLIENT.post().uri(url).body(payload);
        headers.forEach(spec::header);
        return spec.exchange((req, res) -> {
            String body = new String(res.getBody().readAllBytes(), StandardCharsets.UTF_8);
            return parseTencent(body, res.getStatusCode().is2xxSuccessful(), res.getStatusCode().value(), provider);
        });
    }

    /** {@code application/x-www-form-urlencoded} POST，用于华为云短信这类表单契约。 */
    static RawResponse postForm(String url, Map<String, String> headers, Map<String, String> form) {
        return post(url, headers, MediaType.APPLICATION_FORM_URLENCODED_VALUE, encodeForm(form));
    }

    static RawResponse post(String url, Map<String, String> headers, String contentType, String payload) {
        var spec = CLIENT.post().uri(url)
                .contentType(MediaType.parseMediaType(contentType))
                .body(payload == null ? "" : payload);
        headers.forEach(spec::header);
        return spec.exchange((req, res) -> new RawResponse(res.getStatusCode().value(),
                new String(res.getBody().readAllBytes(), StandardCharsets.UTF_8)));
    }

    static String encodeForm(Map<String, String> form) {
        StringBuilder sb = new StringBuilder(256);
        form.forEach((name, value) -> {
            if (value == null) {
                return;
            }
            if (sb.length() > 0) {
                sb.append('&');
            }
            sb.append(URLEncoder.encode(name, StandardCharsets.UTF_8))
                    .append('=')
                    .append(URLEncoder.encode(value, StandardCharsets.UTF_8));
        });
        return sb.toString();
    }

    /**
     * 把服务商响应原文变成可以落库、可以回显给控制台的错误文本。
     *
     * <p>网关回显请求参数是常见行为，AK/SK 一旦进了 {@code errorMessage} 就会随
     * {@code nxi_msg_send_log} 落库并被测试接口原样返回，等于把明文密钥写进日志与前端。
     * 因此这里对已知凭据做一次替换，与项目其余接口统一用 {@code ******} 掩码。</p>
     */
    static String safeMessage(String body, String... secrets) {
        String text = truncate(body);
        if (text == null) {
            return null;
        }
        for (String secret : secrets) {
            if (secret != null && secret.length() >= 6) {
                text = text.replace(secret, "******");
            }
        }
        return text;
    }

    private static MailModels.SendOutcome parse(String body, boolean http2xx, int status, String provider,
                                                String idField, String codeField, String successCode) {
        Map<String, Object> json = JsonUtils.toMap(body);
        Object code = json.get(codeField);
        boolean success = http2xx && code != null && successCode.equalsIgnoreCase(String.valueOf(code));
        if (success) {
            Object id = json.get(idField);
            return MailModels.SendOutcome.builder()
                    .success(true)
                    .provider(provider)
                    .providerMessageId(id == null ? json.get("RequestId") == null
                            ? null : String.valueOf(json.get("RequestId")) : String.valueOf(id))
                    .build();
        }
        return MailModels.SendOutcome.builder()
                .success(false)
                .provider(provider)
                .errorCode(code == null ? "HTTP_" + status : String.valueOf(code))
                .errorMessage(truncate(body))
                .build();
    }

    private static MailModels.SendOutcome parseTencent(String body, boolean http2xx, int status, String provider) {
        Map<String, Object> json = JsonUtils.toMap(body);
        Object response = json.get("Response");
        Map<String, Object> resp = response instanceof Map<?, ?> ? JsonUtils.toMap(JsonUtils.toJson(response)) : json;
        Object error = resp.get("Error");
        if (http2xx && error == null) {
            Object sendStatus = resp.get("SendStatusSet");
            boolean ok = true;
            String messageId = resp.get("MessageId") == null ? null : String.valueOf(resp.get("MessageId"));
            if (sendStatus instanceof java.util.List<?> list && !list.isEmpty()) {
                Map<String, Object> first = JsonUtils.toMap(JsonUtils.toJson(list.get(0)));
                ok = "Ok".equalsIgnoreCase(String.valueOf(first.get("Code")));
                if (!ok) {
                    return MailModels.SendOutcome.builder()
                            .success(false)
                            .provider(provider)
                            .errorCode(String.valueOf(first.get("Code")))
                            .errorMessage(String.valueOf(first.get("Message")))
                            .build();
                }
            }
            return MailModels.SendOutcome.builder()
                    .success(ok)
                    .provider(provider)
                    .providerMessageId(messageId)
                    .build();
        }
        String errorCode = error instanceof Map<?, ?> err && err.get("Code") != null
                ? String.valueOf(err.get("Code")) : "HTTP_" + status;
        String errorMessage = error instanceof Map<?, ?> err && err.get("Message") != null
                ? String.valueOf(err.get("Message")) : truncate(body);
        return MailModels.SendOutcome.builder()
                .success(false)
                .provider(provider)
                .errorCode(errorCode)
                .errorMessage(errorMessage)
                .build();
    }

    private static String truncate(String value) {
        if (value == null) {
            return null;
        }
        return value.length() > 1000 ? value.substring(0, 1000) : value;
    }
}
