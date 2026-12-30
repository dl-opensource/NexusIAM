package com.nexusiam.template.sms;

import com.fasterxml.jackson.core.type.TypeReference;
import com.nexusiam.common.api.ErrorCode;
import com.nexusiam.common.util.CodecUtils;
import com.nexusiam.common.util.JsonUtils;
import com.nexusiam.template.entity.SmsConfigEntity;
import com.nexusiam.template.mail.MailModels;
import lombok.Builder;
import lombok.Data;
import lombok.extern.slf4j.Slf4j;
import org.springframework.stereotype.Component;

import javax.crypto.Mac;
import javax.crypto.spec.SecretKeySpec;
import java.net.URI;
import java.net.URISyntaxException;
import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.time.Instant;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * 可插拔短信发送 SPI + 通道分派。
 *
 * <p>ALIYUN / TENCENT / HUAWEI / CUSTOM 四条通道都是真实出网的 HTTP 实现，MOCK 只写日志。
 * 分派规则只有一条：<b>配置里写了哪个 provider 就调哪个实现，找不到实现即判发送失败</b>。
 * 找不到实现时不得静默回退 {@link MockSmsSender}：Mock 返回 {@code success=true}，
 * 会使「华为云/自定义网关」被选中后测试发送显示成功、{@code nxi_msg_send_log} 也记成功，
 * 而没有任何短信出网——短信验证码、口令重置码、魔法链接码全部收不到，
 * 运维看到的却是一个完全健康的通道。该约束必须在分派层保证，不能依赖日志提醒。</p>
 *
 * <p>{@link SmsDispatchService} 在构造时比对「对外声明的服务商」与「已注册的实现」，
 * 少一个即启动失败。理由与 {@code sso/federation/provider/ProviderRegistry} 一致：
 * 显式缺失优于虚假成功。</p>
 */
public final class SmsSenders {

    private SmsSenders() {
    }

    public interface SmsSender {
        String provider();

        MailModels.SendOutcome send(SmsConfigEntity config, String accessKey, String accessSecret,
                                    SmsMessage message);
    }

    @Data
    @Builder
    public static class SmsMessage {
        private String mobile;
        private String content;
        private String signName;
        private String templateId;
        private Map<String, Object> templateParams;
    }

    // ============================== 公共工具方法 ==============================

    private static MailModels.SendOutcome failure(String provider, String errorCode, String errorMessage) {
        return MailModels.SendOutcome.builder()
                .success(false)
                .provider(provider)
                .errorCode(errorCode)
                .errorMessage(errorMessage)
                .build();
    }

    /** 空白视为未配置，避免把空串当成有效值发给服务商。 */
    private static String text(Object value) {
        if (value == null) {
            return null;
        }
        String trimmed = String.valueOf(value).trim();
        return trimmed.isEmpty() ? null : trimmed;
    }

    private static Map<String, Object> asMap(Object value) {
        return value == null ? Map.of() : JsonUtils.toMap(value);
    }

    /** 单条消息可覆盖通道级签名，与 ALIYUN / TENCENT 实现保持一致的取值顺序。 */
    private static String resolveSignName(SmsConfigEntity config, SmsMessage message) {
        String signName = text(message.getSignName());
        return signName == null ? text(config.getSignName()) : signName;
    }

    /** 接入地址允许写「完整 URL」或「只有主机名」，统一补全并强制 http(s)。 */
    private static URI requireHttpUri(String candidate, String field) {
        String value = candidate;
        if (!value.regionMatches(true, 0, "http://", 0, 7)
                && !value.regionMatches(true, 0, "https://", 0, 8)) {
            value = "https://" + value;
        }
        URI uri;
        try {
            uri = new URI(value);
        } catch (URISyntaxException e) {
            throw new IllegalArgumentException(field + "不是合法 URL: " + candidate);
        }
        String scheme = uri.getScheme() == null ? "" : uri.getScheme().toLowerCase(Locale.ROOT);
        if (!"https".equals(scheme) && !"http".equals(scheme)) {
            throw new IllegalArgumentException(field + "协议必须是 http 或 https，当前为 " + scheme);
        }
        if (uri.getHost() == null || uri.getHost().isBlank()) {
            throw new IllegalArgumentException(field + "缺少主机名: " + candidate);
        }
        return uri;
    }

    // ============================== MOCK ==============================

    /**
     * 开发/联调用的空实现：只记日志，<b>不出网</b>。
     *
     * <p>它必须是管理员在 provider 里显式选择的 MOCK，不得作为未知 provider 的兜底——
     * 兜底会把「没有实现」表现为「发送成功」。</p>
     */
    @Slf4j
    @Component
    public static class MockSmsSender implements SmsSender {

        @Override
        public String provider() {
            return "MOCK";
        }

        @Override
        public MailModels.SendOutcome send(SmsConfigEntity config, String accessKey, String accessSecret,
                                           SmsMessage message) {
            String id = "mock-" + System.currentTimeMillis();
            log.info("[MOCK SMS] 未向运营商发送任何短信，仅落日志: sign={} mobile={} content={}",
                    message.getSignName(), message.getMobile(), message.getContent());
            return MailModels.SendOutcome.builder()
                    .success(true)
                    .provider(provider())
                    .providerMessageId(id)
                    .build();
        }
    }

    // ============================== ALIYUN ==============================

    @Slf4j
    @Component
    public static class AliyunSmsSender implements SmsSender {

        @Override
        public String provider() {
            return "ALIYUN";
        }

        @Override
        public MailModels.SendOutcome send(SmsConfigEntity config, String accessKey, String accessSecret,
                                           SmsMessage message) {
            if (message.getTemplateId() == null || message.getTemplateId().isBlank()) {
                return MailModels.SendOutcome.builder()
                        .success(false).provider(provider())
                        .errorCode("SMS_TEMPLATE_REQUIRED")
                        .errorMessage("阿里云短信必须配置模板 ID（sms_tpl_id）")
                        .build();
            }
            String endpoint = config.getEndpoint() == null || config.getEndpoint().isBlank()
                    ? "https://dysmsapi.aliyuncs.com" : config.getEndpoint();
            Map<String, String> params = com.nexusiam.template.provider.AliyunRpcSigner.commonParams(
                    "SendSms", "2017-05-25", accessKey,
                    config.getRegion() == null ? "cn-hangzhou" : config.getRegion());
            params.put("PhoneNumbers", message.getMobile());
            params.put("SignName", message.getSignName() == null ? config.getSignName() : message.getSignName());
            params.put("TemplateCode", message.getTemplateId());
            params.put("TemplateParam", JsonUtils.toJson(
                    message.getTemplateParams() == null ? Map.of() : message.getTemplateParams()));
            String query = com.nexusiam.template.provider.AliyunRpcSigner
                    .signAndBuildQuery(params, accessSecret);
            return HttpResults.getJson(endpoint + "/?" + query, provider(), "BizId", "Code", "OK");
        }
    }

    // ============================== TENCENT ==============================

    @Slf4j
    @Component
    public static class TencentSmsSender implements SmsSender {

        @Override
        public String provider() {
            return "TENCENT";
        }

        @Override
        public MailModels.SendOutcome send(SmsConfigEntity config, String accessKey, String accessSecret,
                                           SmsMessage message) {
            if (message.getTemplateId() == null || message.getTemplateId().isBlank()) {
                return MailModels.SendOutcome.builder()
                        .success(false).provider(provider())
                        .errorCode("SMS_TEMPLATE_REQUIRED")
                        .errorMessage("腾讯云短信必须配置模板 ID（sms_tpl_id）")
                        .build();
            }
            Map<String, Object> extra = JsonUtils.toMap(config.getExtra());
            Object sdkAppId = extra.get("smsSdkAppId");
            if (sdkAppId == null) {
                return MailModels.SendOutcome.builder()
                        .success(false).provider(provider())
                        .errorCode("SMS_CONFIG_INCOMPLETE")
                        .errorMessage("腾讯云短信需在 extra 中配置 smsSdkAppId")
                        .build();
            }
            String host = "sms.tencentcloudapi.com";
            String endpoint = config.getEndpoint() == null || config.getEndpoint().isBlank()
                    ? "https://" + host : config.getEndpoint();
            Map<String, Object> body = new java.util.LinkedHashMap<>();
            body.put("PhoneNumberSet", java.util.List.of(message.getMobile()));
            body.put("SmsSdkAppId", String.valueOf(sdkAppId));
            body.put("SignName", message.getSignName() == null ? config.getSignName() : message.getSignName());
            body.put("TemplateId", message.getTemplateId());
            body.put("TemplateParamSet", message.getTemplateParams() == null
                    ? java.util.List.of()
                    : message.getTemplateParams().values().stream().map(String::valueOf).toList());
            String payload = JsonUtils.toJson(body);
            Map<String, String> headers = com.nexusiam.template.provider.TencentTc3Signer.sign(
                    accessKey, accessSecret, "sms", host, "SendSms", "2021-01-11",
                    config.getRegion(), payload);
            return HttpResults.postJson(endpoint, headers, payload, provider());
        }
    }

    // ============================== HUAWEI ==============================

    /**
     * 华为云短信（云通信 SMS）。
     *
     * <p>契约来自华为云公开的 {@code batchSendDiffSmsMsg/v1} 接口：表单 POST，鉴权用
     * {@link HuaweiWsse} 生成的 {@code Authorization} + {@code X-WSSE} 头，响应体是 JSON，
     * {@code code == "000000"} 才算受理成功，{@code description} 是失败原因，
     * {@code result[0].smsMsgId} 是运营商侧消息号。</p>
     *
     * <p>{@code from} 是华为云分配的<b>短信签名通道号码</b>（形如 {@code csms12345678}），
     * 与「短信签名文字」是两个不同字段，本项目的 {@code sign_name} 列存的是后者，
     * 因此通道号走 {@code extra.from}，签名文字走 {@code extra.signature} 之外的既有列。</p>
     */
    @Slf4j
    @Component
    public static class HuaweiSmsSender implements SmsSender {

        private static final String DEFAULT_REGION = "cn-north-4";
        private static final String SEND_PATH = "/sms/batchSendDiffSmsMsg/v1";
        private static final String SUCCESS_CODE = "000000";

        @Override
        public String provider() {
            return "HUAWEI";
        }

        @Override
        public MailModels.SendOutcome send(SmsConfigEntity config, String accessKey, String accessSecret,
                                           SmsMessage message) {
            if (text(accessKey) == null || text(accessSecret) == null) {
                return failure(provider(), "SMS_CONFIG_INCOMPLETE",
                        "华为云短信必须配置 AK/SK（access_key / access_secret），WSSE 摘要需要 SK 参与计算");
            }
            if (text(message.getTemplateId()) == null) {
                return failure(provider(), "SMS_TEMPLATE_REQUIRED",
                        "华为云短信必须配置模板 ID（sms_tpl_id），且模板需在华为云控制台审核通过");
            }
            Map<String, Object> extra = asMap(config.getExtra());
            String from = text(extra.get("from"));
            if (from == null) {
                return failure(provider(), "SMS_CONFIG_INCOMPLETE",
                        "华为云短信需在扩展参数 extra 中配置 from（短信签名通道号码，形如 csms12345678）；"
                                + "注意它不是短信签名文字，签名文字填在「短信签名」字段");
            }
            String url;
            Map<String, String> headers;
            Map<String, String> form = new LinkedHashMap<>();
            try {
                url = resolveEndpoint(config).toString();
                headers = HuaweiWsse.headers(accessKey, accessSecret);
            } catch (IllegalArgumentException e) {
                return failure(provider(), "SMS_CONFIG_INCOMPLETE", e.getMessage());
            }
            form.put("from", from);
            form.put("to", message.getMobile());
            form.put("templateId", message.getTemplateId());
            String templateParas = templateParas(message);
            if (templateParas != null) {
                form.put("templateParas", templateParas);
            }
            String signature = resolveSignName(config, message);
            if (signature != null) {
                form.put("signature", signature);
            }
            putIfPresent(form, "statusCallback", text(extra.get("statusCallback")));
            putIfPresent(form, "extend", text(extra.get("extend")));
            HttpResults.RawResponse raw = HttpResults.postForm(url, headers, form);
            return parse(raw, accessKey, accessSecret);
        }

        /**
         * 模板变量按位置匹配，华为云要求 JSON 字符串数组。
         * 顺序取自模板变量 Map 的插入顺序，因此上游必须用有序 Map 传参。
         */
        private static String templateParas(SmsMessage message) {
            Map<String, Object> params = message.getTemplateParams();
            if (params == null || params.isEmpty()) {
                return null;
            }
            List<String> values = new ArrayList<>(params.size());
            params.values().forEach(value -> values.add(value == null ? "" : String.valueOf(value)));
            return JsonUtils.toJson(values);
        }

        private static void putIfPresent(Map<String, String> form, String name, String value) {
            if (value != null) {
                form.put(name, value);
            }
        }

        /** 未显式配置 endpoint 时按 region 拼官方地址；只写了主机名时补上发送路径。 */
        private static URI resolveEndpoint(SmsConfigEntity config) {
            String configured = text(config.getEndpoint());
            String region = text(config.getRegion());
            String candidate = configured != null ? configured
                    : "smsapi." + (region == null ? DEFAULT_REGION : region) + ".myhuaweicloud.com";
            URI uri = requireHttpUri(candidate, "华为云短信接入地址");
            String path = uri.getRawPath();
            if (path == null || path.isEmpty() || "/".equals(path)) {
                return URI.create(uri.getScheme() + "://" + uri.getRawAuthority() + SEND_PATH);
            }
            return uri;
        }

        private MailModels.SendOutcome parse(HttpResults.RawResponse raw, String accessKey, String accessSecret) {
            Map<String, Object> json = JsonUtils.toMap(raw.body());
            Object code = json.get("code");
            Object traceId = json.get("traceId");
            if (raw.is2xx() && code != null && SUCCESS_CODE.equals(String.valueOf(code))) {
                return MailModels.SendOutcome.builder()
                        .success(true)
                        .provider(provider())
                        .providerMessageId(messageId(json, traceId))
                        .build();
            }
            String description = text(json.get("description"));
            String detail = description == null ? raw.body() : description;
            if (traceId != null) {
                detail = detail + "（traceId=" + traceId + "）";
            }
            return failure(provider(),
                    code == null ? "HTTP_" + raw.status() : String.valueOf(code),
                    HttpResults.safeMessage(detail, accessKey, accessSecret));
        }

        private static String messageId(Map<String, Object> json, Object traceId) {
            Object result = json.get("result");
            if (result instanceof List<?> list && !list.isEmpty()) {
                Object smsMsgId = asMap(list.get(0)).get("smsMsgId");
                if (smsMsgId != null) {
                    return String.valueOf(smsMsgId);
                }
            }
            return traceId == null ? null : String.valueOf(traceId);
        }
    }

    // ============================== CUSTOM ==============================

    /**
     * 自定义 HTTP 短信网关。
     *
     * <p>第三方网关没有统一契约，所以报文形状由管理员在<b>既有配置列</b>里描述，不需要新增 DDL：</p>
     * <table border="1">
     *   <caption>自定义网关配置契约</caption>
     *   <tr><td>{@code endpoint}</td><td>网关完整 http(s) URL，必填</td></tr>
     *   <tr><td>{@code sign_name}</td><td>默认短信签名，单条消息可覆盖</td></tr>
     *   <tr><td>{@code access_key}</td><td>可选，作为 {@code ${accessKey}} 占位符与 {@code extra.accessKeyHeader} 头的值</td></tr>
     *   <tr><td>{@code access_secret}</td><td>可选，配置后即作为 HMAC 签名密钥；明文永不出网、永不落日志</td></tr>
     *   <tr><td>{@code extra.bodyTemplate}</td><td>请求体模板（JSON 对象或 JSON 字符串），缺省用内置模板</td></tr>
     *   <tr><td>{@code extra.headers}</td><td>附加静态请求头，值支持占位符</td></tr>
     *   <tr><td>{@code extra.contentType}</td><td>缺省 {@code application/json}</td></tr>
     *   <tr><td>{@code extra.accessKeyHeader}</td><td>把 accessKey 放进指定请求头</td></tr>
     *   <tr><td>{@code extra.signature}</td><td>{@code enabled / algorithm / encoding / header / payload / prefix / timestampHeader / nonceHeader}</td></tr>
     *   <tr><td>{@code extra.response}</td><td>{@code codeField / successCode / messageField / idField}</td></tr>
     * </table>
     *
     * <p>可用占位符：{@code ${mobile} ${content} ${signName} ${templateId} ${code} ${templateParams}
     * ${accessKey} ${timestamp} ${nonce} ${body} ${param.<模板变量名>}}。整串就是一个占位符时保留原始
     * JSON 类型（对象/数字/布尔），嵌在文本里时按字符串替换。出现未定义的占位符直接判发送失败并说明原因，
     * 不把 {@code ${xxx}} 原样发给网关。</p>
     *
     * <p>刻意<b>不提供 {@code ${accessSecret}} 占位符</b>：那会把明文密钥写进请求体，
     * 而请求体可能被供应商回显进错误响应，最终落到发送日志与控制台。需要鉴权请用 HMAC 签名
     * （SK 只当密钥用）或 {@code extra.headers} 里的静态令牌。</p>
     */
    @Slf4j
    @Component
    public static class CustomHttpSmsSender implements SmsSender {

        private static final Pattern PLACEHOLDER = Pattern.compile("\\$\\{([A-Za-z0-9_.\\-]+)}");
        private static final String PLACEHOLDER_CATALOGUE =
                "${mobile} ${content} ${signName} ${templateId} ${code} ${templateParams} "
                        + "${accessKey} ${timestamp} ${nonce} ${body} ${param.<模板变量名>}";

        @Override
        public String provider() {
            return "CUSTOM";
        }

        @Override
        public MailModels.SendOutcome send(SmsConfigEntity config, String accessKey, String accessSecret,
                                           SmsMessage message) {
            String endpoint = text(config.getEndpoint());
            if (endpoint == null) {
                return failure(provider(), "SMS_CONFIG_INCOMPLETE",
                        "自定义短信网关必须配置接入地址（endpoint），填网关的完整 http(s) URL");
            }
            Map<String, Object> extra = asMap(config.getExtra());
            try {
                String url = requireHttpUri(endpoint, "自定义短信网关接入地址").toString();
                Map<String, Object> variables = variables(config, message, accessKey);
                String payload = payloadOf(extra.get("bodyTemplate"), variables);
                Map<String, String> headers = headers(extra, accessKey, accessSecret, payload, variables);
                String contentType = text(extra.get("contentType")) == null
                        ? "application/json" : text(extra.get("contentType"));
                HttpResults.RawResponse raw = HttpResults.post(url, headers, contentType, payload);
                return parse(raw, extra, accessKey, accessSecret);
            } catch (IllegalArgumentException e) {
                return failure(provider(), "SMS_CONFIG_INCOMPLETE", e.getMessage());
            }
        }

        private static Map<String, Object> variables(SmsConfigEntity config, SmsMessage message, String accessKey) {
            Map<String, Object> params = message.getTemplateParams() == null
                    ? Map.of() : message.getTemplateParams();
            Map<String, Object> variables = new LinkedHashMap<>();
            variables.put("mobile", text(message.getMobile()));
            variables.put("content", message.getContent());
            variables.put("signName", resolveSignName(config, message));
            variables.put("templateId", text(message.getTemplateId()));
            variables.put("code", codeOf(params));
            variables.put("templateParams", params);
            variables.put("accessKey", text(accessKey));
            params.forEach((key, value) -> {
                if (text(key) != null) {
                    variables.put("param." + key.trim(), value);
                }
            });
            return variables;
        }

        /** 验证码类模板的变量名在本项目里统一是 {@code code}；只有一个变量时按它取，避免网关拿不到验证码。 */
        private static Object codeOf(Map<String, Object> params) {
            Object code = params.get("code");
            if (code != null) {
                return code;
            }
            return params.size() == 1 ? params.values().iterator().next() : null;
        }

        private static String payloadOf(Object bodyTemplate, Map<String, Object> variables) {
            Object rendered = bodyTemplate == null ? defaultBody() : bodyTemplate;
            Object result = render(rendered, variables);
            return result instanceof String s ? s : JsonUtils.toJson(result);
        }

        private static Map<String, Object> defaultBody() {
            Map<String, Object> body = new LinkedHashMap<>();
            body.put("mobile", "${mobile}");
            body.put("content", "${content}");
            body.put("signName", "${signName}");
            body.put("templateId", "${templateId}");
            body.put("code", "${code}");
            body.put("templateParams", "${templateParams}");
            return body;
        }

        private static Map<String, String> headers(Map<String, Object> extra, String accessKey, String accessSecret,
                                                   String payload, Map<String, Object> variables) {
            Map<String, String> headers = new LinkedHashMap<>();
            headers.put("Accept", "application/json");
            asMap(extra.get("headers")).forEach((name, value) -> {
                if (text(name) != null && value != null) {
                    headers.put(name.trim(), substitute(String.valueOf(value), variables));
                }
            });
            String accessKeyHeader = text(extra.get("accessKeyHeader"));
            if (accessKeyHeader != null && text(accessKey) != null) {
                headers.put(accessKeyHeader, accessKey.trim());
            }
            sign(extra, accessSecret, payload, variables, headers);
            return headers;
        }

        /**
         * 配了签名密钥就签名：默认对 {@code ${timestamp}\n${nonce}\n${body}} 做 HMAC-SHA256，
         * 十六进制小写写入 {@code X-Signature}，并带上时间戳与随机数头供网关重算与防重放。
         */
        private static void sign(Map<String, Object> extra, String accessSecret, String payload,
                                 Map<String, Object> variables, Map<String, String> headers) {
            Map<String, Object> signature = asMap(extra.get("signature"));
            if (Boolean.FALSE.equals(signature.get("enabled"))) {
                return;
            }
            if (text(accessSecret) == null) {
                return;
            }
            Map<String, Object> signed = new LinkedHashMap<>(variables);
            signed.put("timestamp", String.valueOf(Instant.now().toEpochMilli()));
            signed.put("nonce", CodecUtils.uuid());
            signed.put("body", payload);
            String algorithm = normalizeAlgorithm(signature.get("algorithm"));
            String template = text(signature.get("payload")) == null
                    ? "${timestamp}\n${nonce}\n${body}" : text(signature.get("payload"));
            byte[] mac = hmac(algorithm, accessSecret, substitute(template, signed));
            String value = "base64".equalsIgnoreCase(text(signature.get("encoding")))
                    ? CodecUtils.base64Encode(mac) : CodecUtils.hex(mac);
            String prefix = text(signature.get("prefix"));
            String header = text(signature.get("header")) == null ? "X-Signature" : text(signature.get("header"));
            headers.put(header, prefix == null ? value : prefix + value);
            String timestampHeader = text(signature.get("timestampHeader")) == null
                    ? "X-Timestamp" : text(signature.get("timestampHeader"));
            String nonceHeader = text(signature.get("nonceHeader")) == null
                    ? "X-Nonce" : text(signature.get("nonceHeader"));
            headers.put(timestampHeader, String.valueOf(signed.get("timestamp")));
            headers.put(nonceHeader, String.valueOf(signed.get("nonce")));
        }

        private static String normalizeAlgorithm(Object raw) {
            String value = text(raw) == null ? "HMACSHA256" : text(raw).toUpperCase(Locale.ROOT);
            return switch (value.replace("-", "").replace("_", "")) {
                case "HMACSHA256", "SHA256" -> "HmacSHA256";
                case "HMACSHA1", "SHA1" -> "HmacSHA1";
                case "HMACSHA512", "SHA512" -> "HmacSHA512";
                case "HMACMD5", "MD5" -> "HmacMD5";
                default -> throw new IllegalArgumentException(
                        "extra.signature.algorithm 不支持 " + raw + "，可选 HmacSHA256 / HmacSHA1 / HmacSHA512 / HmacMD5");
            };
        }

        private static byte[] hmac(String algorithm, String secret, String data) {
            try {
                Mac mac = Mac.getInstance(algorithm);
                mac.init(new SecretKeySpec(secret.getBytes(StandardCharsets.UTF_8), algorithm));
                return mac.doFinal(data.getBytes(StandardCharsets.UTF_8));
            } catch (GeneralSecurityException e) {
                throw new IllegalStateException("HMAC 计算失败: " + algorithm, e);
            }
        }

        /** 深度替换模板里的占位符；字符串形态的 JSON 对象模板会先解析再替换。 */
        private static Object render(Object node, Map<String, Object> variables) {
            if (node instanceof String template) {
                String trimmed = template.trim();
                if (trimmed.startsWith("{")) {
                    Map<String, Object> parsed = JsonUtils.parse(trimmed, new TypeReference<>() {
                    });
                    if (parsed == null) {
                        throw new IllegalArgumentException("extra.bodyTemplate 不是合法的 JSON 对象，无法解析");
                    }
                    return render(parsed, variables);
                }
                return substituteValue(template, variables);
            }
            if (node instanceof Map<?, ?> map) {
                Map<String, Object> result = new LinkedHashMap<>(map.size());
                map.forEach((key, value) -> {
                    if (key != null) {
                        result.put(String.valueOf(key), render(value, variables));
                    }
                });
                return result;
            }
            if (node instanceof List<?> list) {
                List<Object> result = new ArrayList<>(list.size());
                list.forEach(item -> result.add(render(item, variables)));
                return result;
            }
            return node;
        }

        /** 整串就是一个占位符时保留原始类型，否则按文本替换。 */
        private static Object substituteValue(String template, Map<String, Object> variables) {
            String trimmed = template.trim();
            if (trimmed.startsWith("${") && trimmed.endsWith("}")
                    && trimmed.indexOf('}') == trimmed.length() - 1) {
                String key = trimmed.substring(2, trimmed.length() - 1);
                if (!variables.containsKey(key)) {
                    throw new IllegalArgumentException("extra 报文模板里出现未定义的占位符 " + trimmed
                            + "，可用占位符: " + PLACEHOLDER_CATALOGUE);
                }
                Object value = variables.get(key);
                return value == null ? "" : value;
            }
            return substitute(template, variables);
        }

        /** 逐个替换文本里的占位符；单次扫描，插入进来的值不会被再次当作模板解析。 */
        private static String substitute(String template, Map<String, Object> variables) {
            Matcher matcher = PLACEHOLDER.matcher(template);
            StringBuilder out = new StringBuilder(template.length() + 32);
            while (matcher.find()) {
                String key = matcher.group(1);
                if (!variables.containsKey(key)) {
                    throw new IllegalArgumentException("extra 报文模板里出现未定义的占位符 ${" + key
                            + "}，可用占位符: " + PLACEHOLDER_CATALOGUE);
                }
                matcher.appendReplacement(out, Matcher.quoteReplacement(stringOf(variables.get(key))));
            }
            matcher.appendTail(out);
            return out.toString();
        }

        private static String stringOf(Object value) {
            if (value == null) {
                return "";
            }
            if (value instanceof Map<?, ?> || value instanceof List<?>) {
                return JsonUtils.toJson(value);
            }
            return String.valueOf(value);
        }

        /**
         * 成败判定：HTTP 2xx 是必要条件；配了 {@code response.successCode} 时还必须业务码相等。
         * 未配 {@code successCode} 则以 2xx 为准——各网关契约差异大，应由管理员显式声明业务码，
         * 而不是推断一个字段名并恒定判成功。
         */
        private MailModels.SendOutcome parse(HttpResults.RawResponse raw, Map<String, Object> extra,
                                             String accessKey, String accessSecret) {
            Map<String, Object> mapping = asMap(extra.get("response"));
            String codeField = text(mapping.get("codeField")) == null ? "code" : text(mapping.get("codeField"));
            String successCode = text(mapping.get("successCode"));
            String messageField = text(mapping.get("messageField")) == null ? "message" : text(mapping.get("messageField"));
            String idField = text(mapping.get("idField")) == null ? "msgId" : text(mapping.get("idField"));
            Map<String, Object> json = JsonUtils.toMap(raw.body());
            Object code = json.get(codeField);
            boolean codeMatched = successCode == null
                    || (code != null && successCode.equalsIgnoreCase(String.valueOf(code)));
            if (raw.is2xx() && codeMatched) {
                return MailModels.SendOutcome.builder()
                        .success(true)
                        .provider(provider())
                        .providerMessageId(messageId(json, idField))
                        .build();
            }
            Object message = json.get(messageField);
            String detail = text(message) == null ? raw.body() : text(message);
            return failure(provider(),
                    code == null ? "HTTP_" + raw.status() : String.valueOf(code),
                    HttpResults.safeMessage(detail, accessKey, accessSecret));
        }

        private static String messageId(Map<String, Object> json, String idField) {
            for (String candidate : List.of(idField, "id", "requestId", "traceId")) {
                Object value = json.get(candidate);
                if (text(value) != null) {
                    return String.valueOf(value);
                }
            }
            return null;
        }
    }

    // ============================== 通道分派 ==============================

    /**
     * 通道分派：按配置里的 provider 选择实现。
     *
     * <p>没有实现就是失败，绝不回退 Mock（见类注释）。启动时还会校验「对外声明的服务商」
     * 与「已注册的实现」严格一致，缺一即启动失败。</p>
     */
    @Slf4j
    @Component
    public static class SmsDispatchService {

        /**
         * 控制台与保存接口对外声明的服务商清单，是唯一权威来源。
         * {@code SmsConfigService.PROVIDERS} 直接引用它，避免两处清单不一致。
         */
        public static final List<String> DECLARED_PROVIDERS =
                List.of("ALIYUN", "TENCENT", "HUAWEI", "CUSTOM", "MOCK");

        private final Map<String, SmsSender> senders;

        public SmsDispatchService(List<SmsSender> senderList) {
            this.senders = new LinkedHashMap<>();
            senderList.forEach(sender -> {
                String key = sender.provider().toUpperCase(Locale.ROOT);
                SmsSender previous = senders.put(key, sender);
                if (previous != null) {
                    throw new IllegalStateException("重复注册的短信发送实现: " + key);
                }
            });
            List<String> missing = DECLARED_PROVIDERS.stream()
                    .filter(provider -> !senders.containsKey(provider))
                    .toList();
            if (!missing.isEmpty()) {
                throw new IllegalStateException("短信服务商 " + missing + " 已对控制台声明但没有发送实现。"
                        + "启动期失败优于配置保存成功而发送时静默回退 Mock 并回报成功");
            }
            log.info("[sms] 已注册短信发送实现 {} 种: {}", senders.size(), senders.keySet());
        }

        /** 保存配置时的准入判定：没有实现的服务商不允许被选中。 */
        public boolean supports(String provider) {
            return provider != null && senders.containsKey(provider.trim().toUpperCase(Locale.ROOT));
        }

        public List<String> supportedProviders() {
            return List.copyOf(senders.keySet());
        }

        public MailModels.SendOutcome send(SmsConfigEntity config, String accessKey, String accessSecret,
                                           SmsMessage message) {
            if (config == null) {
                return failure(null, "SMS_CONFIG_MISSING", "未找到可用的短信通道配置");
            }
            String provider = config.getProvider() == null ? null
                    : config.getProvider().trim().toUpperCase(Locale.ROOT);
            try {
                SmsSender sender = provider == null ? null : senders.get(provider);
                if (sender == null) {
                    return failure(config.getProvider(), "SMS_PROVIDER_UNSUPPORTED",
                            "短信服务商 " + (provider == null ? "未配置" : provider)
                                    + " 没有可用的发送实现，可选值 " + senders.keySet());
                }
                if (message == null || text(message.getMobile()) == null) {
                    return failure(provider, "SMS_RECIPIENT_REQUIRED", "短信接收号码不能为空");
                }
                return sender.send(config, accessKey, accessSecret, message);
            } catch (Exception e) {
                log.warn("sms send failed: provider={}, err={}", provider, e.getMessage());
                // 用枚举名而不是字面量，保证与 ErrorCode.SMS_SEND_FAILED(8005) 保持一致。
                // 这里返回结果对象而不抛 BizException：MessageDeliverer 靠 outcome.success 决定重试与落库，
                // 抛异常会把「服务商拒发」变成 HTTP 500，重试与发送日志都会失真。
                return failure(config.getProvider(), ErrorCode.SMS_SEND_FAILED.name(),
                        e.getMessage() == null ? ErrorCode.SMS_SEND_FAILED.getMessage() : e.getMessage());
            }
        }
    }
}
