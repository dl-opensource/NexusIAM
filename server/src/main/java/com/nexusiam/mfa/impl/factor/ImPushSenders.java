package com.nexusiam.mfa.impl.factor;

import com.nexusiam.common.api.BizException;
import com.nexusiam.common.api.ErrorCode;
import com.nexusiam.common.util.CodecUtils;
import com.nexusiam.common.util.JsonUtils;
import com.nexusiam.mfa.impl.RedisKeys;
import com.nexusiam.mfa.impl.factor.PushSender.PushMessage;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.data.redis.core.StringRedisTemplate;
import org.springframework.http.HttpMethod;
import org.springframework.http.MediaType;
import org.springframework.http.client.SimpleClientHttpRequestFactory;
import org.springframework.stereotype.Component;
import org.springframework.web.client.RestClient;

import java.net.URLEncoder;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.time.LocalDateTime;
import java.time.format.DateTimeFormatter;
import java.time.format.DateTimeParseException;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.regex.Pattern;

/**
 * 企业 IM 推送认证发送器：钉钉 / 飞书（Lark）/ 企业微信。
 *
 * <p>三条通道都是<b>真实出网</b>的 HTTP 实现，各自用厂商的工作通知接口把一张可点击的卡片
 * 投递到用户本人的 IM 会话，卡片动作即 {@link PushSender.PushMessage#getActionUrl()}
 * ——本平台的批准/拒绝页，因此不需要接厂商回调。凭据与路由参数来自
 * {@code nxi_push_device.channel_config}（即 {@code PushMessage.channelConfig}），
 * 收件人的 IM userid 走 {@code push_token_cipher}，落库前已由
 * {@link com.nexusiam.crypto.DataCryptoService} 加密。</p>
 *
 * <p>三个实现放在同一个文件里，与 {@code template/sms/SmsSenders} 一致：它们共用同一套 SPI、
 * 同一份凭据契约、同一个 access_token 缓存、同一种「HTTP 2xx 且业务码为 0 才算成功」的判定，
 * 也需要在同一处比对「对外声明的通道」与「已注册的实现」。
 * {@code InternalPushSender} / {@code LoggingPushSender} 各自成一文件，因为它们彼此之间
 * 以及与这三家厂商之间没有共享契约。文件划分依据是共享契约。</p>
 *
 * <h2>channel_config 契约</h2>
 * <table border="1">
 *   <caption>各通道在 {@code channel_config} 里要填的键</caption>
 *   <tr><td>{@code DINGTALK}</td>
 *       <td>{@code appKey} / {@code appSecret} / {@code agentId}，可选 {@code baseUrl}</td></tr>
 *   <tr><td>{@code FEISHU}</td>
 *       <td>{@code appId} / {@code appSecret}，可选 {@code receiveIdType}（缺省 {@code open_id}）、
 *           {@code baseUrl}</td></tr>
 *   <tr><td>{@code WECOM}</td>
 *       <td>{@code corpId} / {@code corpSecret} / {@code agentId}，可选 {@code baseUrl}</td></tr>
 * </table>
 *
 * <p>键名同时接受驼峰与下划线两种写法（{@code appKey} / {@code app_key}），与
 * {@code sync/connector} 下三个连接器的取值习惯一致。缺任何一个必填键即判失败，
 * 并指明缺失的键名；不得带空凭据请求厂商接口后返回含义不明的 HTTP 4xx。</p>
 */
@Slf4j
public final class ImPushSenders {

    /**
     * 对外声明的企业 IM 推送通道，是唯一权威来源。
     * {@code MfaPolicyService.supportedPushProviders()} 直接引用它，
     * {@link PushSenderRegistry} 在构造时据此比对已注册的实现，避免多处清单不一致。
     */
    public static final List<String> DECLARED_PROVIDERS = List.of("DINGTALK", "FEISHU", "WECOM");

    /** {@code channel_config} 里凡命中这些键名的值都算凭据，回显给浏览器前必须掩码。 */
    private static final Set<String> SECRET_CONFIG_KEYS = Set.of(
            "appsecret", "app_secret", "corpsecret", "corp_secret",
            "secret", "accesssecret", "access_secret", "token", "accesstoken", "access_token");

    /**
     * URL query 上的凭据。钉钉与企业微信把 access_token 放在 query 上，
     * HTTP 客户端的异常消息与厂商的错误回显里都会带着完整 URL。
     */
    private static final Pattern CREDENTIAL_IN_URL = Pattern.compile(
            "(?i)(access_token|appsecret|app_secret|corpsecret|corp_secret|access_secret|secret|token"
                    + "|authorization)=[^&\\s]*");

    private static final String MASK = "******";
    private static final DateTimeFormatter READABLE_TIME = DateTimeFormatter.ofPattern("yyyy-MM-dd HH:mm:ss");

    private ImPushSenders() {
    }

    // ============================== 出网抽象层 ==============================

    /** 一次 HTTP 往返的原始结果：状态码与响应体，由各通道按自家契约判定成败。 */
    public record RawResponse(int status, String body) {

        public boolean is2xx() {
            return status >= 200 && status < 300;
        }
    }

    /**
     * 出网抽象层。
     *
     * <p>生产用 {@link RestClientTransport}；单元测试注入假实现，既能逐字节核对请求行、请求头与
     * 请求体，又不会打开任何 socket——本机只有 RFC1918 网络，真实出网只会使用例以超时失败，
     * 不提供有效诊断信息。</p>
     */
    @FunctionalInterface
    public interface Transport {
        RawResponse exchange(String method, String url, Map<String, String> headers,
                             String contentType, String payload);
    }

    /**
     * 必须显式装配 {@link SimpleClientHttpRequestFactory} 并设置超时：推送下发在登录线程上同步执行，
     * 默认工厂不带任何超时上限，一次 DNS 无响应即会使用户长时间停留在登录页。
     * 量级与 {@code template/sms/HttpResults} 保持一致。
     */
    @Component
    public static class RestClientTransport implements Transport {

        private static final Duration CONNECT_TIMEOUT = Duration.ofSeconds(5);
        private static final Duration READ_TIMEOUT = Duration.ofSeconds(10);

        private final RestClient client = RestClient.builder()
                .requestFactory(requestFactory())
                .build();

        private static SimpleClientHttpRequestFactory requestFactory() {
            SimpleClientHttpRequestFactory factory = new SimpleClientHttpRequestFactory();
            factory.setConnectTimeout(CONNECT_TIMEOUT);
            factory.setReadTimeout(READ_TIMEOUT);
            return factory;
        }

        @Override
        public RawResponse exchange(String method, String url, Map<String, String> headers,
                                    String contentType, String payload) {
            RestClient.RequestBodySpec spec = client.method(HttpMethod.valueOf(method)).uri(url);
            if (contentType != null) {
                spec.contentType(MediaType.parseMediaType(contentType));
            }
            if (headers != null) {
                headers.forEach((name, value) -> {
                    if (name != null && value != null) {
                        spec.header(name, value);
                    }
                });
            }
            RestClient.RequestBodySpec ready = payload == null ? spec : spec.body(payload);
            return ready.exchange((request, response) -> new RawResponse(response.getStatusCode().value(),
                    new String(response.getBody().readAllBytes(), StandardCharsets.UTF_8)));
        }
    }

    // ============================== access_token 缓存 ==============================

    /**
     * 三家厂商的 access_token 均为「换取一次可用两小时」，每次推送重新换取会触发厂商限流。
     *
     * <p>缓存放 Redis 而不是实例字段：本类是 {@code @Component} 单例，被所有请求、所有租户共用，
     * 一个 {@code String accessToken} 字段会使 A 租户的令牌被用于发送 B 租户的消息。
     * key 由 provider + tenantId + 凭据指纹三段组成（见 {@link RedisKeys#pushProviderToken}）。</p>
     *
     * <p>读写失败一律只记日志并退化为实时换取：缓存是优化项，不得因 Redis 短暂不可用而阻断登录。</p>
     */
    @Component
    @RequiredArgsConstructor
    public static class ImPushTokenCache {

        /** 提前 5 分钟过期，避免使用厂商侧已作废的令牌发送消息。 */
        private static final long EXPIRY_MARGIN_SECONDS = 300L;
        private static final long MIN_TTL_SECONDS = 60L;

        private final StringRedisTemplate redis;

        public static String key(String provider, Long tenantId, String... credentialParts) {
            String joined = String.join("\n", Arrays.stream(credentialParts)
                    .map(part -> part == null ? "" : part)
                    .toList());
            return RedisKeys.pushProviderToken(provider, tenantId == null ? 0L : tenantId,
                    CodecUtils.sha256Hex(joined));
        }

        public String get(String key) {
            try {
                String cached = redis.opsForValue().get(key);
                return cached == null || cached.isBlank() ? null : cached;
            } catch (RuntimeException e) {
                log.warn("读取推送通道 access_token 缓存失败，改为实时换取: {}", e.getMessage());
                return null;
            }
        }

        /** @param expiresInSeconds 厂商返回的原始有效期，内部按 {@link #EXPIRY_MARGIN_SECONDS} 提前过期 */
        public void put(String key, String token, long expiresInSeconds) {
            long ttl = Math.max(MIN_TTL_SECONDS, expiresInSeconds - EXPIRY_MARGIN_SECONDS);
            try {
                redis.opsForValue().set(key, token, Duration.ofSeconds(ttl));
            } catch (RuntimeException e) {
                log.warn("写入推送通道 access_token 缓存失败（不影响本次下发）: {}", e.getMessage());
            }
        }
    }

    // ============================== 钉钉 ==============================

    /**
     * 钉钉工作通知（{@code topapi/message/corpconversation/asyncsend_v2}）。
     *
     * <p>投递 {@code action_card}：{@code single_url} 即本平台的批准页，用户在钉钉中点击后
     * 直接跳转到 NexusIAM。access_token 走 query（钉钉的既有契约），因此所有对外文本都要过
     * {@link #scrub} ——厂商与 HTTP 客户端的异常消息里会带上完整 URL。</p>
     */
    @Component
    @RequiredArgsConstructor
    public static class DingTalkPushSender implements PushSender {

        static final String DEFAULT_BASE_URL = "https://oapi.dingtalk.com";
        private static final String TOKEN_PATH = "/gettoken";
        private static final String SEND_PATH = "/topapi/message/corpconversation/asyncsend_v2";

        private final Transport transport;
        private final ImPushTokenCache tokenCache;

        @Override
        public Set<String> providers() {
            return Set.of("DINGTALK");
        }

        @Override
        public int order() {
            return 100;
        }

        @Override
        public boolean send(PushMessage message) {
            Map<String, Object> config = config(message);
            String appKey = text(config.get("appKey"), config.get("app_key"));
            String appSecret = text(config.get("appSecret"), config.get("app_secret"));
            requireCredentials("钉钉", "appKey", appKey, "appSecret", appSecret);
            long agentId = requireAgentId("钉钉", config, "agentId");
            String baseUrl = baseUrl(config, DEFAULT_BASE_URL);
            String userid = recipient(message, "钉钉 userid");
            String actionUrl = requireActionUrl(message, "钉钉");

            String token = accessToken(message, baseUrl, appKey, appSecret);

            Map<String, Object> card = new LinkedHashMap<>();
            card.put("title", truncateUtf8(titleOf(message), 128));
            card.put("markdown", markdown(message));
            card.put("single_title", "打开 NexusIAM 确认");
            card.put("single_url", actionUrl);
            Map<String, Object> body = new LinkedHashMap<>();
            body.put("agent_id", agentId);
            body.put("userid_list", userid);
            body.put("msg", Map.of("msgtype", "action_card", "action_card", card));

            RawResponse raw = exchange(transport, "钉钉工作通知", "POST",
                    baseUrl + SEND_PATH + "?" + query(Map.of("access_token", token)),
                    null, JsonUtils.toJson(body), token, appKey, appSecret);
            return requireVendorOk("钉钉工作通知", raw, "errcode", "errmsg", token, appKey, appSecret);
        }

        private String accessToken(PushMessage message, String baseUrl, String appKey, String appSecret) {
            String cacheKey = ImPushTokenCache.key("DINGTALK", message.getTenantId(), appKey, appSecret);
            String cached = tokenCache.get(cacheKey);
            if (cached != null) {
                return cached;
            }
            RawResponse raw = exchange(transport, "钉钉换取 access_token", "GET",
                    baseUrl + TOKEN_PATH + "?" + query(Map.of("appkey", appKey, "appsecret", appSecret)),
                    null, null, appKey, appSecret);
            Map<String, Object> json = JsonUtils.toMap(raw.body());
            if (!raw.is2xx() || !isZero(json.get("errcode"))) {
                throw vendorFailure("钉钉换取 access_token", raw, json, "errcode", "errmsg", appKey, appSecret);
            }
            String token = text(json.get("access_token"));
            if (token == null) {
                throw configFailure("钉钉未返回 access_token，请核对 appKey / appSecret 是否正确");
            }
            tokenCache.put(cacheKey, token, longOf(json.get("expires_in"), 7200L));
            return token;
        }

        private String markdown(PushMessage message) {
            StringBuilder sb = new StringBuilder("#### ").append(titleOf(message)).append('\n');
            sb.append(bodyOf(message)).append("\n\n");
            for (String line : contextLines(message)) {
                sb.append("- ").append(line).append('\n');
            }
            return truncateUtf8(sb.toString(), 4000);
        }
    }

    // ============================== 飞书 / Lark ==============================

    /**
     * 飞书消息（{@code im/v1/messages}）。
     *
     * <p>投递 {@code interactive} 卡片，按钮的 {@code url} 即本平台的批准页。
     * 飞书要求 {@code content} 是<b>卡片 JSON 的字符串形态</b>而不是嵌套对象，
     * 写成对象会得到 {@code code=230002} 一类的参数错误。
     * 鉴权走 {@code Authorization: Bearer <tenant_access_token>}，令牌不出现在 URL 上。</p>
     */
    @Component
    @RequiredArgsConstructor
    public static class FeishuPushSender implements PushSender {

        static final String DEFAULT_BASE_URL = "https://open.feishu.cn/open-apis";
        private static final String TOKEN_PATH = "/auth/v3/tenant_access_token/internal";
        private static final String SEND_PATH = "/im/v1/messages";
        private static final String DEFAULT_RECEIVE_ID_TYPE = "open_id";
        private static final Set<String> RECEIVE_ID_TYPES =
                Set.of("open_id", "user_id", "union_id", "email", "chat_id");

        private final Transport transport;
        private final ImPushTokenCache tokenCache;

        @Override
        public Set<String> providers() {
            return Set.of("FEISHU");
        }

        @Override
        public int order() {
            return 100;
        }

        @Override
        public boolean send(PushMessage message) {
            Map<String, Object> config = config(message);
            String appId = text(config.get("appId"), config.get("app_id"));
            String appSecret = text(config.get("appSecret"), config.get("app_secret"), config.get("secret"));
            requireCredentials("飞书", "appId", appId, "appSecret", appSecret);
            String baseUrl = baseUrl(config, DEFAULT_BASE_URL);
            String receiveIdType = receiveIdType(config);
            String receiveId = recipient(message, "飞书 " + receiveIdType);
            String actionUrl = requireActionUrl(message, "飞书");

            String token = accessToken(message, baseUrl, appId, appSecret);

            Map<String, Object> body = new LinkedHashMap<>();
            body.put("receive_id", receiveId);
            body.put("msg_type", "interactive");
            body.put("content", JsonUtils.toJson(card(message, actionUrl)));

            RawResponse raw = exchange(transport, "飞书消息", "POST",
                    baseUrl + SEND_PATH + "?" + query(Map.of("receive_id_type", receiveIdType)),
                    Map.of("Authorization", "Bearer " + token), JsonUtils.toJson(body), token, appId, appSecret);
            return requireVendorOk("飞书消息", raw, "code", "msg", token, appId, appSecret);
        }

        private String receiveIdType(Map<String, Object> config) {
            String configured = text(config.get("receiveIdType"), config.get("receive_id_type"));
            if (configured == null) {
                return DEFAULT_RECEIVE_ID_TYPE;
            }
            String normalized = configured.toLowerCase(Locale.ROOT);
            if (!RECEIVE_ID_TYPES.contains(normalized)) {
                throw configFailure("飞书 receiveIdType 只允许 " + RECEIVE_ID_TYPES + "，当前为 " + configured);
            }
            return normalized;
        }

        private String accessToken(PushMessage message, String baseUrl, String appId, String appSecret) {
            String cacheKey = ImPushTokenCache.key("FEISHU", message.getTenantId(), appId, appSecret);
            String cached = tokenCache.get(cacheKey);
            if (cached != null) {
                return cached;
            }
            RawResponse raw = exchange(transport, "飞书换取 tenant_access_token", "POST", baseUrl + TOKEN_PATH,
                    null, JsonUtils.toJson(Map.of("app_id", appId, "app_secret", appSecret)), appId, appSecret);
            Map<String, Object> json = JsonUtils.toMap(raw.body());
            if (!raw.is2xx() || !isZero(json.get("code"))) {
                throw vendorFailure("飞书换取 tenant_access_token", raw, json, "code", "msg", appId, appSecret);
            }
            String token = text(json.get("tenant_access_token"), json.get("app_access_token"));
            if (token == null) {
                throw configFailure("飞书未返回 tenant_access_token，请核对 appId / appSecret 是否正确");
            }
            tokenCache.put(cacheKey, token, longOf(json.get("expire"), 7200L));
            return token;
        }

        private Map<String, Object> card(PushMessage message, String actionUrl) {
            Map<String, Object> header = Map.of("title",
                    Map.of("tag", "plain_text", "content", truncateUtf8(titleOf(message), 128)));
            StringBuilder text = new StringBuilder(bodyOf(message));
            for (String line : contextLines(message)) {
                text.append("\n\n").append(line);
            }
            Map<String, Object> div = Map.of("tag", "div",
                    "text", Map.of("tag", "lark_md", "content", truncateUtf8(text.toString(), 2000)));
            Map<String, Object> button = Map.of("tag", "button",
                    "text", Map.of("tag", "plain_text", "content", "打开确认页"),
                    "type", "default",
                    "url", actionUrl);
            Map<String, Object> action = Map.of("tag", "action", "actions", List.of(button));
            Map<String, Object> card = new LinkedHashMap<>();
            card.put("config", Map.of("wide_screen_mode", true));
            card.put("header", header);
            card.put("elements", List.of(div, action));
            return card;
        }
    }

    // ============================== 企业微信 ==============================

    /**
     * 企业微信应用消息（{@code message/send}）。
     *
     * <p>投递 {@code textcard}：{@code url} 即本平台的批准页，{@code btntxt} 最多四个汉字。
     * {@code description} 只接受 {@code <div>}/{@code <br/>} 等极少量标签且有 512 字节上限，
     * 因此按 UTF-8 字节截断，不在多字节字符中间切断。</p>
     */
    @Component
    @RequiredArgsConstructor
    public static class WeComPushSender implements PushSender {

        static final String DEFAULT_BASE_URL = "https://qyapi.weixin.qq.com/cgi-bin";
        private static final String TOKEN_PATH = "/gettoken";
        private static final String SEND_PATH = "/message/send";
        private static final int DESCRIPTION_MAX_BYTES = 480;

        private final Transport transport;
        private final ImPushTokenCache tokenCache;

        @Override
        public Set<String> providers() {
            return Set.of("WECOM");
        }

        @Override
        public int order() {
            return 100;
        }

        @Override
        public boolean send(PushMessage message) {
            Map<String, Object> config = config(message);
            String corpId = text(config.get("corpId"), config.get("corp_id"), config.get("corpid"));
            String corpSecret = text(config.get("corpSecret"), config.get("corp_secret"), config.get("corpsecret"));
            requireCredentials("企业微信", "corpId", corpId, "corpSecret", corpSecret);
            long agentId = requireAgentId("企业微信", config, "agentId");
            String baseUrl = baseUrl(config, DEFAULT_BASE_URL);
            String userid = recipient(message, "企业微信 userid");
            String actionUrl = requireActionUrl(message, "企业微信");

            String token = accessToken(message, baseUrl, corpId, corpSecret);

            Map<String, Object> card = new LinkedHashMap<>();
            card.put("title", truncateUtf8(titleOf(message), 120));
            card.put("description", description(message));
            card.put("url", actionUrl);
            card.put("btntxt", "确认登录");
            Map<String, Object> body = new LinkedHashMap<>();
            body.put("touser", userid);
            body.put("msgtype", "textcard");
            body.put("agentid", agentId);
            body.put("textcard", card);

            RawResponse raw = exchange(transport, "企业微信应用消息", "POST",
                    baseUrl + SEND_PATH + "?" + query(Map.of("access_token", token)),
                    null, JsonUtils.toJson(body), token, corpId, corpSecret);
            return requireVendorOk("企业微信应用消息", raw, "errcode", "errmsg", token, corpId, corpSecret);
        }

        private String accessToken(PushMessage message, String baseUrl, String corpId, String corpSecret) {
            String cacheKey = ImPushTokenCache.key("WECOM", message.getTenantId(), corpId, corpSecret);
            String cached = tokenCache.get(cacheKey);
            if (cached != null) {
                return cached;
            }
            RawResponse raw = exchange(transport, "企业微信换取 access_token", "GET",
                    baseUrl + TOKEN_PATH + "?" + query(Map.of("corpid", corpId, "corpsecret", corpSecret)),
                    null, null, corpId, corpSecret);
            Map<String, Object> json = JsonUtils.toMap(raw.body());
            if (!raw.is2xx() || !isZero(json.get("errcode"))) {
                throw vendorFailure("企业微信换取 access_token", raw, json, "errcode", "errmsg",
                        corpId, corpSecret);
            }
            String token = text(json.get("access_token"));
            if (token == null) {
                throw configFailure("企业微信未返回 access_token，请核对 corpId / corpSecret 是否正确");
            }
            tokenCache.put(cacheKey, token, longOf(json.get("expires_in"), 7200L));
            return token;
        }

        private String description(PushMessage message) {
            StringBuilder sb = new StringBuilder(bodyOf(message));
            for (String line : contextLines(message)) {
                sb.append("<br/>").append(line);
            }
            return truncateUtf8(sb.toString(), DESCRIPTION_MAX_BYTES);
        }
    }

    // ============================== 凭据回显掩码 ==============================

    /**
     * 把 {@code channel_config} 里的凭据值脱敏后再回显。
     *
     * <p>{@code GET /api/v1/mfa/push/devices} 会把整行设备记录返回浏览器，而 {@code channel_config}
     * 中含 appSecret / corpSecret。原样回显等于把企业应用的明文密钥交给每一个能打开个人
     * 安全页的用户，包括不应看到它的普通用户。路由参数（agentId、receiveIdType）不脱敏，
     * 供排障使用。</p>
     */
    public static String redactedChannelConfig(String channelConfig) {
        String raw = text(channelConfig);
        if (raw == null) {
            return channelConfig;
        }
        Map<String, Object> config = JsonUtils.toMap(raw);
        if (config.isEmpty()) {
            return channelConfig;
        }
        Map<String, Object> redacted = new LinkedHashMap<>(config.size());
        config.forEach((key, value) -> redacted.put(key,
                value != null && SECRET_CONFIG_KEYS.contains(key.trim().toLowerCase(Locale.ROOT).replace("-", ""))
                        ? MASK : value));
        return JsonUtils.toJson(redacted);
    }

    // ============================== 公共工具方法 ==============================

    /** 空白视为未配置，避免把空串当成有效值发给厂商；给多个键名时按顺序取第一个非空。 */
    private static String text(Object... values) {
        for (Object value : values) {
            if (value == null) {
                continue;
            }
            String trimmed = String.valueOf(value).trim();
            if (!trimmed.isEmpty()) {
                return trimmed;
            }
        }
        return null;
    }

    private static Map<String, Object> config(PushMessage message) {
        return JsonUtils.toMap(message.getChannelConfig());
    }

    private static String baseUrl(Map<String, Object> config, String fallback) {
        String configured = text(config.get("baseUrl"), config.get("base_url"), config.get("apiUrl"));
        if (configured == null) {
            return fallback;
        }
        String scheme = configured.toLowerCase(Locale.ROOT);
        if (!scheme.startsWith("http://") && !scheme.startsWith("https://")) {
            throw configFailure("推送通道的 baseUrl 必须是 http(s) 地址，当前为 " + configured);
        }
        String trimmed = configured;
        while (trimmed.endsWith("/")) {
            trimmed = trimmed.substring(0, trimmed.length() - 1);
        }
        return trimmed;
    }

    /** 凭据缺失必须指明缺失的键名：含义不明的 HTTP 401 会使运维转向排查厂商侧，而不是补全配置。 */
    private static void requireCredentials(String vendor, String idName, String id,
                                           String secretName, String secret) {
        if (id != null && secret != null) {
            return;
        }
        List<String> missing = new ArrayList<>(2);
        if (id == null) {
            missing.add(idName);
        }
        if (secret == null) {
            missing.add(secretName);
        }
        throw configFailure(vendor + "推送未配置 " + String.join("、", missing)
                + "，请在推送设备的通道配置（channelConfig）里补齐后再试");
    }

    private static String titleOf(PushMessage message) {
        String title = text(message.getTitle());
        return title == null ? "NexusIAM 登录确认" : title;
    }

    private static String bodyOf(PushMessage message) {
        String body = text(message.getBody());
        return body == null ? "" : body;
    }

    private static long requireAgentId(String vendor, Map<String, Object> config, String label) {
        String raw = text(config.get(label), config.get("agent_id"), config.get("agentid"));
        if (raw == null) {
            throw configFailure(vendor + "推送未配置 " + label + "（应用的 AgentId），"
                    + "没有它厂商不知道该由哪个应用发消息");
        }
        try {
            return Long.parseLong(raw);
        } catch (NumberFormatException e) {
            throw configFailure(vendor + "推送的 " + label + " 必须是数字，当前为 " + raw);
        }
    }

    /** IM 通道的「推送令牌」就是收件人在该厂商里的 userid，由 PushAuthService 解密后交进来。 */
    private static String recipient(PushMessage message, String label) {
        String userid = text(message.getPushToken());
        if (userid == null) {
            throw configFailure("该推送设备没有绑定接收人（" + label + "），无法投递");
        }
        return userid;
    }

    private static String requireActionUrl(PushMessage message, String vendor) {
        String actionUrl = text(message.getActionUrl());
        if (actionUrl == null) {
            // 卡片无可点击动作时，用户收到消息也无法批准，该「下发成功」不成立
            throw configFailure(vendor + "推送缺少 actionUrl，无法生成可点击的确认卡片");
        }
        return actionUrl;
    }

    /**
     * 走 {@link Transport} 出网一次。
     *
     * <p>连接失败、DNS 无响应、TLS 握手失败均以 {@code RestClientException} 抛出，
     * 异常消息里带着完整 URL——钉钉与企业微信把 access_token 放在 query 上，
     * 不脱敏即等于把令牌写进日志并返回登录页的错误文本。</p>
     */
    private static RawResponse exchange(Transport transport, String action, String method, String url,
                                        Map<String, String> headers, String payload, String... secrets) {
        try {
            return transport.exchange(method, url, headers,
                    payload == null ? null : MediaType.APPLICATION_JSON_VALUE, payload);
        } catch (RuntimeException e) {
            String detail = scrub(e.getMessage() == null ? e.getClass().getSimpleName() : e.getMessage(), secrets);
            log.warn("[push] {} 出网失败: {}", action, detail);
            throw new BizException(ErrorCode.OTP_SEND_FAILED, action + " 出网失败：" + detail);
        }
    }

    private static boolean isZero(Object code) {
        if (code == null) {
            return false;
        }
        if (code instanceof Number number) {
            return number.longValue() == 0L;
        }
        return "0".equals(text(code));
    }

    private static long longOf(Object value, long fallback) {
        if (value instanceof Number number) {
            return number.longValue();
        }
        String raw = text(value);
        if (raw == null) {
            return fallback;
        }
        try {
            return Long.parseLong(raw);
        } catch (NumberFormatException e) {
            return fallback;
        }
    }

    /**
     * 成败判定：HTTP 2xx 是必要条件，业务码为 0 才是充分条件。
     *
     * <p>钉钉/企业微信在鉴权失败、userid 不存在、应用未授权时都返回 <b>HTTP 200 + errcode!=0</b>，
     * 只看状态码会把未实际下发的消息判为成功。</p>
     */
    private static boolean requireVendorOk(String action, RawResponse raw, String codeField, String messageField,
                                           String... secrets) {
        Map<String, Object> json = JsonUtils.toMap(raw.body());
        if (raw.is2xx() && isZero(json.get(codeField))) {
            return true;
        }
        throw vendorFailure(action, raw, json, codeField, messageField, secrets);
    }

    private static BizException vendorFailure(String action, RawResponse raw, Map<String, Object> json,
                                              String codeField, String messageField, String... secrets) {
        Object code = json.get(codeField);
        Object vendorMessage = json.get(messageField);
        String detail = code == null
                ? "HTTP " + raw.status() + ": " + scrub(raw.body(), secrets)
                : codeField + "=" + code + ", " + messageField + "=" + scrub(text(vendorMessage), secrets);
        log.warn("[push] {} 失败: {}", action, detail);
        return new BizException(ErrorCode.OTP_SEND_FAILED, action + " 失败（" + detail + "）");
    }

    private static BizException configFailure(String reason) {
        log.warn("[push] {}", reason);
        return new BizException(ErrorCode.OTP_SEND_FAILED, reason);
    }

    /**
     * 移除对外文本里的凭据。这些文本会进日志、进 {@code BizException} 消息、最终回到登录页，
     * 不脱敏即等于把 access_token 与 appSecret 暴露给前端。
     */
    private static String scrub(String raw, String... secrets) {
        String value = text(raw);
        if (value == null) {
            return "无响应体";
        }
        String masked = CREDENTIAL_IN_URL.matcher(value).replaceAll("$1=" + MASK);
        for (String secret : secrets) {
            if (secret != null && secret.length() >= 6) {
                masked = masked.replace(secret, MASK);
            }
        }
        return masked.length() > 800 ? masked.substring(0, 800) : masked;
    }

    /** 卡片正文中的登录上下文：用户依据这几行判断本次推送是否由自己发起。 */
    private static List<String> contextLines(PushMessage message) {
        Map<String, Object> context = JsonUtils.toMap(message.getContext());
        List<String> lines = new ArrayList<>();
        if (message.getNumberMatching() != null) {
            lines.add("请核对数字：" + message.getNumberMatching());
        }
        addLine(lines, "应用", context.get("appName"));
        addLine(lines, "IP", context.get("ip"));
        addLine(lines, "位置", context.get("geoLocation"));
        addLine(lines, "浏览器", context.get("browser"));
        addLine(lines, "设备", context.get("deviceName"));
        addLine(lines, "发起时间", readable(context.get("requestedAt")));
        if (message.getExpireAt() != null) {
            lines.add("有效期至 " + READABLE_TIME.format(message.getExpireAt()));
        }
        return lines;
    }

    private static void addLine(List<String> lines, String label, Object value) {
        String raw = text(value);
        if (raw != null) {
            lines.add(label + "：" + raw);
        }
    }

    private static String readable(Object isoDateTime) {
        String raw = text(isoDateTime);
        if (raw == null) {
            return null;
        }
        try {
            return READABLE_TIME.format(LocalDateTime.parse(raw));
        } catch (DateTimeParseException e) {
            return raw;
        }
    }

    /** 按 UTF-8 字节截断，不在多字节字符中间切断。 */
    private static String truncateUtf8(String value, int maxBytes) {
        String raw = text(value);
        if (raw == null || raw.getBytes(StandardCharsets.UTF_8).length <= maxBytes) {
            return raw;
        }
        int end = 0;
        int used = 0;
        while (end < raw.length()) {
            int codePoint = raw.codePointAt(end);
            int chars = Character.charCount(codePoint);
            int size = new String(Character.toChars(codePoint)).getBytes(StandardCharsets.UTF_8).length;
            if (used + size > maxBytes) {
                break;
            }
            used += size;
            end += chars;
        }
        return raw.substring(0, end);
    }

    private static String query(Map<String, String> params) {
        StringBuilder sb = new StringBuilder(96);
        params.forEach((name, value) -> {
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
}
