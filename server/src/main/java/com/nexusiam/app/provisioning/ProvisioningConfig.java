package com.nexusiam.app.provisioning;

import com.nexusiam.common.util.JsonUtils;

import java.util.Locale;
import java.util.Map;
import java.util.Set;

/**
 * {@code nxi_app.provisioning_config} 的类型化视图。
 *
 * <p>这一列存的是「怎么把账号推给下游应用」，形状固定如下（示例即控制台里的 placeholder）：</p>
 * <pre>{@code
 * {
 *   "endpoint": "https://crm.example.com/scim/v2",
 *   "bearerToken": "…",
 *   "authHeaderName": "Authorization",
 *   "authScheme": "Bearer",
 *   "matchAttribute": "externalId",
 *   "deactivateOnSuspend": true,
 *   "deleteOnRemove": false,
 *   "timeoutMs": 10000
 * }
 * }</pre>
 *
 * <p>凭据只有 {@code bearerToken} 一个键，刻意不提供自由格式的 {@code headers} 映射：
 * 键名无法判定是否承载凭据（{@code Authorization} 不含 token/secret 片段），
 * 允许后 {@code SourceConfigSecrets} 的按键名脱敏会漏掉它，明文令牌直接回到浏览器。
 * 下游用 {@code X-Api-Key} 一类自定义头时改 {@code authHeaderName} 即可，
 * 令牌值始终留在已登记为敏感的 {@code bearerToken} 键里。</p>
 */
public record ProvisioningConfig(String endpoint,
                                String bearerToken,
                                String authHeaderName,
                                String authScheme,
                                String matchAttribute,
                                boolean deactivateOnSuspend,
                                boolean deleteOnRemove,
                                int timeoutMs) {

    public static final String ENDPOINT = "endpoint";
    public static final String BEARER_TOKEN = "bearerToken";
    public static final String AUTH_HEADER_NAME = "authHeaderName";
    public static final String AUTH_SCHEME = "authScheme";
    public static final String MATCH_ATTRIBUTE = "matchAttribute";
    public static final String DEACTIVATE_ON_SUSPEND = "deactivateOnSuspend";
    public static final String DELETE_ON_REMOVE = "deleteOnRemove";
    public static final String TIMEOUT_MS = "timeoutMs";

    public static final String DEFAULT_AUTH_HEADER = "Authorization";
    public static final String DEFAULT_AUTH_SCHEME = "Bearer";
    public static final String MATCH_ATTRIBUTE_EXTERNAL_ID = "externalId";
    public static final String MATCH_ATTRIBUTE_USER_NAME = "userName";
    public static final String MATCH_ATTRIBUTE_EMAIL = "email";
    public static final String DEFAULT_MATCH_ATTRIBUTE = MATCH_ATTRIBUTE_EXTERNAL_ID;
    public static final int DEFAULT_TIMEOUT_MS = 10_000;
    public static final int MAX_TIMEOUT_MS = 60_000;

    /** 下游查重时可用于定位既有账号的 SCIM 属性。 */
    public static final Set<String> MATCH_ATTRIBUTES = Set.of(
            MATCH_ATTRIBUTE_EXTERNAL_ID, MATCH_ATTRIBUTE_USER_NAME, MATCH_ATTRIBUTE_EMAIL);

    /** {@code null} 与缺键都落到默认值；endpoint 缺失时返回 {@code null}，由调用方决定是报错还是跳过。 */
    public static ProvisioningConfig parse(Map<String, Object> config) {
        String endpoint = text(config, ENDPOINT);
        if (endpoint == null) {
            return null;
        }
        String matchAttribute = text(config, MATCH_ATTRIBUTE);
        int timeout = integer(config, TIMEOUT_MS, DEFAULT_TIMEOUT_MS);
        return new ProvisioningConfig(
                endpoint,
                text(config, BEARER_TOKEN),
                orDefault(text(config, AUTH_HEADER_NAME), DEFAULT_AUTH_HEADER),
                resolveAuthScheme(config),
                normalizeMatchAttribute(matchAttribute),
                bool(config, DEACTIVATE_ON_SUSPEND, true),
                bool(config, DELETE_ON_REMOVE, false),
                Math.min(Math.max(timeout, 1_000), MAX_TIMEOUT_MS));
    }

    public static ProvisioningConfig parseJson(String json) {
        return parse(JsonUtils.toMap(json));
    }

    /**
     * 把配置里的 matchAttribute 收敛到白名单，缺省即 {@code externalId}。
     *
     * <p>{@code matchAttribute} 是可选键，而 {@link #MATCH_ATTRIBUTES} 由 {@code Set.of(...)} 建成，
     * 对 {@code contains(null)} <b>直接抛 NullPointerException</b>。因此必须先挡掉空值，
     * 否则未填 matchAttribute 的应用会在入队阶段失败，表现为账号同步已开启却无任何投递记录。</p>
     */
    private static String normalizeMatchAttribute(String matchAttribute) {
        if (matchAttribute == null || matchAttribute.isBlank()) {
            return DEFAULT_MATCH_ATTRIBUTE;
        }
        return MATCH_ATTRIBUTES.contains(matchAttribute) ? matchAttribute : DEFAULT_MATCH_ATTRIBUTE;
    }

    /**
     * 鉴权方案。
     *
     * <p>缺键 → {@code Bearer}；<b>显式写空串或空白 → 不加任何前缀</b>
     * （{@code Authorization: <令牌本身>}）。后者是部分下游的写法，
     * 若把空值一律回落到默认，这些下游只能配出始终 401 的结果且界面上看不出原因。</p>
     */
    private static String resolveAuthScheme(Map<String, Object> config) {
        String scheme = text(config, AUTH_SCHEME);
        if (scheme != null) {
            return scheme;
        }
        return config != null && config.containsKey(AUTH_SCHEME) ? "" : DEFAULT_AUTH_SCHEME;
    }

    /** 鉴权头的完整值；没配令牌时返回 {@code null}，调用方据此决定是否加这个头。 */
    public String authHeaderValue() {
        if (bearerToken == null || bearerToken.isBlank()) {
            return null;
        }
        String scheme = authScheme == null ? "" : authScheme.trim();
        return scheme.isEmpty() ? bearerToken : scheme + " " + bearerToken;
    }

    /** 下游 Users 集合地址：endpoint 允许填到 {@code /scim/v2} 或已经带 {@code /Users}。 */
    public String usersUrl() {
        String base = endpoint.endsWith("/") ? endpoint.substring(0, endpoint.length() - 1) : endpoint;
        return base.toLowerCase(Locale.ROOT).endsWith("/users") ? base : base + "/Users";
    }

    private static String text(Map<String, Object> config, String key) {
        Object value = config == null ? null : config.get(key);
        if (value == null) {
            return null;
        }
        String text = String.valueOf(value).trim();
        return text.isEmpty() ? null : text;
    }

    private static boolean bool(Map<String, Object> config, String key, boolean defaultValue) {
        Object value = config == null ? null : config.get(key);
        if (value instanceof Boolean flag) {
            return flag;
        }
        if (value instanceof String text && !text.isBlank()) {
            return Boolean.parseBoolean(text.trim());
        }
        return defaultValue;
    }

    private static int integer(Map<String, Object> config, String key, int defaultValue) {
        Object value = config == null ? null : config.get(key);
        if (value instanceof Number number) {
            return number.intValue();
        }
        if (value instanceof String text && !text.isBlank()) {
            try {
                return Integer.parseInt(text.trim());
            } catch (NumberFormatException ignored) {
                return defaultValue;
            }
        }
        return defaultValue;
    }

    private static String orDefault(String value, String defaultValue) {
        return value == null || value.isBlank() ? defaultValue : value;
    }
}
