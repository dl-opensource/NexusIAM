package com.nexusiam.sso.federation.provider;

import com.nexusiam.common.util.CodecUtils;
import com.nexusiam.common.util.JsonUtils;
import com.nexusiam.sso.federation.vo.ProviderCatalogVO;
import com.nexusiam.sso.federation.vo.ProviderFieldSpec;
import com.nexusiam.sso.federation.vo.UpstreamTestResultVO;
import lombok.extern.slf4j.Slf4j;

import java.time.LocalDateTime;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;

/**
 * 各家上游适配器的公共骨架：出站 HTTP、响应错误语义、claim 归一化、PKCE、自检结果构造。
 *
 * <p>刻意不把授权码流程做成模板方法：微信/钉钉/飞书/企业微信的换 token 步骤在结构上
 * 各不相同（飞书要先取 app_access_token，企业微信要先取 corp token 再换 userid），
 * 统一抽象会产生大量钩子与 boolean 开关，降低可读性。此处只沉淀真正共用的部分。</p>
 */
@Slf4j
public abstract class AbstractProviderAdapter implements ProviderAdapter {

    /** 上游原始错误写进审计/错误页时的最大长度。 */
    protected static final int UPSTREAM_MESSAGE_MAX = 500;

    protected final FederationHttpClient http;

    protected AbstractProviderAdapter(FederationHttpClient http) {
        this.http = http;
    }

    // ---------------------------------------------------------------- 自检结果

    protected UpstreamTestResultVO ok(long startedAt, String endpoint, String message,
                                      Map<String, Object> detail, List<UpstreamTestResultVO.Step> steps) {
        return UpstreamTestResultVO.builder()
                .success(true)
                .latencyMs(System.currentTimeMillis() - startedAt)
                .endpoint(endpoint)
                .message(message)
                .detail(detail)
                .steps(steps == null ? List.of() : steps)
                .checkedAt(LocalDateTime.now())
                .build();
    }

    protected UpstreamTestResultVO failed(long startedAt, String endpoint, String message,
                                          Integer upstreamStatus, String upstreamMessage,
                                          List<UpstreamTestResultVO.Step> steps) {
        return UpstreamTestResultVO.builder()
                .success(false)
                .latencyMs(System.currentTimeMillis() - startedAt)
                .endpoint(endpoint)
                .message(message)
                .upstreamStatus(upstreamStatus)
                .upstreamMessage(truncate(upstreamMessage))
                .steps(steps == null ? List.of() : steps)
                .checkedAt(LocalDateTime.now())
                .build();
    }

    protected UpstreamTestResultVO.Step step(String name, boolean success, long latencyMs, String endpoint,
                                             Integer status, String message) {
        return UpstreamTestResultVO.Step.builder()
                .name(name).success(success).latencyMs(latencyMs)
                .endpoint(endpoint).status(status).message(truncate(message))
                .build();
    }

    /**
     * 把 {@link ProviderException} 转成结构化的自检失败结果，而不是让管理端接口返回 500。
     *
     * <p>{@code steps} 必须携带：自检逐步推进，抛异常时已完成的步骤是管理员
     * 唯一可见的线索（发现文档已取到、但 JWKS 验签不通过）。此处若写成 {@code List.of()}，
     * 控制台的步骤表在失败时会是空白，表现为「自检尚未开始即失败」，
     * 而真正失败的那一步连同上游原文一起丢失。</p>
     */
    protected UpstreamTestResultVO failed(long startedAt, ProviderException e,
                                          List<UpstreamTestResultVO.Step> steps) {
        return failed(startedAt, e.getEndpoint(), e.getMessage(), e.getUpstreamStatus(),
                e.upstreamDetail(), steps);
    }

    // ---------------------------------------------------------------- 表单字段

    protected ProviderFieldSpec text(String name, String label, boolean required, String placeholder, String help) {
        return ProviderFieldSpec.builder()
                .name(name).label(label).widget("text").required(required)
                .placeholder(placeholder).help(help).build();
    }

    protected ProviderFieldSpec secret(String name, String label, boolean required,
                                       String placeholder, String help) {
        return ProviderFieldSpec.builder()
                .name(name).label(label).widget("password").required(required).secret(true)
                .placeholder(placeholder).help(help).build();
    }

    protected ProviderFieldSpec textarea(String name, String label, boolean required,
                                         String placeholder, String help) {
        return ProviderFieldSpec.builder()
                .name(name).label(label).widget("textarea").required(required)
                .placeholder(placeholder).help(help).build();
    }

    protected ProviderFieldSpec select(String name, String label, boolean required,
                                       List<String> options, String defaultValue, String help) {
        return ProviderFieldSpec.builder()
                .name(name).label(label).widget("select").required(required)
                .options(options).defaultValue(defaultValue).help(help).build();
    }

    /** 所有类型都通用的登录页展示/回调说明字段。 */
    protected List<ProviderFieldSpec> commonTailFields() {
        return List.of(
                ProviderFieldSpec.builder()
                        .name("scope").label("授权范围 scope").widget("text").required(false)
                        .placeholder(defaultScope()).defaultValue(defaultScope())
                        .help("留空则使用默认值 " + defaultScope()).build());
    }

    /** 该类型的默认 scope，用于表单占位与授权请求。 */
    protected String defaultScope() {
        return "openid profile email";
    }

    protected ProviderCatalogVO.ProviderCatalogVOBuilder catalogBuilder(String label, String group,
                                                                       String description) {
        return ProviderCatalogVO.builder()
                .type(type())
                .label(label)
                .group(group)
                .description(description)
                .available(true)
                .defaultScope(defaultScope())
                .supportsPkce(false)
                .redirectUriTemplate("/sso/upstream/{code}/callback")
                .defaultButtonText(label);
    }

    // ---------------------------------------------------------------- 错误语义

    /** 标准 OAuth2 错误：响应体里有 {@code error} 即失败。 */
    protected void assertStandardOAuth2Ok(Map<String, Object> body, FederationHttpResponse response) {
        String error = FederationHttpResponse.pick(body, "error");
        if (error != null) {
            String description = FederationHttpResponse.pick(body, "error_description", "errorDescription");
            throw new ProviderException("上游拒绝授权: " + error
                            + (description == null ? "" : " - " + description),
                    response.status(), error + (description == null ? "" : ": " + description),
                    response.endpoint());
        }
        if (!response.is2xx()) {
            throw new ProviderException("上游返回 HTTP " + response.status() + ": " + response.snippet(),
                    response.status(), response.snippet(), response.endpoint());
        }
    }

    /**
     * 国内厂商错误语义：HTTP 200 + body 里的业务错误码。
     *
     * <p>微信/企业微信用 {@code errcode}/{@code errmsg}，钉钉用 {@code code}/{@code message}，
     * 飞书用 {@code code}/{@code msg}。只看 HTTP 状态码会把这些失败当成成功，
     * 然后把 {@code null} 的 openid 当成合法用户标识写进库里。</p>
     */
    protected void assertVendorOk(Map<String, Object> body, FederationHttpResponse response, String vendor) {
        if (!response.is2xx()) {
            throw new ProviderException(vendor + " 返回 HTTP " + response.status() + ": " + response.snippet(),
                    response.status(), response.snippet(), response.endpoint());
        }
        Integer errcode = intOrNull(FederationHttpResponse.pick(body, "errcode", "code", "ErrCode"));
        String errmsg = FederationHttpResponse.pick(body, "errmsg", "msg", "message", "ErrMsg", "error_description");
        if (errcode != null && errcode != 0) {
            throw new ProviderException(vendor + " 返回业务错误 " + errcode
                            + (errmsg == null ? "" : ": " + errmsg),
                    response.status(), errcode + (errmsg == null ? "" : " " + errmsg), response.endpoint());
        }
        String error = FederationHttpResponse.pick(body, "error");
        if (error != null) {
            throw new ProviderException(vendor + " 返回错误: " + error
                            + (errmsg == null ? "" : " - " + errmsg),
                    response.status(), error + (errmsg == null ? "" : ": " + errmsg), response.endpoint());
        }
    }

    protected Integer intOrNull(String value) {
        if (value == null) {
            return null;
        }
        try {
            return (int) Double.parseDouble(value.trim());
        } catch (NumberFormatException e) {
            return null;
        }
    }

    /** 探测结论：客户端凭据已通过认证（上游的抱怨落在授权码上）。 */
    protected static final int PROBE_CREDENTIALS_OK = 1;
    /** 探测结论：client_id/client_secret 无效。 */
    protected static final int PROBE_CREDENTIALS_BAD = -1;
    /** 探测结论：无法判定。绝不据此报 success。 */
    protected static final int PROBE_INCONCLUSIVE = 0;

    /**
     * 用一个必然无效的授权码探测凭据时的结论判定。
     *
     * <p>QQ / 微博都不支持 {@code client_credentials}，因此没有干净的凭据校验接口。
     * 因此发一个无效 code：上游若抱怨 code，说明凭据已经过了认证；
     * 若抱怨 secret/appkey，说明凭据错；其它情况一律判为「无法判定」，
     * 把上游原文交给管理员，不返回 success。</p>
     */
    protected int classifyProbe(String error, String description) {
        String text = ((error == null ? "" : error) + " " + (description == null ? "" : description))
                .toLowerCase(Locale.ROOT);
        if (text.contains("secret") || text.contains("appkey") || text.contains("app_key")
                || text.contains("client_id") || text.contains("clientid") || text.contains("unauthorized")
                || text.contains("incorrect_client")) {
            return PROBE_CREDENTIALS_BAD;
        }
        if (text.contains("code") || text.contains("authorization") || text.contains("redirect_uri")) {
            return PROBE_CREDENTIALS_OK;
        }
        return PROBE_INCONCLUSIVE;
    }

    protected String truncate(String text) {
        if (text == null) {
            return null;
        }
        String normalized = text.replaceAll("\\s+", " ").trim();
        return normalized.length() <= UPSTREAM_MESSAGE_MAX
                ? normalized : normalized.substring(0, UPSTREAM_MESSAGE_MAX) + "...";
    }

    // ---------------------------------------------------------------- claim 归一化

    /**
     * 各家 claim 命名差异极大，这里做一次通用归一化；
     * 租户在 {@code attribute_mapping} 里显式配置的映射优先级更高，会覆盖这里的结果。
     */
    protected ProviderUserInfo mapGenericUser(Map<String, Object> claims) {
        if (claims == null) {
            claims = Map.of();
        }
        String email = first(claims, "email", "mail", "upn", "userPrincipalName", "emailAddress");
        boolean emailVerified = boolClaim(claims, "email_verified", "emailVerified", "verified",
                "isEmailVerified", "email_confirmed");
        if (email != null && email.contains("@") && email.toLowerCase(Locale.ROOT).endsWith("@upn.invalid")) {
            email = null;
        }
        return ProviderUserInfo.builder()
                .externalId(first(claims, "sub", "id", "openid", "openId", "unionid", "unionId",
                        "user_id", "userId", "uid", "userid", "UserID"))
                .unionId(first(claims, "unionid", "unionId", "UnionId"))
                .username(first(claims, "preferred_username", "login", "username", "userName",
                        "nickname", "nickName", "upn", "userid", "userId", "account"))
                .email(email)
                .emailVerified(emailVerified && email != null)
                .phone(first(claims, "phone_number", "phoneNumber", "mobile", "phone",
                        "telephone_number", "telephoneNumber", "cellphone"))
                .displayName(first(claims, "name", "displayName", "display_name", "nickname",
                        "nickName", "realName", "realname", "fullname", "fullName"))
                .avatar(first(claims, "picture", "avatar", "avatar_url", "avatarUrl",
                        "headimgurl", "headImgUrl", "avatarLarge", "figureurl_qq_2"))
                .rawClaims(new LinkedHashMap<>(claims))
                .build();
    }

    protected String first(Map<String, Object> claims, String... keys) {
        return FederationHttpResponse.pick(claims, keys);
    }

    protected boolean boolClaim(Map<String, Object> claims, String... keys) {
        for (String key : keys) {
            Object value = claims.get(key);
            if (value == null) {
                continue;
            }
            if (value instanceof Boolean bool) {
                return bool;
            }
            if (value instanceof Number number) {
                return number.intValue() != 0;
            }
            String text = String.valueOf(value).trim().toLowerCase(Locale.ROOT);
            if ("true".equals(text) || "1".equals(text) || "yes".equals(text)) {
                return true;
            }
            if ("false".equals(text) || "0".equals(text) || "no".equals(text)) {
                return false;
            }
        }
        return false;
    }

    /** 按 {@code a.b.c} 点路径从嵌套 claim 里取值。 */
    public static Object resolvePath(Map<String, Object> claims, String path) {
        if (claims == null || path == null || path.isBlank()) {
            return null;
        }
        Object current = claims;
        for (String segment : path.trim().split("\\.")) {
            if (current instanceof Map<?, ?> map) {
                current = map.get(segment);
            } else if (current instanceof List<?> list) {
                try {
                    int index = Integer.parseInt(segment);
                    current = index >= 0 && index < list.size() ? list.get(index) : null;
                } catch (NumberFormatException e) {
                    return null;
                }
            } else {
                return null;
            }
            if (current == null) {
                return null;
            }
        }
        return current;
    }

    // ---------------------------------------------------------------- PKCE

    protected String pkceVerifier() {
        return CodecUtils.base64UrlEncode(CodecUtils.randomBytes(32));
    }

    protected String pkceChallenge(String verifier) {
        return CodecUtils.base64UrlEncode(
                CodecUtils.sha256(verifier.getBytes(java.nio.charset.StandardCharsets.US_ASCII)));
    }

    // ---------------------------------------------------------------- 其它

    protected Map<String, String> jsonAcceptHeaders() {
        Map<String, String> headers = FederationHttpClient.userAgentHeader(null);
        headers.put("Accept", "application/json");
        return headers;
    }

    protected Map<String, String> basicAuth(String username, String password) {
        Map<String, String> headers = FederationHttpClient.userAgentHeader(null);
        headers.put("Accept", "application/json");
        headers.put("Authorization", "Basic " + CodecUtils.base64Encode(
                (username + ":" + password).getBytes(java.nio.charset.StandardCharsets.UTF_8)));
        return headers;
    }

    protected Map<String, String> bearer(String token) {
        Map<String, String> headers = FederationHttpClient.userAgentHeader(null);
        headers.put("Accept", "application/json");
        headers.put("Authorization", "Bearer " + token);
        return headers;
    }

    /** 把嵌套的 Map/List 值拍平成 JSON 字符串，便于写进 {@code raw_profile}。 */
    protected String toJson(Object value) {
        return value == null ? null : JsonUtils.toJson(value);
    }

    /** 上游端点是否为内置厂商固定域名（免 SSRF 校验，但仍受 HTTPS/超时约束）。 */
    protected boolean builtInEndpoints() {
        return true;
    }
}
