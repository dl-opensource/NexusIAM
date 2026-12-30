package com.nexusiam.sso.federation.provider.impl;

import com.nimbusds.jwt.JWTClaimsSet;
import com.nexusiam.sso.federation.provider.AbstractProviderAdapter;
import com.nexusiam.sso.federation.provider.AuthorizePlan;
import com.nexusiam.sso.federation.provider.FederationCache;
import com.nexusiam.sso.federation.provider.FederationHttpClient;
import com.nexusiam.sso.federation.provider.FederationHttpResponse;
import com.nexusiam.sso.federation.provider.ProviderCallbackContext;
import com.nexusiam.sso.federation.provider.ProviderConfig;
import com.nexusiam.sso.federation.provider.ProviderException;
import com.nexusiam.sso.federation.provider.ProviderTokenResponse;
import com.nexusiam.sso.federation.provider.ProviderUserInfo;
import com.nexusiam.sso.federation.provider.UpstreamJwtVerifier;
import com.nexusiam.sso.federation.vo.ProviderCatalogVO;
import com.nexusiam.sso.federation.vo.ProviderFieldSpec;
import com.nexusiam.sso.federation.vo.UpstreamTestResultVO;
import lombok.extern.slf4j.Slf4j;
import org.springframework.stereotype.Component;

import java.time.Duration;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/**
 * 标准 OIDC 上游适配器：发现文档 → 授权码 → 令牌 → id_token 验签 → userinfo。
 *
 * <p>{@code GOOGLE}/{@code ENTRA} 继承本类并固定 issuer；{@code OAUTH2} 继承本类但关闭
 * id_token 强制校验（纯 OAuth2 上游不发 id_token）。</p>
 *
 * <p>发现文档带 1 小时 TTL 缓存：每次登录都去拉 {@code .well-known} 会让上游多一倍请求量，
 * 而上游抖动时整个登录链路跟着不可用。</p>
 */
@Slf4j
@Component
public class OidcProviderAdapter extends AbstractProviderAdapter {

    private static final Duration DISCOVERY_TTL = Duration.ofHours(1);
    private static final String DISCOVERY_SUFFIX = "/.well-known/openid-configuration";

    private final FederationCache cache;
    protected final UpstreamJwtVerifier jwtVerifier;

    public OidcProviderAdapter(FederationHttpClient http, FederationCache cache, UpstreamJwtVerifier jwtVerifier) {
        super(http);
        this.cache = cache;
        this.jwtVerifier = jwtVerifier;
    }

    @Override
    public String type() {
        return "OIDC";
    }

    @Override
    protected String defaultScope() {
        return "openid profile email";
    }

    /** 是否强制要求上游返回 id_token。纯 OAuth2 上游为 false。 */
    protected boolean requiresIdToken() {
        return true;
    }

    /** 默认 issuer；子类（GOOGLE）可固定，返回 null 表示必须由管理员配置。 */
    protected String defaultIssuer(ProviderConfig config) {
        return null;
    }

    // ---------------------------------------------------------------- 元数据

    /** OIDC 发现文档里实际用到的几个端点。 */
    protected record OidcMetadata(String issuer, String authorizationEndpoint, String tokenEndpoint,
                                  String userinfoEndpoint, String jwksUri) {
    }

    protected OidcMetadata metadata(ProviderConfig config) {
        String issuer = resolveIssuer(config);
        String authorizeUrl = config.str("authorizeUrl");
        String tokenUrl = config.str("tokenUrl");
        String userinfoUrl = config.str("userinfoUrl");
        String jwksUri = config.str("jwksUri");
        boolean complete = allPresent(authorizeUrl, tokenUrl) && (!requiresIdToken() || jwksUri != null);
        if (complete || issuer == null) {
            return new OidcMetadata(issuer, authorizeUrl, tokenUrl, userinfoUrl, jwksUri);
        }
        OidcMetadata discovered = discover(issuer);
        return new OidcMetadata(
                discovered.issuer() != null ? discovered.issuer() : issuer,
                authorizeUrl != null ? authorizeUrl : discovered.authorizationEndpoint(),
                tokenUrl != null ? tokenUrl : discovered.tokenEndpoint(),
                userinfoUrl != null ? userinfoUrl : discovered.userinfoEndpoint(),
                jwksUri != null ? jwksUri : discovered.jwksUri());
    }

    protected String resolveIssuer(ProviderConfig config) {
        String issuer = config.str("issuer");
        if (issuer == null) {
            issuer = defaultIssuer(config);
        }
        return issuer == null ? null : ProviderConfig.trimSlash(issuer);
    }

    protected OidcMetadata discover(String issuer) {
        String url = ProviderConfig.trimSlash(issuer) + DISCOVERY_SUFFIX;
        return cache.get("oidc:discovery:" + com.nexusiam.common.util.CodecUtils.sha256Hex(url),
                DISCOVERY_TTL, () -> {
                    FederationHttpResponse response = http.get(url, jsonAcceptHeaders(), builtInEndpoints());
                    if (!response.is2xx()) {
                        throw new ProviderException("拉取 OIDC 发现文档失败（" + url + "）",
                                response.status(), response.snippet(), response.endpoint());
                    }
                    Map<String, Object> body = response.json();
                    String authorizationEndpoint = FederationHttpResponse.pick(body, "authorization_endpoint");
                    String tokenEndpoint = FederationHttpResponse.pick(body, "token_endpoint");
                    if (authorizationEndpoint == null || tokenEndpoint == null) {
                        throw new ProviderException("OIDC 发现文档缺少 authorization_endpoint/token_endpoint: "
                                + response.snippet(), response.status(), response.snippet(), response.endpoint());
                    }
                    return new OidcMetadata(
                            FederationHttpResponse.pick(body, "issuer"),
                            authorizationEndpoint,
                            tokenEndpoint,
                            FederationHttpResponse.pick(body, "userinfo_endpoint"),
                            FederationHttpResponse.pick(body, "jwks_uri"));
                });
    }

    private boolean allPresent(String... values) {
        for (String value : values) {
            if (value == null || value.isBlank()) {
                return false;
            }
        }
        return true;
    }

    // ---------------------------------------------------------------- 授权

    @Override
    public AuthorizePlan planAuthorize(ProviderConfig config, String redirectUri, String state, String nonce) {
        OidcMetadata meta = metadata(config);
        if (meta.authorizationEndpoint() == null) {
            throw new ProviderException("未能确定上游授权端点：请检查 issuer 或直接配置 authorizeUrl");
        }
        Map<String, String> params = new LinkedHashMap<>();
        params.put("client_id", config.require("clientId"));
        params.put("response_type", "code");
        params.put("redirect_uri", redirectUri);
        params.put("scope", config.str("scope", defaultScope()));
        params.put("state", state);
        if (nonce != null && !nonce.isBlank()) {
            params.put("nonce", nonce);
        }
        String prompt = config.str("prompt");
        if (prompt != null) {
            params.put("prompt", prompt);
        }
        Map<String, String> extraState = new LinkedHashMap<>();
        if (config.bool("pkce", false)) {
            String verifier = pkceVerifier();
            params.put("code_challenge", pkceChallenge(verifier));
            params.put("code_challenge_method", "S256");
            extraState.put("codeVerifier", verifier);
        }
        extraAuthorizeParams(config).forEach(params::putIfAbsent);
        return AuthorizePlan.builder()
                .url(FederationHttpClient.withQuery(meta.authorizationEndpoint(), params))
                .extraState(extraState)
                .build();
    }

    @SuppressWarnings("unchecked")
    private Map<String, String> extraAuthorizeParams(ProviderConfig config) {
        Object raw = config.asMap().get("extraAuthorizeParams");
        Map<String, String> result = new LinkedHashMap<>();
        if (raw instanceof Map<?, ?> map) {
            map.forEach((key, value) -> {
                if (key != null && value != null && !String.valueOf(value).isBlank()) {
                    result.put(String.valueOf(key).trim(), String.valueOf(value).trim());
                }
            });
        } else if (raw instanceof String text && !text.isBlank()) {
            try {
                Map<String, Object> parsed = com.nexusiam.common.util.JsonUtils.toMap(text);
                if (parsed != null) {
                    parsed.forEach((key, value) -> {
                        if (value != null && !String.valueOf(value).isBlank()) {
                            result.put(key, String.valueOf(value).trim());
                        }
                    });
                }
            } catch (RuntimeException e) {
                throw new ProviderException("extraAuthorizeParams 不是合法的 JSON 对象: " + e.getMessage(), e);
            }
        }
        return result;
    }

    // ---------------------------------------------------------------- 回调

    @Override
    public ProviderUserInfo authenticate(ProviderConfig config, ProviderCallbackContext context) {
        OidcMetadata meta = metadata(config);
        ProviderTokenResponse token = exchangeCode(config, context, meta);
        Map<String, Object> claims = new LinkedHashMap<>();
        if (token.getIdToken() != null && !token.getIdToken().isBlank()) {
            claims.putAll(verifyIdToken(config, meta, token.getIdToken(), context.getNonce()));
        } else if (requiresIdToken()) {
            throw new ProviderException("上游令牌响应中没有 id_token，无法确认用户身份；"
                    + "若该上游确实只发 access_token，请把类型改为 OAUTH2");
        }
        String userinfoUrl = meta.userinfoEndpoint() != null ? meta.userinfoEndpoint()
                : config.str("userinfoUrl");
        if (userinfoUrl != null && !userinfoUrl.isBlank()) {
            Map<String, Object> userinfo = fetchUserinfo(userinfoUrl, token.getAccessToken());
            // id_token 是签过名的，同名 claim 以它为准
            userinfo.forEach(claims::putIfAbsent);
            if (claims.isEmpty()) {
                claims.putAll(userinfo);
            }
        }
        if (claims.isEmpty()) {
            throw new ProviderException("上游既没有返回 id_token 也没有可用的 userinfo 端点，无法取得用户身份");
        }
        token.getExtras().forEach(claims::putIfAbsent);
        ProviderUserInfo info = mapGenericUser(claims);
        if (info.getExternalId() == null || info.getExternalId().isBlank()) {
            throw new ProviderException("上游返回的用户信息中缺少 sub/id 等唯一标识，无法建立账号关联");
        }
        return info;
    }

    protected ProviderTokenResponse exchangeCode(ProviderConfig config, ProviderCallbackContext context,
                                                 OidcMetadata meta) {
        if (meta.tokenEndpoint() == null) {
            throw new ProviderException("未能确定上游令牌端点：请检查 issuer 或直接配置 tokenUrl");
        }
        String clientId = config.require("clientId");
        String clientSecret = config.str("clientSecret");
        Map<String, String> form = new LinkedHashMap<>();
        form.put("grant_type", "authorization_code");
        form.put("code", context.code());
        if (context.getRedirectUri() != null) {
            form.put("redirect_uri", context.getRedirectUri());
        }
        Map<String, String> headers;
        if ("client_secret_basic".equalsIgnoreCase(config.str("clientAuthMethod", "client_secret_post"))) {
            headers = basicAuth(clientId, clientSecret == null ? "" : clientSecret);
        } else {
            headers = jsonAcceptHeaders();
            form.put("client_id", clientId);
            if (clientSecret != null) {
                form.put("client_secret", clientSecret);
            }
        }
        if (context.getCodeVerifier() != null && !context.getCodeVerifier().isBlank()) {
            form.put("code_verifier", context.getCodeVerifier());
        }
        // 授权码是一次性凭证，重放第二次必然 invalid_grant，因此这里绝不重试
        FederationHttpResponse response = http.postForm(meta.tokenEndpoint(), form, headers,
                builtInEndpoints(), false);
        Map<String, Object> body = response.anyStructured();
        assertStandardOAuth2Ok(body, response);
        ProviderTokenResponse token = ProviderTokenResponse.from(body);
        if (token.getAccessToken() == null && token.getIdToken() == null) {
            throw new ProviderException("上游令牌响应中既无 access_token 也无 id_token: " + response.snippet(),
                    response.status(), response.snippet(), response.endpoint());
        }
        return token;
    }

    protected Map<String, Object> verifyIdToken(ProviderConfig config, OidcMetadata meta,
                                                String idToken, String expectedNonce) {
        String jwksUri = meta.jwksUri();
        if (jwksUri == null || jwksUri.isBlank()) {
            throw new ProviderException("上游未提供 jwks_uri，无法校验 id_token 签名");
        }
        String expectedIssuer = meta.issuer() != null ? meta.issuer() : resolveIssuer(config);
        JWTClaimsSet claims = jwtVerifier.verify(idToken, jwksUri, config.str("clientSecret"),
                expectedIssuer, config.require("clientId"), expectedNonce);
        return UpstreamJwtVerifier.toMap(claims);
    }

    protected Map<String, Object> fetchUserinfo(String userinfoUrl, String accessToken) {
        if (accessToken == null || accessToken.isBlank()) {
            throw new ProviderException("上游未返回 access_token，无法调用 userinfo 端点");
        }
        FederationHttpResponse response = http.get(userinfoUrl, bearer(accessToken), builtInEndpoints());
        if (!response.is2xx()) {
            throw new ProviderException("调用上游 userinfo 失败", response.status(), response.snippet(),
                    response.endpoint());
        }
        return response.json();
    }

    // ---------------------------------------------------------------- 自检

    @Override
    public UpstreamTestResultVO verify(ProviderConfig config) {
        long startedAt = System.currentTimeMillis();
        List<UpstreamTestResultVO.Step> steps = new ArrayList<>();
        String endpoint = null;
        try {
            OidcMetadata meta = metadata(config);
            String issuer = resolveIssuer(config);
            Map<String, Object> detail = new LinkedHashMap<>();
            if (issuer != null) {
                long discoveryStart = System.currentTimeMillis();
                endpoint = ProviderConfig.trimSlash(issuer) + DISCOVERY_SUFFIX;
                FederationHttpResponse discovery = http.get(endpoint, jsonAcceptHeaders(), builtInEndpoints());
                boolean discoveryOk = discovery.is2xx();
                steps.add(step("发现文档 " + endpoint, discoveryOk,
                        System.currentTimeMillis() - discoveryStart, discovery.endpoint(), discovery.status(),
                        discoveryOk ? "已获取" : discovery.snippet()));
                if (!discoveryOk) {
                    return failed(startedAt, discovery.endpoint(),
                            "无法获取 OIDC 发现文档，请检查 issuer 是否正确、网络是否可达",
                            discovery.status(), discovery.snippet(), steps);
                }
                Map<String, Object> doc = discovery.json();
                String docIssuer = FederationHttpResponse.pick(doc, "issuer");
                detail.put("issuer", docIssuer);
                detail.put("authorizationEndpoint", FederationHttpResponse.pick(doc, "authorization_endpoint"));
                detail.put("tokenEndpoint", FederationHttpResponse.pick(doc, "token_endpoint"));
                detail.put("jwksUri", FederationHttpResponse.pick(doc, "jwks_uri"));
                detail.put("userinfoEndpoint", FederationHttpResponse.pick(doc, "userinfo_endpoint"));
                detail.put("scopesSupported", doc.get("scopes_supported"));
                detail.put("grantTypesSupported", doc.get("grant_types_supported"));
                if (docIssuer != null && !issuerMatches(issuer, docIssuer)) {
                    return failed(startedAt, discovery.endpoint(),
                            "发现文档里的 issuer（" + docIssuer + "）与配置的 issuer（" + issuer
                                    + "）不一致，id_token 校验会失败", discovery.status(),
                            "issuer mismatch", steps);
                }
            }
            String tokenEndpoint = meta.tokenEndpoint() != null ? meta.tokenEndpoint() : config.str("tokenUrl");
            if (tokenEndpoint == null) {
                return failed(startedAt, endpoint, "未能确定令牌端点：请检查 issuer 或直接配置 tokenUrl",
                        null, null, steps);
            }
            endpoint = tokenEndpoint;
            long tokenStart = System.currentTimeMillis();
            Map<String, String> form = new LinkedHashMap<>();
            form.put("grant_type", "client_credentials");
            String scope = config.str("scope", defaultScope());
            if (scope != null && !scope.isBlank()) {
                // client_credentials 不允许带 openid scope，带上必然 invalid_scope
                String probeScope = java.util.Arrays.stream(scope.split("\\s+"))
                        .filter(item -> !item.isBlank() && !"openid".equalsIgnoreCase(item))
                        .reduce((left, right) -> left + " " + right)
                        .orElse("");
                if (!probeScope.isBlank()) {
                    form.put("scope", probeScope);
                }
            }
            Map<String, String> headers;
            if ("client_secret_basic".equalsIgnoreCase(config.str("clientAuthMethod", "client_secret_post"))) {
                headers = basicAuth(config.require("clientId"), config.str("clientSecret", ""));
            } else {
                headers = jsonAcceptHeaders();
                form.put("client_id", config.require("clientId"));
                if (config.str("clientSecret") != null) {
                    form.put("client_secret", config.str("clientSecret"));
                }
            }
            FederationHttpResponse tokenResponse = http.postForm(tokenEndpoint, form, headers,
                    builtInEndpoints(), false);
            Map<String, Object> body = tokenResponse.anyStructured();
            String error = FederationHttpResponse.pick(body, "error");
            String description = FederationHttpResponse.pick(body, "error_description");
            boolean gotToken = FederationHttpResponse.pick(body, "access_token") != null;
            steps.add(step("client_credentials 探测 " + tokenEndpoint, tokenResponse.is2xx(),
                    System.currentTimeMillis() - tokenStart, tokenResponse.endpoint(), tokenResponse.status(),
                    gotToken ? "已成功换取令牌" : (error == null ? tokenResponse.snippet() : error
                            + (description == null ? "" : ": " + description))));
            if (gotToken) {
                detail.put("tokenObtained", true);
                return ok(startedAt, tokenEndpoint, "凭据有效：已成功用 client_credentials 换取上游令牌",
                        detail, steps);
            }
            if ("invalid_client".equalsIgnoreCase(error)) {
                return failed(startedAt, tokenEndpoint,
                        "client_id 或 client_secret 无效（上游返回 invalid_client）",
                        tokenResponse.status(), error + (description == null ? "" : ": " + description), steps);
            }
            if (error != null) {
                // RFC 6749：客户端认证失败只会返回 invalid_client。
                // 其它错误说明认证已通过，只是这个客户端没开放 client_credentials。
                detail.put("tokenObtained", false);
                detail.put("clientAuthenticationPassed", true);
                return ok(startedAt, tokenEndpoint,
                        "客户端凭据校验通过；上游未开放 client_credentials 探测（" + error + "），"
                                + "建议用一次真实登录做端到端验证", detail, steps);
            }
            return failed(startedAt, tokenEndpoint,
                    "上游令牌端点返回了无法识别的响应", tokenResponse.status(), tokenResponse.snippet(), steps);
        } catch (ProviderException e) {
            log.warn("[federation] {} 自检失败: {}", type(), e.getMessage());
            steps.add(step("自检中断", false, System.currentTimeMillis() - startedAt,
                    e.getEndpoint() == null ? endpoint : e.getEndpoint(), e.getUpstreamStatus(),
                    e.getMessage()));
            return failed(startedAt, e, steps);
        }
    }

    /**
     * 发现文档里的 issuer 与配置的 issuer 是否一致。
     *
     * <p>默认严格比对（忽略末尾斜杠差异）。Entra 的多租户发现文档发布的是模板形式
     * {@code https://login.microsoftonline.com/{tenantid}/v2.0}，需要子类放宽。</p>
     */
    protected boolean issuerMatches(String configured, String fromDocument) {
        if (configured == null || fromDocument == null) {
            return true;
        }
        return UpstreamJwtVerifier.normalizeIssuer(configured)
                .equals(UpstreamJwtVerifier.normalizeIssuer(fromDocument));
    }

    // ---------------------------------------------------------------- 契约

    @Override
    public ProviderCatalogVO catalog() {
        List<ProviderFieldSpec> fields = new ArrayList<>();
        fields.add(text("issuer", "签发者 issuer", true, "https://idp.example.com/realms/demo",
                "OIDC 发现文档的地址是 issuer + /.well-known/openid-configuration"));
        fields.add(text("clientId", "客户端 ID", true, "nexusiam", "在上游注册的 client_id"));
        fields.add(secret("clientSecret", "客户端密钥", true, "••••••••", "落库前加密存储，任何接口都不回显明文"));
        fields.add(select("clientAuthMethod", "客户端认证方式", false,
                List.of("client_secret_post", "client_secret_basic"), "client_secret_post",
                "令牌端点上凭据的传递方式，需与上游注册信息一致"));
        fields.add(text("scope", "授权范围 scope", false, defaultScope(), "空格分隔"));
        fields.add(text("authorizeUrl", "授权端点（可选覆盖）", false,
                "https://idp.example.com/authorize", "留空则取自发现文档"));
        fields.add(text("tokenUrl", "令牌端点（可选覆盖）", false,
                "https://idp.example.com/token", "留空则取自发现文档"));
        fields.add(text("userinfoUrl", "用户信息端点（可选覆盖）", false,
                "https://idp.example.com/userinfo", "留空则取自发现文档"));
        fields.add(text("jwksUri", "JWKS 端点（可选覆盖）", false,
                "https://idp.example.com/certs", "id_token 验签用，留空则取自发现文档"));
        fields.add(ProviderFieldSpec.builder()
                .name("pkce").label("启用 PKCE").widget("switch").required(false)
                .defaultValue("false").help("公共客户端或上游强制要求时开启").build());
        fields.add(text("prompt", "prompt 参数", false, "consent", "select_account/consent/login，留空不传"));
        fields.add(textarea("extraAuthorizeParams", "附加授权参数（JSON）", false,
                "{\"hd\":\"example.com\"}", "原样附加到授权 URL 上的查询参数"));
        return catalogBuilder("OpenID Connect", "STANDARD",
                "标准 OIDC 授权码流程，自动发现端点并校验 id_token 签名（iss/aud/exp/nonce）")
                .fields(fields)
                .supportsPkce(true)
                .authorizeEndpointSample("{issuer}/.well-known/openid-configuration")
                .defaultButtonText("OIDC 登录")
                .build();
    }
}
