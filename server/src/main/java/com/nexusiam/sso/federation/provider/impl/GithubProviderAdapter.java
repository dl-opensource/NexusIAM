package com.nexusiam.sso.federation.provider.impl;

import com.nexusiam.sso.federation.provider.AbstractProviderAdapter;
import com.nexusiam.sso.federation.provider.AuthorizePlan;
import com.nexusiam.sso.federation.provider.FederationHttpClient;
import com.nexusiam.sso.federation.provider.FederationHttpResponse;
import com.nexusiam.sso.federation.provider.ProviderCallbackContext;
import com.nexusiam.sso.federation.provider.ProviderConfig;
import com.nexusiam.sso.federation.provider.ProviderException;
import com.nexusiam.sso.federation.provider.ProviderUserInfo;
import com.nexusiam.sso.federation.vo.ProviderCatalogVO;
import com.nexusiam.sso.federation.vo.ProviderFieldSpec;
import com.nexusiam.sso.federation.vo.UpstreamTestResultVO;
import lombok.extern.slf4j.Slf4j;
import org.springframework.stereotype.Component;

import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/**
 * GitHub 登录（OAuth App）。
 *
 * <p>三个 GitHub 独有的坑，都在这里显式处理：</p>
 * <ol>
 *   <li><b>令牌端点默认返回 {@code application/x-www-form-urlencoded}</b>，不是 JSON。
 *       这里请求时带 {@code Accept: application/json}，同时用 {@code anyStructured()}
 *       兼容两种格式——中间代理或历史配置改变了 Accept 协商时也不会解析失败。</li>
 *   <li><b>API 必须带 {@code User-Agent}</b>，缺失直接 403；同时带
 *       {@code Accept: application/vnd.github+json} 与 {@code X-GitHub-Api-Version}，
 *       否则会被路由到已废弃的旧版行为。</li>
 *   <li><b>邮箱可能是私有的</b>。{@code /user} 里的 {@code email} 为 null 是常态，
 *       需要再调 {@code /user/emails} 取 {@code primary && verified} 的那个。
 *       未经验证的邮箱绝不能用于自动关联——那等于账号接管漏洞。</li>
 * </ol>
 */
@Slf4j
@Component
public class GithubProviderAdapter extends AbstractProviderAdapter {

    private static final String DEFAULT_WEB_BASE = "https://github.com";
    private static final String DEFAULT_API_BASE = "https://api.github.com";
    private static final String GITHUB_API_VERSION = "2022-11-28";

    public GithubProviderAdapter(FederationHttpClient http) {
        super(http);
    }

    @Override
    public String type() {
        return "GITHUB";
    }

    @Override
    protected String defaultScope() {
        return "read:user user:email";
    }

    private String webBase(ProviderConfig config) {
        return ProviderConfig.trimSlash(config.str("webBaseUrl", DEFAULT_WEB_BASE));
    }

    private String apiBase(ProviderConfig config) {
        return ProviderConfig.trimSlash(config.str("apiBaseUrl", DEFAULT_API_BASE));
    }

    private Map<String, String> apiHeaders(String accessToken) {
        Map<String, String> headers = new LinkedHashMap<>();
        // GitHub 强制要求 User-Agent，缺失一律 403
        headers.put("User-Agent", "NexusIAM/1.0 Federation GitHub");
        headers.put("Accept", "application/vnd.github+json");
        headers.put("X-GitHub-Api-Version", GITHUB_API_VERSION);
        if (accessToken != null) {
            headers.put("Authorization", "Bearer " + accessToken);
        }
        return headers;
    }

    @Override
    public AuthorizePlan planAuthorize(ProviderConfig config, String redirectUri, String state, String nonce) {
        Map<String, String> params = new LinkedHashMap<>();
        params.put("client_id", config.require("clientId"));
        params.put("redirect_uri", redirectUri);
        params.put("scope", config.str("scope", defaultScope()));
        params.put("state", state);
        String allowSignup = config.str("allowSignup");
        if (allowSignup != null) {
            params.put("allow_signup", allowSignup);
        }
        String login = config.str("login");
        if (login != null) {
            params.put("login", login);
        }
        return AuthorizePlan.of(FederationHttpClient.withQuery(webBase(config) + "/login/oauth/authorize", params));
    }

    @Override
    public ProviderUserInfo authenticate(ProviderConfig config, ProviderCallbackContext context) {
        String tokenUrl = webBase(config) + "/login/oauth/access_token";
        Map<String, String> form = new LinkedHashMap<>();
        form.put("client_id", config.require("clientId"));
        form.put("client_secret", config.require("clientSecret"));
        form.put("code", context.code());
        if (context.getRedirectUri() != null) {
            form.put("redirect_uri", context.getRedirectUri());
        }
        Map<String, String> headers = new LinkedHashMap<>();
        headers.put("User-Agent", "NexusIAM/1.0 Federation GitHub");
        headers.put("Accept", "application/json");
        // 授权码一次性，绝不重试
        FederationHttpResponse tokenResponse = http.postForm(tokenUrl, form, headers, true, false);
        Map<String, Object> tokenBody = tokenResponse.anyStructured();
        assertStandardOAuth2Ok(tokenBody, tokenResponse);
        String accessToken = FederationHttpResponse.pick(tokenBody, "access_token");
        if (accessToken == null) {
            throw new ProviderException("GitHub 未返回 access_token: " + tokenResponse.snippet(),
                    tokenResponse.status(), tokenResponse.snippet(), tokenResponse.endpoint());
        }

        String userUrl = apiBase(config) + "/user";
        FederationHttpResponse userResponse = http.get(userUrl, apiHeaders(accessToken), true);
        if (!userResponse.is2xx()) {
            throw new ProviderException("获取 GitHub 用户信息失败", userResponse.status(),
                    userResponse.snippet(), userResponse.endpoint());
        }
        Map<String, Object> claims = userResponse.json();
        String externalId = FederationHttpResponse.pick(claims, "id");
        if (externalId == null) {
            throw new ProviderException("GitHub 用户信息中缺少 id，无法建立稳定关联: " + userResponse.snippet(),
                    userResponse.status(), userResponse.snippet(), userResponse.endpoint());
        }

        String email = FederationHttpResponse.pick(claims, "email");
        boolean emailVerified = false;
        String verifiedEmail = fetchPrimaryVerifiedEmail(config, accessToken);
        if (verifiedEmail != null) {
            email = verifiedEmail;
            emailVerified = true;
        }

        ProviderUserInfo info = mapGenericUser(claims);
        info.setExternalId(externalId);
        info.setUsername(FederationHttpResponse.pick(claims, "login"));
        info.setDisplayName(FederationHttpResponse.pick(claims, "name") != null
                ? FederationHttpResponse.pick(claims, "name")
                : FederationHttpResponse.pick(claims, "login"));
        info.setAvatar(FederationHttpResponse.pick(claims, "avatar_url"));
        info.setEmail(email);
        info.setEmailVerified(emailVerified);
        return info;
    }

    /**
     * 取 {@code primary && verified} 的邮箱。
     *
     * <p>需要 {@code user:email} scope；scope 不足时 GitHub 返回 403/404，
     * 此时返回 null 让调用方退回 {@code /user} 里的公开邮箱（且标记为未验证），
     * 而不是把整个登录流程判死——用户可能只是没勾这个 scope。</p>
     */
    private String fetchPrimaryVerifiedEmail(ProviderConfig config, String accessToken) {
        String url = apiBase(config) + "/user/emails";
        FederationHttpResponse response;
        try {
            response = http.get(url, apiHeaders(accessToken), true);
        } catch (ProviderException e) {
            log.warn("[federation] 获取 GitHub 邮箱列表失败，退回公开邮箱: {}", e.getMessage());
            return null;
        }
        if (!response.is2xx()) {
            log.warn("[federation] GitHub /user/emails 返回 {}，可能缺少 user:email scope", response.status());
            return null;
        }
        List<Map<String, Object>> emails = response.jsonArray();
        String fallbackVerified = null;
        for (Map<String, Object> entry : emails) {
            String address = FederationHttpResponse.pick(entry, "email");
            boolean verified = boolClaim(entry, "verified");
            boolean primary = boolClaim(entry, "primary");
            if (address == null || !verified) {
                continue;
            }
            if (primary) {
                return address;
            }
            if (fallbackVerified == null) {
                fallbackVerified = address;
            }
        }
        return fallbackVerified;
    }

    @Override
    public UpstreamTestResultVO verify(ProviderConfig config) {
        long startedAt = System.currentTimeMillis();
        List<UpstreamTestResultVO.Step> steps = new ArrayList<>();
        String tokenUrl = webBase(config) + "/login/oauth/access_token";
        try {
            // GitHub 的 OAuth App 不支持 client_credentials，
            // 只能用一个必然无效的授权码去探测：凭据错误会返回 incorrect_client_credentials，
            // 凭据正确则会走到授权码校验环节返回 bad_verification_code。
            Map<String, String> form = new LinkedHashMap<>();
            form.put("client_id", config.require("clientId"));
            form.put("client_secret", config.require("clientSecret"));
            form.put("code", "nexusiam-credential-probe");
            Map<String, String> headers = new LinkedHashMap<>();
            headers.put("User-Agent", "NexusIAM/1.0 Federation GitHub");
            headers.put("Accept", "application/json");
            FederationHttpResponse response = http.postForm(tokenUrl, form, headers, true, false);
            Map<String, Object> body = response.anyStructured();
            String error = FederationHttpResponse.pick(body, "error");
            String description = FederationHttpResponse.pick(body, "error_description");
            steps.add(step("凭据探测 " + tokenUrl, response.is2xx() || "bad_verification_code".equals(error),
                    response.latencyMs(), response.endpoint(), response.status(),
                    error == null ? response.snippet() : error
                            + (description == null ? "" : ": " + description)));
            if ("incorrect_client_credentials".equals(error) || "unauthorized_client".equals(error)) {
                return failed(startedAt, tokenUrl,
                        "client_id 或 client_secret 无效（GitHub 返回 " + error + "）",
                        response.status(), error + (description == null ? "" : ": " + description), steps);
            }
            if ("bad_verification_code".equals(error) || "redirect_uri_mismatch".equals(error)) {
                Map<String, Object> detail = new LinkedHashMap<>();
                detail.put("clientAuthenticationPassed", true);
                detail.put("probeError", error);
                return ok(startedAt, tokenUrl,
                        "客户端凭据校验通过（GitHub 已进入授权码校验环节并返回 " + error
                                + "，这正是探测所期望的结果）", detail, steps);
            }
            if (error == null && response.is2xx()) {
                return failed(startedAt, tokenUrl, "GitHub 返回了意料之外的成功响应",
                        response.status(), response.snippet(), steps);
            }
            return failed(startedAt, tokenUrl, "GitHub 返回了无法识别的错误: " + error,
                    response.status(), error + (description == null ? "" : ": " + description), steps);
        } catch (ProviderException e) {
            log.warn("[federation] GITHUB 自检失败: {}", e.getMessage());
            steps.add(step("自检中断", false, System.currentTimeMillis() - startedAt,
                    e.getEndpoint() == null ? tokenUrl : e.getEndpoint(), e.getUpstreamStatus(),
                    e.getMessage()));
            return failed(startedAt, e, steps);
        }
    }

    @Override
    public ProviderCatalogVO catalog() {
        List<ProviderFieldSpec> fields = new ArrayList<>();
        fields.add(text("clientId", "Client ID", true, "Iv1.abcdef0123456789",
                "GitHub → Settings → Developer settings → OAuth Apps → New OAuth App"));
        fields.add(secret("clientSecret", "Client Secret", true, "••••••••",
                "落库前加密存储，任何接口都不回显明文"));
        fields.add(text("scope", "授权范围 scope", false, defaultScope(),
                "user:email 用于取得已验证的主邮箱；缺失时只能拿到用户设为公开的邮箱"));
        fields.add(select("allowSignup", "允许未注册用户授权", false, List.of("true", "false"), "true",
                "false 表示只有已被邀请进组织的账号能登录"));
        fields.add(text("login", "建议登录名", false, "octocat", "预填 GitHub 登录框，留空不传"));
        fields.add(text("webBaseUrl", "站点地址（GitHub Enterprise 用）", false, DEFAULT_WEB_BASE,
                "GitHub Enterprise Server 填 https://github.example.com"));
        fields.add(text("apiBaseUrl", "API 地址（GitHub Enterprise 用）", false, DEFAULT_API_BASE,
                "GitHub Enterprise Server 填 https://github.example.com/api/v3"));
        return catalogBuilder("GitHub", "SOCIAL",
                "GitHub OAuth App 登录；令牌端点返回 form-urlencoded、API 需要 User-Agent、邮箱可能私有，均已处理")
                .fields(fields)
                .authorizeEndpointSample(DEFAULT_WEB_BASE + "/login/oauth/authorize")
                .defaultButtonText("使用 GitHub 登录")
                .build();
    }
}
