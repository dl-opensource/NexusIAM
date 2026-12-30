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
 * 微博登录（OAuth2.0）。
 *
 * <p>令牌端点是 POST form；用户信息端点 {@code /2/users/show.json} 需要同时带
 * {@code access_token} 与 {@code uid}（uid 由令牌响应给出），漏掉 uid 会报 10006。</p>
 *
 * <p>邮箱需要单独申请 {@code email} scope 才会返回，因此这里默认不把微博邮箱标记为已验证：
 * 未经验证的邮箱用于自动关联等于账号接管漏洞。</p>
 */
@Slf4j
@Component
public class WeiboProviderAdapter extends AbstractProviderAdapter {

    private static final String AUTHORIZE_URL = "https://api.weibo.com/oauth2/authorize";
    private static final String TOKEN_URL = "https://api.weibo.com/oauth2/access_token";
    private static final String USERINFO_URL = "https://api.weibo.com/2/users/show.json";

    public WeiboProviderAdapter(FederationHttpClient http) {
        super(http);
    }

    @Override
    public String type() {
        return "WEIBO";
    }

    @Override
    protected String defaultScope() {
        return "email";
    }

    @Override
    public AuthorizePlan planAuthorize(ProviderConfig config, String redirectUri, String state, String nonce) {
        Map<String, String> params = new LinkedHashMap<>();
        params.put("client_id", config.require("clientId"));
        params.put("redirect_uri", redirectUri);
        params.put("response_type", "code");
        params.put("state", state);
        String scope = config.str("scope", defaultScope());
        if (scope != null) {
            params.put("scope", scope);
        }
        String display = config.str("display");
        if (display != null) {
            params.put("display", display);
        }
        return AuthorizePlan.of(FederationHttpClient.withQuery(AUTHORIZE_URL, params));
    }

    @Override
    public ProviderUserInfo authenticate(ProviderConfig config, ProviderCallbackContext context) {
        Map<String, String> form = new LinkedHashMap<>();
        form.put("client_id", config.require("clientId"));
        form.put("client_secret", config.require("clientSecret"));
        form.put("grant_type", "authorization_code");
        form.put("code", context.code());
        if (context.getRedirectUri() != null) {
            form.put("redirect_uri", context.getRedirectUri());
        }
        // 授权码一次性，绝不重试
        FederationHttpResponse tokenResponse = http.postForm(TOKEN_URL, form, jsonAcceptHeaders(), true, false);
        Map<String, Object> tokenBody = tokenResponse.json();
        assertWeiboOk(tokenBody, tokenResponse, "换取 access_token");
        String accessToken = FederationHttpResponse.pick(tokenBody, "access_token");
        String uid = FederationHttpResponse.pick(tokenBody, "uid");
        if (accessToken == null || uid == null) {
            throw new ProviderException("微博令牌响应缺少 access_token/uid: " + tokenResponse.snippet(),
                    tokenResponse.status(), tokenResponse.snippet(), tokenResponse.endpoint());
        }

        Map<String, String> params = new LinkedHashMap<>();
        params.put("access_token", accessToken);
        params.put("uid", uid);
        FederationHttpResponse userResponse = http.get(
                FederationHttpClient.withQuery(USERINFO_URL, params), jsonAcceptHeaders(), true);
        Map<String, Object> profile = userResponse.json();
        assertWeiboOk(profile, userResponse, "获取用户资料");

        Map<String, Object> claims = new LinkedHashMap<>(profile);
        claims.put("uid", uid);
        ProviderUserInfo info = mapGenericUser(claims);
        info.setExternalId(FederationHttpResponse.pick(claims, "idstr") != null
                ? FederationHttpResponse.pick(claims, "idstr") : uid);
        info.setUnionId(null);
        info.setUsername(FederationHttpResponse.pick(claims, "screen_name") != null
                ? FederationHttpResponse.pick(claims, "screen_name") : uid);
        info.setDisplayName(FederationHttpResponse.pick(claims, "screen_name", "name"));
        info.setAvatar(FederationHttpResponse.pick(claims, "avatar_large", "avatar_hd", "profile_image_url"));
        String email = FederationHttpResponse.pick(claims, "email");
        info.setEmail(email);
        // 微博不返回邮箱验证状态，一律按未验证处理
        info.setEmailVerified(false);
        return info;
    }

    /** 微博错误语义：HTTP 4xx + body 里的 {@code error}/{@code error_code}。 */
    private void assertWeiboOk(Map<String, Object> body, FederationHttpResponse response, String stage) {
        String error = FederationHttpResponse.pick(body, "error");
        Integer errorCode = intOrNull(FederationHttpResponse.pick(body, "error_code"));
        if (!response.is2xx() || error != null || (errorCode != null && errorCode != 200 && errorCode != 0)) {
            throw new ProviderException("微博" + stage + "失败: "
                            + (errorCode == null ? "" : "error_code=" + errorCode + " ")
                            + (error == null ? response.snippet() : error),
                    response.status(),
                    (errorCode == null ? "" : errorCode + " ") + (error == null ? "" : error),
                    response.endpoint());
        }
    }

    @Override
    public UpstreamTestResultVO verify(ProviderConfig config) {
        long startedAt = System.currentTimeMillis();
        List<UpstreamTestResultVO.Step> steps = new ArrayList<>();
        try {
            // 微博不支持 client_credentials，只能用无效授权码探测
            Map<String, String> form = new LinkedHashMap<>();
            form.put("client_id", config.require("clientId"));
            form.put("client_secret", config.require("clientSecret"));
            form.put("grant_type", "authorization_code");
            form.put("code", "nexusiam-credential-probe");
            FederationHttpResponse response = http.postForm(TOKEN_URL, form, jsonAcceptHeaders(), true, false);
            Map<String, Object> body = response.json();
            String error = FederationHttpResponse.pick(body, "error");
            Integer errorCode = intOrNull(FederationHttpResponse.pick(body, "error_code"));
            int verdict = classifyProbe(error, errorCode == null ? null : String.valueOf(errorCode));
            steps.add(step("凭据探测 /oauth2/access_token", verdict == PROBE_CREDENTIALS_OK,
                    response.latencyMs(), TOKEN_URL, response.status(),
                    errorCode + " " + error));
            if (verdict == PROBE_CREDENTIALS_OK) {
                Map<String, Object> detail = new LinkedHashMap<>();
                detail.put("clientAuthenticationPassed", true);
                detail.put("probeError", error);
                detail.put("probeErrorCode", errorCode);
                return ok(startedAt, TOKEN_URL,
                        "客户端凭据校验通过（微博已进入授权码校验环节并抱怨 code，这正是探测所期望的结果）",
                        detail, steps);
            }
            if (verdict == PROBE_CREDENTIALS_BAD) {
                return failed(startedAt, TOKEN_URL,
                        "App Key 或 App Secret 无效（微博 error_code=" + errorCode + ": " + error + "）",
                        response.status(), errorCode + " " + error, steps);
            }
            return failed(startedAt, TOKEN_URL,
                    "无法判定凭据是否正确，微博返回 error_code=" + errorCode + " " + error
                            + "。请对照微博开放平台错误码文档核对配置",
                    response.status(), errorCode + " " + error, steps);
        } catch (ProviderException e) {
            log.warn("[federation] WEIBO 自检失败: {}", e.getMessage());
            steps.add(step("自检中断", false, System.currentTimeMillis() - startedAt,
                    e.getEndpoint() == null ? TOKEN_URL : e.getEndpoint(), e.getUpstreamStatus(),
                    e.getMessage()));
            return failed(startedAt, e, steps);
        }
    }

    @Override
    public ProviderCatalogVO catalog() {
        List<ProviderFieldSpec> fields = new ArrayList<>();
        fields.add(text("clientId", "App Key", true, "1234567890",
                "微博开放平台 → 应用管理 → 应用信息 → App Key"));
        fields.add(secret("clientSecret", "App Secret", true, "••••••••",
                "落库前加密存储，任何接口都不回显明文"));
        fields.add(text("scope", "授权范围 scope", false, defaultScope(),
                "email 需要单独申请；未申请时上游不会返回邮箱"));
        fields.add(select("display", "展示方式", false,
                List.of("default", "mobile", "popup", "wap"), "default",
                "移动端选 mobile，弹窗选 popup"));
        return catalogBuilder("微博", "SOCIAL",
                "微博 OAuth2 登录；用户资料接口需要同时带 access_token 与 uid")
                .fields(fields)
                .authorizeEndpointSample(AUTHORIZE_URL + "?client_id=...&response_type=code&state=...")
                .defaultButtonText("微博登录")
                .build();
    }
}
