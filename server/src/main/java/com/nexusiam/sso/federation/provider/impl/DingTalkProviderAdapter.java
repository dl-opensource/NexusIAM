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
 * 钉钉扫码登录（新版 OAuth2 / v1.0 接口）。
 *
 * <p>流程：{@code login.dingtalk.com/oauth2/auth} → {@code POST api.dingtalk.com/v1.0/oauth2/userAccessToken}
 * （JSON body：clientId/clientSecret/code/grantType）→ {@code GET api.dingtalk.com/v1.0/contact/users/me}
 * （请求头 {@code x-acs-dingtalk-access-token}）。</p>
 *
 * <p>{@code /contact/users/me} 同时返回 {@code openId}（应用内标识）与 {@code unionId}
 * （同一开发者主体下跨应用稳定标识）。关联键必须优先用 unionId，否则同一员工在
 * 企业换应用后会变成两个账号。</p>
 */
@Slf4j
@Component
public class DingTalkProviderAdapter extends AbstractProviderAdapter {

    private static final String AUTH_URL = "https://login.dingtalk.com/oauth2/auth";
    private static final String USER_TOKEN_URL = "https://api.dingtalk.com/v1.0/oauth2/userAccessToken";
    private static final String APP_TOKEN_URL = "https://api.dingtalk.com/v1.0/oauth2/accessToken";
    private static final String USERINFO_URL = "https://api.dingtalk.com/v1.0/contact/users/me";
    private static final String ACCESS_TOKEN_HEADER = "x-acs-dingtalk-access-token";

    public DingTalkProviderAdapter(FederationHttpClient http) {
        super(http);
    }

    @Override
    public String type() {
        return "DINGTALK";
    }

    @Override
    protected String defaultScope() {
        // openid 是必选；加上 email 才会在 /contact/users/me 里返回邮箱
        return "openid email";
    }

    @Override
    public AuthorizePlan planAuthorize(ProviderConfig config, String redirectUri, String state, String nonce) {
        Map<String, String> params = new LinkedHashMap<>();
        params.put("redirect_uri", redirectUri);
        params.put("response_type", "code");
        params.put("client_id", config.require("clientId"));
        params.put("scope", config.str("scope", defaultScope()));
        params.put("state", state);
        params.put("prompt", config.str("prompt", "consent"));
        String corpId = config.str("corpId");
        if (corpId != null) {
            params.put("corpId", corpId);
            params.put("org_type", config.str("orgType", "enterprise"));
        }
        params.put("exclusive_login", config.str("exclusiveLogin", "false"));
        return AuthorizePlan.of(FederationHttpClient.withQuery(AUTH_URL, params));
    }

    @Override
    public ProviderUserInfo authenticate(ProviderConfig config, ProviderCallbackContext context) {
        Map<String, Object> body = new LinkedHashMap<>();
        body.put("clientId", config.require("clientId"));
        body.put("clientSecret", config.require("clientSecret"));
        body.put("code", context.code());
        body.put("grantType", "authorization_code");
        FederationHttpResponse tokenResponse = http.postJson(USER_TOKEN_URL, body, jsonAcceptHeaders(), true, false);
        Map<String, Object> tokenBody = tokenResponse.json();
        assertVendorOk(tokenBody, tokenResponse, "钉钉");
        String accessToken = FederationHttpResponse.pick(tokenBody, "accessToken");
        if (accessToken == null) {
            throw new ProviderException("钉钉未返回 accessToken: " + tokenResponse.snippet(),
                    tokenResponse.status(), tokenResponse.snippet(), tokenResponse.endpoint());
        }

        Map<String, String> headers = jsonAcceptHeaders();
        headers.put(ACCESS_TOKEN_HEADER, accessToken);
        FederationHttpResponse userinfoResponse = http.get(USERINFO_URL, headers, true);
        Map<String, Object> userinfo = userinfoResponse.json();
        assertVendorOk(userinfo, userinfoResponse, "钉钉");
        String unionId = FederationHttpResponse.pick(userinfo, "unionId");
        String openId = FederationHttpResponse.pick(userinfo, "openId");
        if (unionId == null && openId == null) {
            throw new ProviderException("钉钉用户信息中缺少 unionId/openId，无法建立关联: "
                    + userinfoResponse.snippet(), userinfoResponse.status(), userinfoResponse.snippet(),
                    userinfoResponse.endpoint());
        }

        ProviderUserInfo info = mapGenericUser(userinfo);
        info.setExternalId(unionId != null ? unionId : openId);
        info.setUnionId(unionId);
        info.setDisplayName(FederationHttpResponse.pick(userinfo, "nick"));
        info.setAvatar(FederationHttpResponse.pick(userinfo, "avatarUrl"));
        info.setPhone(normalizeMobile(FederationHttpResponse.pick(userinfo, "mobile"),
                FederationHttpResponse.pick(userinfo, "stateCode")));
        String email = FederationHttpResponse.pick(userinfo, "email");
        info.setEmail(email);
        // 钉钉不返回 email_verified，只有 scope 里带 email 且企业已认证时才有邮箱，一律视为未验证
        info.setEmailVerified(false);
        return info;
    }

    /** 钉钉把手机号拆成 {@code stateCode}（如 86）与 {@code mobile}，这里拼成 E.164 之外的国内习惯格式。 */
    private String normalizeMobile(String mobile, String stateCode) {
        if (mobile == null) {
            return null;
        }
        if (stateCode == null || stateCode.isBlank() || "86".equals(stateCode)) {
            return mobile;
        }
        return "+" + stateCode + "-" + mobile;
    }

    @Override
    public UpstreamTestResultVO verify(ProviderConfig config) {
        long startedAt = System.currentTimeMillis();
        List<UpstreamTestResultVO.Step> steps = new ArrayList<>();
        try {
            // 用「获取企业内部应用 access_token」直接校验 clientId/clientSecret：
            // 扫码登录应用的 Client ID/Secret 与内部应用的 AppKey/AppSecret 是同一对凭据
            Map<String, Object> body = new LinkedHashMap<>();
            body.put("appKey", config.require("clientId"));
            body.put("appSecret", config.require("clientSecret"));
            FederationHttpResponse response = http.postJson(APP_TOKEN_URL, body, jsonAcceptHeaders(), true, true);
            Map<String, Object> result = response.json();
            String accessToken = FederationHttpResponse.pick(result, "accessToken");
            String errorCode = FederationHttpResponse.pick(result, "code");
            String message = FederationHttpResponse.pick(result, "message");
            boolean success = accessToken != null;
            steps.add(step("获取应用 access_token", success, response.latencyMs(), APP_TOKEN_URL,
                    response.status(), success ? "已成功获取（令牌不外显）"
                            : errorCode + (message == null ? "" : " " + message)));
            if (success) {
                Map<String, Object> detail = new LinkedHashMap<>();
                detail.put("expireIn", FederationHttpResponse.pick(result, "expireIn"));
                detail.put("tokenObtained", true);
                return ok(startedAt, APP_TOKEN_URL, "凭据有效：已成功获取钉钉应用 access_token", detail, steps);
            }
            return failed(startedAt, APP_TOKEN_URL,
                    "钉钉拒绝了 clientId/clientSecret：" + (message == null ? response.snippet() : message)
                            + "。常见原因：应用未发布、凭据填错，或该应用不是企业内部应用",
                    response.status(), errorCode + (message == null ? "" : " " + message), steps);
        } catch (ProviderException e) {
            log.warn("[federation] DINGTALK 自检失败: {}", e.getMessage());
            steps.add(step("自检中断", false, System.currentTimeMillis() - startedAt,
                    e.getEndpoint() == null ? APP_TOKEN_URL : e.getEndpoint(), e.getUpstreamStatus(),
                    e.getMessage()));
            return failed(startedAt, e, steps);
        }
    }

    @Override
    public ProviderCatalogVO catalog() {
        List<ProviderFieldSpec> fields = new ArrayList<>();
        fields.add(text("clientId", "Client ID（AppKey）", true, "dingxxxxxxxxxxxxxx",
                "钉钉开放平台 → 应用开发 → 凭证与基础信息"));
        fields.add(secret("clientSecret", "Client Secret（AppSecret）", true, "••••••••",
                "落库前加密存储，任何接口都不回显明文"));
        fields.add(text("scope", "授权范围 scope", false, defaultScope(),
                "openid 必选；需要邮箱时加 email"));
        fields.add(text("corpId", "企业 corpId（可选）", false, "ding1234567890abcdef",
                "填写后扫码页只允许该企业的成员登录"));
        fields.add(text("orgType", "组织类型", false, "enterprise", "配合 corpId 使用"));
        fields.add(select("prompt", "prompt 参数", false, List.of("consent", "login"), "consent",
                "consent 每次都展示授权页"));
        fields.add(select("exclusiveLogin", "独占登录", false, List.of("true", "false"), "false",
                "true 表示只允许钉钉内登录"));
        return catalogBuilder("钉钉", "ENTERPRISE",
                "钉钉扫码登录（新版 v1.0 接口），unionId 优先作为关联键")
                .fields(fields)
                .authorizeEndpointSample(AUTH_URL + "?redirect_uri=...&response_type=code&client_id=...&scope=openid")
                .defaultButtonText("钉钉扫码登录")
                .build();
    }
}
