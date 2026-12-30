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
 * QQ 互联登录。
 *
 * <p>两个必须处理的格式差异：</p>
 * <ol>
 *   <li>令牌端点 {@code /oauth2.0/token} 返回的是 {@code application/x-www-form-urlencoded}，
 *       不是 JSON；</li>
 *   <li>{@code /oauth2.0/me} 默认返回 JSONP：{@code callback( {"client_id":"..","openid":".."} );}，
 *       必须剥去外层包装。这里额外带上 {@code fmt=json} 让上游直接返回纯 JSON，
 *       同时用 {@code jsonOrJsonp()} 兼容旧行为——两种形态都能解析。</li>
 * </ol>
 *
 * <p>{@code openid} 是应用内标识，{@code unionid} 才是同一开发者主体下的跨应用稳定标识，
 * 关联键优先用 unionid。取 unionid 必须在 {@code /oauth2.0/me} 上带 {@code unionid=1}。</p>
 */
@Slf4j
@Component
public class QqProviderAdapter extends AbstractProviderAdapter {

    private static final String AUTHORIZE_URL = "https://graph.qq.com/oauth2.0/authorize";
    private static final String TOKEN_URL = "https://graph.qq.com/oauth2.0/token";
    private static final String ME_URL = "https://graph.qq.com/oauth2.0/me";
    private static final String USERINFO_URL = "https://graph.qq.com/user/get_user_info";

    public QqProviderAdapter(FederationHttpClient http) {
        super(http);
    }

    @Override
    public String type() {
        return "QQ";
    }

    @Override
    protected String defaultScope() {
        return "get_user_info";
    }

    @Override
    public AuthorizePlan planAuthorize(ProviderConfig config, String redirectUri, String state, String nonce) {
        Map<String, String> params = new LinkedHashMap<>();
        params.put("response_type", "code");
        params.put("client_id", config.require("clientId"));
        params.put("redirect_uri", redirectUri);
        params.put("state", state);
        params.put("scope", config.str("scope", defaultScope()));
        String display = config.str("display");
        if (display != null) {
            params.put("display", display);
        }
        return AuthorizePlan.of(FederationHttpClient.withQuery(AUTHORIZE_URL, params));
    }

    @Override
    public ProviderUserInfo authenticate(ProviderConfig config, ProviderCallbackContext context) {
        String clientId = config.require("clientId");
        Map<String, String> tokenParams = new LinkedHashMap<>();
        tokenParams.put("grant_type", "authorization_code");
        tokenParams.put("client_id", clientId);
        tokenParams.put("client_secret", config.require("clientSecret"));
        tokenParams.put("code", context.code());
        if (context.getRedirectUri() != null) {
            tokenParams.put("redirect_uri", context.getRedirectUri());
        }
        tokenParams.put("fmt", "json");
        // 授权码一次性，绝不重试
        FederationHttpResponse tokenResponse = http.getOnce(
                FederationHttpClient.withQuery(TOKEN_URL, tokenParams), jsonAcceptHeaders(), true);
        Map<String, Object> tokenBody = tokenResponse.anyStructured();
        assertStandardOAuth2Ok(tokenBody, tokenResponse);
        String accessToken = FederationHttpResponse.pick(tokenBody, "access_token");
        if (accessToken == null) {
            throw new ProviderException("QQ 未返回 access_token: " + tokenResponse.snippet(),
                    tokenResponse.status(), tokenResponse.snippet(), tokenResponse.endpoint());
        }

        Map<String, String> meParams = new LinkedHashMap<>();
        meParams.put("access_token", accessToken);
        meParams.put("unionid", "1");
        meParams.put("fmt", "json");
        FederationHttpResponse meResponse = http.get(
                FederationHttpClient.withQuery(ME_URL, meParams), jsonAcceptHeaders(), true);
        Map<String, Object> me = meResponse.jsonOrJsonp();
        if (me.get("error") != null) {
            throw new ProviderException("QQ /oauth2.0/me 返回错误: " + me.get("error")
                            + " " + me.getOrDefault("error_description", ""),
                    meResponse.status(), meResponse.snippet(), meResponse.endpoint());
        }
        String openid = FederationHttpResponse.pick(me, "openid");
        String unionid = FederationHttpResponse.pick(me, "unionid");
        if (openid == null) {
            throw new ProviderException("QQ 未返回 openid，无法建立关联: " + meResponse.snippet(),
                    meResponse.status(), meResponse.snippet(), meResponse.endpoint());
        }

        Map<String, String> userParams = new LinkedHashMap<>();
        userParams.put("access_token", accessToken);
        userParams.put("oauth_consumer_key", clientId);
        userParams.put("openid", openid);
        FederationHttpResponse userResponse = http.get(
                FederationHttpClient.withQuery(USERINFO_URL, userParams), jsonAcceptHeaders(), true);
        Map<String, Object> profile = userResponse.json();
        Integer ret = intOrNull(FederationHttpResponse.pick(profile, "ret"));
        if (ret != null && ret != 0) {
            throw new ProviderException("QQ get_user_info 返回 ret=" + ret + ": "
                            + FederationHttpResponse.pick(profile, "msg"),
                    userResponse.status(), ret + " " + FederationHttpResponse.pick(profile, "msg"),
                    userResponse.endpoint());
        }

        Map<String, Object> claims = new LinkedHashMap<>(profile);
        claims.put("openid", openid);
        if (unionid != null) {
            claims.put("unionid", unionid);
        }
        ProviderUserInfo info = mapGenericUser(claims);
        info.setExternalId(unionid != null ? unionid : openid);
        info.setUnionId(unionid);
        info.setUsername(unionid != null ? unionid : openid);
        info.setDisplayName(FederationHttpResponse.pick(claims, "nickname"));
        info.setAvatar(FederationHttpResponse.pick(claims, "figureurl_qq_2", "figureurl_qq_1", "figureurl_2"));
        // QQ 互联不返回邮箱
        info.setEmail(null);
        info.setEmailVerified(false);
        return info;
    }

    @Override
    public UpstreamTestResultVO verify(ProviderConfig config) {
        long startedAt = System.currentTimeMillis();
        List<UpstreamTestResultVO.Step> steps = new ArrayList<>();
        try {
            // QQ 互联没有 client_credentials，只能用无效授权码探测：
            // 凭据错误时上游抱怨 secret/client_id，凭据正确时抱怨 code
            Map<String, String> params = new LinkedHashMap<>();
            params.put("grant_type", "authorization_code");
            params.put("client_id", config.require("clientId"));
            params.put("client_secret", config.require("clientSecret"));
            params.put("code", "nexusiam-credential-probe");
            params.put("fmt", "json");
            FederationHttpResponse response = http.getOnce(
                    FederationHttpClient.withQuery(TOKEN_URL, params), jsonAcceptHeaders(), true);
            Map<String, Object> body = response.anyStructured();
            String error = FederationHttpResponse.pick(body, "error");
            String description = FederationHttpResponse.pick(body, "error_description");
            int verdict = classifyProbe(error, description);
            steps.add(step("凭据探测 /oauth2.0/token", verdict == PROBE_CREDENTIALS_OK,
                    response.latencyMs(), TOKEN_URL, response.status(),
                    error == null ? response.snippet() : error
                            + (description == null ? "" : ": " + description)));
            if (verdict == PROBE_CREDENTIALS_OK) {
                Map<String, Object> detail = new LinkedHashMap<>();
                detail.put("clientAuthenticationPassed", true);
                detail.put("probeError", error);
                return ok(startedAt, TOKEN_URL,
                        "客户端凭据校验通过（QQ 已进入授权码校验环节并抱怨 code，这正是探测所期望的结果）",
                        detail, steps);
            }
            if (verdict == PROBE_CREDENTIALS_BAD) {
                return failed(startedAt, TOKEN_URL,
                        "client_id 或 client_secret 无效（QQ 返回 " + error + ": " + description + "）",
                        response.status(), error + (description == null ? "" : ": " + description), steps);
            }
            return failed(startedAt, TOKEN_URL,
                    "无法判定凭据是否正确，QQ 返回: " + (error == null ? response.snippet()
                            : error + " " + description) + "。请对照 QQ 互联错误码文档核对 AppID/AppKey",
                    response.status(), error + (description == null ? "" : ": " + description), steps);
        } catch (ProviderException e) {
            log.warn("[federation] QQ 自检失败: {}", e.getMessage());
            steps.add(step("自检中断", false, System.currentTimeMillis() - startedAt,
                    e.getEndpoint() == null ? TOKEN_URL : e.getEndpoint(), e.getUpstreamStatus(),
                    e.getMessage()));
            return failed(startedAt, e, steps);
        }
    }

    @Override
    public ProviderCatalogVO catalog() {
        List<ProviderFieldSpec> fields = new ArrayList<>();
        fields.add(text("clientId", "AppID", true, "101234567",
                "QQ 互联 → 应用管理 → 查看应用 → APP ID"));
        fields.add(secret("clientSecret", "AppKey", true, "••••••••",
                "落库前加密存储，任何接口都不回显明文"));
        fields.add(text("scope", "授权范围 scope", false, defaultScope(),
                "get_user_info 取基础资料；get_simple_userinfo 不含头像昵称"));
        fields.add(select("display", "展示方式", false, List.of("default", "mobile"), "default",
                "移动端站点选 mobile"));
        return catalogBuilder("QQ", "SOCIAL",
                "QQ 互联登录；令牌端点返回 form-urlencoded、me 端点返回 JSONP，均已处理")
                .fields(fields)
                .authorizeEndpointSample(AUTHORIZE_URL + "?response_type=code&client_id=...&state=...")
                .defaultButtonText("QQ 登录")
                .build();
    }
}
