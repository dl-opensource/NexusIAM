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
 * 飞书 / Lark 扫码登录。
 *
 * <p>三段式换取令牌，与其它厂商都不同：</p>
 * <ol>
 *   <li>{@code POST /open-apis/auth/v3/app_access_token/internal}（body: app_id/app_secret）
 *       拿<b>应用级</b> access_token；</li>
 *   <li>{@code POST /open-apis/authen/v1/oidc/access_token}，请求头
 *       {@code Authorization: Bearer <app_access_token>}，body 里带授权码，拿<b>用户级</b> access_token；</li>
 *   <li>{@code GET /open-apis/authen/v1/user_info}，用用户级 token 取资料。</li>
 * </ol>
 *
 * <p><b>飞书所有响应都包一层 {@code {"code":0,"msg":"success","data":{...}}}，
 * {@code code != 0} 就是失败</b>——HTTP 状态码可能仍是 200，只看状态码会把失败当成功。
 * 业务数据一律在 {@code data} 里，不在顶层。</p>
 *
 * <p>国际版 Lark 的域名是 {@code open.larksuite.com}，通过 {@code baseUrl} 配置切换。</p>
 */
@Slf4j
@Component
public class FeishuProviderAdapter extends AbstractProviderAdapter {

    private static final String DEFAULT_BASE_URL = "https://open.feishu.cn";
    private static final String APP_TOKEN_PATH = "/open-apis/auth/v3/app_access_token/internal";
    private static final String USER_TOKEN_PATH = "/open-apis/authen/v1/oidc/access_token";
    private static final String USERINFO_PATH = "/open-apis/authen/v1/user_info";

    public FeishuProviderAdapter(FederationHttpClient http) {
        super(http);
    }

    @Override
    public String type() {
        return "FEISHU";
    }

    @Override
    protected String defaultScope() {
        // 飞书的 scope 用冒号分隔，留空表示只要基础资料
        return "";
    }

    private String baseUrl(ProviderConfig config) {
        return ProviderConfig.trimSlash(config.str("baseUrl", DEFAULT_BASE_URL));
    }

    private String authorizeUrl(ProviderConfig config) {
        // 新版授权端点在 accounts.feishu.cn 上，旧版在 open.feishu.cn 上，两者都可用
        String override = config.str("authorizeUrl");
        if (override != null) {
            return override;
        }
        return config.bool("useAccountsAuthorize", false)
                ? "https://accounts.feishu.cn/open-apis/authen/v1/authorize"
                : baseUrl(config) + "/open-apis/authen/v1/authorize";
    }

    @Override
    public AuthorizePlan planAuthorize(ProviderConfig config, String redirectUri, String state, String nonce) {
        Map<String, String> params = new LinkedHashMap<>();
        String appId = config.require("appId");
        // 新版端点认 client_id，旧版认 app_id；两者取值相同，按配置选择以避免上游报未知参数
        if (config.bool("useClientIdParam", false)) {
            params.put("client_id", appId);
        } else {
            params.put("app_id", appId);
        }
        params.put("redirect_uri", redirectUri);
        params.put("response_type", "code");
        params.put("state", state);
        String scope = config.str("scope");
        if (scope != null) {
            params.put("scope", scope);
        }
        return AuthorizePlan.of(FederationHttpClient.withQuery(authorizeUrl(config), params));
    }

    /** 第一步：用 app_id/app_secret 换应用级 access_token。 */
    private String appAccessToken(ProviderConfig config) {
        String url = baseUrl(config) + APP_TOKEN_PATH;
        Map<String, Object> body = new LinkedHashMap<>();
        body.put("app_id", config.require("appId"));
        body.put("app_secret", config.require("appSecret"));
        FederationHttpResponse response = http.postJson(url, body, jsonAcceptHeaders(), true, true);
        Map<String, Object> result = response.json();
        assertFeishuOk(result, response, "获取 app_access_token");
        String token = FederationHttpResponse.pick(result, "app_access_token");
        if (token == null) {
            throw new ProviderException("飞书未返回 app_access_token: " + response.snippet(),
                    response.status(), response.snippet(), response.endpoint());
        }
        return token;
    }

    @Override
    public ProviderUserInfo authenticate(ProviderConfig config, ProviderCallbackContext context) {
        String appToken = appAccessToken(config);

        String userTokenUrl = baseUrl(config) + USER_TOKEN_PATH;
        Map<String, Object> body = new LinkedHashMap<>();
        body.put("grant_type", "authorization_code");
        body.put("code", context.code());
        FederationHttpResponse tokenResponse = http.postJson(userTokenUrl, body, bearer(appToken), true, false);
        Map<String, Object> tokenResult = tokenResponse.json();
        assertFeishuOk(tokenResult, tokenResponse, "换取 user_access_token");
        Map<String, Object> tokenData = data(tokenResult, tokenResponse);
        String userToken = FederationHttpResponse.pick(tokenData, "access_token");
        if (userToken == null) {
            throw new ProviderException("飞书未返回用户 access_token: " + tokenResponse.snippet(),
                    tokenResponse.status(), tokenResponse.snippet(), tokenResponse.endpoint());
        }
        // 令牌响应里已经带了 open_id/union_id，先垫进 claims，userinfo 失败时仍可建立关联
        Map<String, Object> claims = new LinkedHashMap<>(tokenData);
        claims.remove("access_token");
        claims.remove("refresh_token");

        String userinfoUrl = baseUrl(config) + USERINFO_PATH;
        FederationHttpResponse userinfoResponse = http.get(userinfoUrl, bearer(userToken), true);
        Map<String, Object> userinfoResult = userinfoResponse.json();
        try {
            assertFeishuOk(userinfoResult, userinfoResponse, "获取用户信息");
            data(userinfoResult, userinfoResponse).forEach(claims::put);
        } catch (ProviderException e) {
            log.warn("[federation] 飞书 user_info 获取失败，仅用令牌响应建立关联: {}", e.getMessage());
        }

        String unionId = FederationHttpResponse.pick(claims, "union_id");
        String openId = FederationHttpResponse.pick(claims, "open_id");
        String userId = FederationHttpResponse.pick(claims, "user_id");
        if (unionId == null && openId == null && userId == null) {
            throw new ProviderException("飞书返回的资料中缺少 union_id/open_id/user_id，无法建立关联");
        }
        ProviderUserInfo info = mapGenericUser(claims);
        info.setExternalId(unionId != null ? unionId : (openId != null ? openId : userId));
        info.setUnionId(unionId);
        info.setUsername(userId != null ? userId : (unionId != null ? unionId : openId));
        info.setDisplayName(FederationHttpResponse.pick(claims, "name", "en_name"));
        info.setAvatar(avatarOf(claims));
        String email = FederationHttpResponse.pick(claims, "enterprise_email");
        if (email == null) {
            email = FederationHttpResponse.pick(claims, "email");
        }
        info.setEmail(email);
        // 飞书不返回邮箱验证状态；企业邮箱由企业域控管，但这里保守地按未验证处理，
        // 需要按邮箱自动关联的租户应显式在 attribute_mapping 里映射并自行评估风险
        info.setEmailVerified(false);
        return info;
    }

    /** 飞书的头像是一个多尺寸对象，取最大的一档。 */
    private String avatarOf(Map<String, Object> claims) {
        Object avatar = claims.get("avatar");
        if (avatar instanceof Map<?, ?> map) {
            String large = FederationHttpResponse.pick(asStringMap(map), "avatar_72", "avatar_240",
                    "avatar_640", "avatar_origin");
            if (large != null) {
                return large;
            }
        }
        return FederationHttpResponse.pick(claims, "avatar_url");
    }

    @SuppressWarnings("unchecked")
    private Map<String, Object> asStringMap(Map<?, ?> map) {
        return (Map<String, Object>) map;
    }

    /** 取出飞书响应里的 {@code data} 节点。 */
    private Map<String, Object> data(Map<String, Object> result, FederationHttpResponse response) {
        Object data = result.get("data");
        if (data instanceof Map<?, ?> map) {
            return asStringMap(map);
        }
        // 应用级 token 接口的字段直接在顶层
        return result;
    }

    /** 飞书错误语义：HTTP 200 + {@code code != 0}。 */
    private void assertFeishuOk(Map<String, Object> result, FederationHttpResponse response, String stage) {
        if (!response.is2xx()) {
            throw new ProviderException("飞书" + stage + "失败，HTTP " + response.status() + ": "
                            + response.snippet(), response.status(), response.snippet(), response.endpoint());
        }
        Integer code = intOrNull(FederationHttpResponse.pick(result, "code"));
        if (code != null && code != 0) {
            String msg = FederationHttpResponse.pick(result, "msg", "error", "message");
            throw new ProviderException("飞书" + stage + "失败，code=" + code + (msg == null ? "" : " " + msg),
                    response.status(), code + (msg == null ? "" : " " + msg), response.endpoint());
        }
    }

    @Override
    public UpstreamTestResultVO verify(ProviderConfig config) {
        long startedAt = System.currentTimeMillis();
        List<UpstreamTestResultVO.Step> steps = new ArrayList<>();
        String url = baseUrl(config) + APP_TOKEN_PATH;
        try {
            Map<String, Object> body = new LinkedHashMap<>();
            body.put("app_id", config.require("appId"));
            body.put("app_secret", config.require("appSecret"));
            FederationHttpResponse response = http.postJson(url, body, jsonAcceptHeaders(), true, true);
            Map<String, Object> result = response.json();
            Integer code = intOrNull(FederationHttpResponse.pick(result, "code"));
            String msg = FederationHttpResponse.pick(result, "msg");
            boolean success = code != null && code == 0
                    && FederationHttpResponse.pick(result, "app_access_token") != null;
            steps.add(step("获取 app_access_token", success, response.latencyMs(), url, response.status(),
                    success ? "已成功获取（令牌不外显）" : code + " " + msg));
            if (success) {
                Map<String, Object> detail = new LinkedHashMap<>();
                detail.put("expire", FederationHttpResponse.pick(result, "expire"));
                detail.put("tokenObtained", true);
                return ok(startedAt, url, "凭据有效：已成功获取飞书 app_access_token", detail, steps);
            }
            return failed(startedAt, url,
                    "飞书拒绝了 app_id/app_secret（code=" + code + " " + msg + "）。"
                            + "常见原因：凭据填错、应用未发布，或国际版 Lark 需要把 baseUrl 改成 open.larksuite.com",
                    response.status(), code + " " + msg, steps);
        } catch (ProviderException e) {
            log.warn("[federation] FEISHU 自检失败: {}", e.getMessage());
            steps.add(step("自检中断", false, System.currentTimeMillis() - startedAt,
                    e.getEndpoint() == null ? url : e.getEndpoint(), e.getUpstreamStatus(), e.getMessage()));
            return failed(startedAt, e, steps);
        }
    }

    @Override
    public ProviderCatalogVO catalog() {
        List<ProviderFieldSpec> fields = new ArrayList<>();
        fields.add(text("appId", "App ID", true, "cli_a1b2c3d4e5f6g7h8",
                "飞书开放平台 → 开发者后台 → 凭证与基础信息"));
        fields.add(secret("appSecret", "App Secret", true, "••••••••",
                "落库前加密存储，任何接口都不回显明文"));
        fields.add(text("baseUrl", "开放平台域名", false, DEFAULT_BASE_URL,
                "国际版 Lark 填 https://open.larksuite.com"));
        fields.add(text("scope", "授权范围 scope", false, "contact:user.base:readonly",
                "留空表示只要基础资料；多个 scope 用空格分隔"));
        fields.add(ProviderFieldSpec.builder()
                .name("useClientIdParam").label("授权端点使用 client_id 参数").widget("switch")
                .required(false).defaultValue("false")
                .help("新版 accounts.feishu.cn 授权端点认 client_id，旧版 open.feishu.cn 认 app_id").build());
        fields.add(ProviderFieldSpec.builder()
                .name("useAccountsAuthorize").label("使用 accounts.feishu.cn 授权端点").widget("switch")
                .required(false).defaultValue("false")
                .help("开启后授权地址为 https://accounts.feishu.cn/open-apis/authen/v1/authorize").build());
        fields.add(text("authorizeUrl", "授权端点（可选覆盖）", false,
                DEFAULT_BASE_URL + "/open-apis/authen/v1/authorize", "留空则按上面两个开关推导"));
        return catalogBuilder("飞书 / Lark", "ENTERPRISE",
                "飞书扫码登录；三段式换取令牌，响应统一包一层 code/msg/data，code!=0 即失败")
                .fields(fields)
                .authorizeEndpointSample(DEFAULT_BASE_URL + "/open-apis/authen/v1/authorize?app_id=...")
                .defaultButtonText("飞书登录")
                .build();
    }
}
