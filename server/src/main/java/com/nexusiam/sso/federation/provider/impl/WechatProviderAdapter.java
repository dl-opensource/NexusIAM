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
 * 微信开放平台网站扫码登录。
 *
 * <p>四个必须按微信文档原样处理的细节：</p>
 * <ol>
 *   <li>授权地址末尾的 {@code #wechat_redirect} 锚点是协议要求，<b>不能省</b>，
 *       省了会跳到微信的兼容提示页而不是扫码页；</li>
 *   <li>令牌端点的参数名是 {@code appid}/{@code secret}，不是
 *       {@code client_id}/{@code client_secret}；</li>
 *   <li>响应里的 {@code unionid} 才是跨应用稳定标识，<b>有就必须优先用它做关联键</b>——
 *       同一用户在同一开放平台账号下的不同应用里 openid 各不相同，用 openid 关联会把
 *       一个人建成多个账号；</li>
 *   <li>微信的业务错误是 HTTP 200 + body 里的 {@code errcode}/{@code errmsg}，
 *       只看 HTTP 状态码会把失败当成功，进而把 null 的 openid 写进库。</li>
 * </ol>
 */
@Slf4j
@Component
public class WechatProviderAdapter extends AbstractProviderAdapter {

    private static final String QR_CONNECT = "https://open.weixin.qq.com/connect/qrconnect";
    private static final String TOKEN_URL = "https://api.weixin.qq.com/sns/oauth2/access_token";
    private static final String USERINFO_URL = "https://api.weixin.qq.com/sns/userinfo";
    private static final String WECHAT_REDIRECT_ANCHOR = "#wechat_redirect";

    public WechatProviderAdapter(FederationHttpClient http) {
        super(http);
    }

    @Override
    public String type() {
        return "WECHAT";
    }

    @Override
    protected String defaultScope() {
        return "snsapi_login";
    }

    @Override
    public AuthorizePlan planAuthorize(ProviderConfig config, String redirectUri, String state, String nonce) {
        Map<String, String> params = new LinkedHashMap<>();
        params.put("appid", config.require("appId"));
        params.put("redirect_uri", redirectUri);
        params.put("response_type", "code");
        params.put("scope", config.str("scope", defaultScope()));
        params.put("state", state);
        // 锚点是微信协议的一部分，必须拼在查询串之后
        return AuthorizePlan.of(FederationHttpClient.withQuery(QR_CONNECT, params) + WECHAT_REDIRECT_ANCHOR);
    }

    @Override
    public ProviderUserInfo authenticate(ProviderConfig config, ProviderCallbackContext context) {
        Map<String, String> params = new LinkedHashMap<>();
        params.put("appid", config.require("appId"));
        params.put("secret", config.require("appSecret"));
        params.put("code", context.code());
        params.put("grant_type", "authorization_code");
        String tokenUrl = FederationHttpClient.withQuery(TOKEN_URL, params);
        FederationHttpResponse tokenResponse = http.getOnce(tokenUrl, jsonAcceptHeaders(), true);
        Map<String, Object> tokenBody = tokenResponse.json();
        assertVendorOk(tokenBody, tokenResponse, "微信");
        String accessToken = FederationHttpResponse.pick(tokenBody, "access_token");
        String openid = FederationHttpResponse.pick(tokenBody, "openid");
        String unionid = FederationHttpResponse.pick(tokenBody, "unionid");
        if (accessToken == null || openid == null) {
            throw new ProviderException("微信令牌响应缺少 access_token/openid: " + tokenResponse.snippet(),
                    tokenResponse.status(), tokenResponse.snippet(), tokenResponse.endpoint());
        }

        Map<String, Object> claims = new LinkedHashMap<>(tokenBody);
        // scope=snsapi_login 时 /sns/userinfo 才有意义；snsapi_base 调用它会返回 48001
        if (config.str("scope", defaultScope()).contains("snsapi_login")) {
            Map<String, String> userinfoParams = new LinkedHashMap<>();
            userinfoParams.put("access_token", accessToken);
            userinfoParams.put("openid", openid);
            userinfoParams.put("lang", config.str("lang", "zh_CN"));
            FederationHttpResponse userinfoResponse = http.get(
                    FederationHttpClient.withQuery(USERINFO_URL, userinfoParams), jsonAcceptHeaders(), true);
            Map<String, Object> userinfo = userinfoResponse.json();
            try {
                assertVendorOk(userinfo, userinfoResponse, "微信");
                userinfo.forEach(claims::putIfAbsent);
            } catch (ProviderException e) {
                // 拿不到资料不影响身份判定：openid/unionid 已经足够建立关联
                log.warn("[federation] 微信 /sns/userinfo 获取失败，仅用令牌响应建立关联: {}", e.getMessage());
            }
        }
        if (unionid == null) {
            unionid = FederationHttpResponse.pick(claims, "unionid");
        }

        ProviderUserInfo info = mapGenericUser(claims);
        info.setExternalId(openid);
        info.setUnionId(unionid);
        info.setUsername(unionid != null ? unionid : openid);
        info.setDisplayName(FederationHttpResponse.pick(claims, "nickname"));
        info.setAvatar(FederationHttpResponse.pick(claims, "headimgurl"));
        // 微信开放平台不返回邮箱，更不会声明邮箱已验证
        info.setEmail(null);
        info.setEmailVerified(false);
        info.setPhone(null);
        return info;
    }

    @Override
    public UpstreamTestResultVO verify(ProviderConfig config) {
        long startedAt = System.currentTimeMillis();
        List<UpstreamTestResultVO.Step> steps = new ArrayList<>();
        // 网站扫码登录用的是开放平台的 appid/secret，没有应用级 access_token 接口。
        // 这里用一个必然无效的 code 探测 /sns/oauth2/access_token：
        // appid/secret 错误会返回 40013/40125，无效 code 会返回 40029 —— 后者恰好证明凭据正确。
        Map<String, String> params = new LinkedHashMap<>();
        params.put("appid", config.require("appId"));
        params.put("secret", config.require("appSecret"));
        params.put("code", "nexusiam-credential-probe");
        params.put("grant_type", "authorization_code");
        String url = FederationHttpClient.withQuery(TOKEN_URL, params);
        try {
            FederationHttpResponse response = http.getOnce(url, jsonAcceptHeaders(), true);
            Map<String, Object> body = response.json();
            Integer errcode = intOrNull(FederationHttpResponse.pick(body, "errcode"));
            String errmsg = FederationHttpResponse.pick(body, "errmsg");
            steps.add(step("凭据探测 sns/oauth2/access_token", errcode != null && errcode == 40029,
                    response.latencyMs(), TOKEN_URL, response.status(),
                    errcode + (errmsg == null ? "" : " " + errmsg)));
            if (errcode != null && errcode == 40029) {
                Map<String, Object> detail = new LinkedHashMap<>();
                detail.put("credentialProbe", "invalid code (40029) 表示 appid/secret 已通过校验");
                return ok(startedAt, TOKEN_URL,
                        "凭据有效：微信已接受 appid/secret 并进入授权码校验环节（errcode=40029 invalid code，"
                                + "这正是探测所期望的结果）", detail, steps);
            }
            if (errcode != null && (errcode == 40013 || errcode == 40125 || errcode == 41004)) {
                return failed(startedAt, TOKEN_URL,
                        "appId 或 appSecret 无效（微信 errcode=" + errcode + "）：" + errmsg,
                        response.status(), errcode + " " + errmsg, steps);
            }
            if (errcode != null && errcode == 0) {
                return failed(startedAt, TOKEN_URL, "微信对探测用的无效授权码返回了成功，响应异常",
                        response.status(), response.snippet(), steps);
            }
            return failed(startedAt, TOKEN_URL,
                    "微信返回了无法判定的错误码 " + errcode + "，请对照微信错误码文档核对配置",
                    response.status(), errcode + " " + errmsg, steps);
        } catch (ProviderException e) {
            log.warn("[federation] WECHAT 自检失败: {}", e.getMessage());
            steps.add(step("自检中断", false, System.currentTimeMillis() - startedAt,
                    e.getEndpoint() == null ? TOKEN_URL : e.getEndpoint(), e.getUpstreamStatus(),
                    e.getMessage()));
            return failed(startedAt, e, steps);
        }
    }

    @Override
    public ProviderCatalogVO catalog() {
        List<ProviderFieldSpec> fields = new ArrayList<>();
        fields.add(text("appId", "AppID", true, "wx1234567890abcdef",
                "微信开放平台 → 管理中心 → 网站应用 → AppID"));
        fields.add(secret("appSecret", "AppSecret", true, "••••••••",
                "落库前加密存储，任何接口都不回显明文"));
        fields.add(text("scope", "授权作用域", false, defaultScope(),
                "网站扫码登录固定为 snsapi_login"));
        fields.add(select("lang", "资料语言", false, List.of("zh_CN", "zh_TW", "en"), "zh_CN", null));
        return catalogBuilder("微信开放平台", "SOCIAL",
                "微信网站应用扫码登录；unionid 优先作为关联键，errcode 语义已处理")
                .fields(fields)
                .authorizeEndpointSample(QR_CONNECT + "?appid=...&scope=snsapi_login&state=..."
                        + WECHAT_REDIRECT_ANCHOR)
                .defaultButtonText("微信扫码登录")
                .build();
    }
}
