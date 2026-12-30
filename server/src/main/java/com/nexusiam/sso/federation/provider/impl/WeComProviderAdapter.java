package com.nexusiam.sso.federation.provider.impl;

import com.nexusiam.common.util.CodecUtils;
import com.nexusiam.sso.federation.provider.AbstractProviderAdapter;
import com.nexusiam.sso.federation.provider.AuthorizePlan;
import com.nexusiam.sso.federation.provider.FederationCache;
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

import java.time.Duration;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/**
 * 企业微信扫码登录（自建应用 / CorpApp）。
 *
 * <p>与其它厂商最大的不同：企业微信先用 corpid+corpsecret 换一个<b>企业级</b> access_token，
 * 再用这个 token 加扫码得到的 code 去换 userid，最后用 userid 取成员详情。
 * 三步都是 HTTP 200 + {@code errcode} 语义，只看状态码会把失败当成功。</p>
 *
 * <p>企业级 access_token 带 TTL 缓存（提前 5 分钟过期）：企业微信对 gettoken 有频控，
 * 且高并发登录时每个请求都去换一次 token 会直接被限流。</p>
 */
@Slf4j
@Component
public class WeComProviderAdapter extends AbstractProviderAdapter {

    private static final String WWLOGIN_URL = "https://login.work.weixin.qq.com/wwlogin/sso/login";
    private static final String GET_TOKEN_URL = "https://qyapi.weixin.qq.com/cgi-bin/gettoken";
    private static final String GET_USERINFO_URL = "https://qyapi.weixin.qq.com/cgi-bin/auth/getuserinfo";
    private static final String USER_GET_URL = "https://qyapi.weixin.qq.com/cgi-bin/user/get";
    private static final String GET_USERDETAIL_URL = "https://qyapi.weixin.qq.com/cgi-bin/auth/getuserdetail";

    /** 企业级 token 缓存的提前失效余量，避免用到临过期的 token。 */
    private static final long TOKEN_EXPIRY_MARGIN_SECONDS = 300L;

    /** 上游未返回 expires_in 时的保守缓存时长（企业微信文档给的是 7200 秒）。 */
    private static final long DEFAULT_TOKEN_TTL_SECONDS = 3600L;

    private final FederationCache cache;

    public WeComProviderAdapter(FederationHttpClient http, FederationCache cache) {
        super(http);
        this.cache = cache;
    }

    @Override
    public String type() {
        return "WECOM";
    }

    @Override
    protected String defaultScope() {
        // 企业微信的 wwlogin 不使用 scope；需要手机号等私密信息时用 snsapi_privateinfo
        return "snsapi_base";
    }

    @Override
    public AuthorizePlan planAuthorize(ProviderConfig config, String redirectUri, String state, String nonce) {
        Map<String, String> params = new LinkedHashMap<>();
        params.put("login_type", config.str("loginType", "CorpApp"));
        params.put("appid", config.require("corpId"));
        String agentId = config.str("agentId");
        if (agentId != null) {
            params.put("agentid", agentId);
        }
        params.put("redirect_uri", redirectUri);
        params.put("state", state);
        params.put("lang", config.str("lang", "zh"));
        String scope = config.str("scope");
        if (scope != null) {
            params.put("scope", scope);
        }
        return AuthorizePlan.of(FederationHttpClient.withQuery(WWLOGIN_URL, params));
    }

    /** 企业级 access_token，按上游给出的 expires_in 提前 5 分钟失效后缓存。 */
    private String corpAccessToken(ProviderConfig config) {
        String corpId = config.require("corpId");
        String corpSecret = config.require("corpSecret");
        String cacheKey = tokenCacheKey(corpId, corpSecret);
        Object cached = cache.peek(cacheKey);
        if (cached instanceof String token && !token.isBlank()) {
            return token;
        }
        return fetchCorpAccessToken(config, corpId, corpSecret);
    }

    private String tokenCacheKey(String corpId, String corpSecret) {
        return "wecom:token:" + CodecUtils.sha256Hex(corpId + ":" + corpSecret);
    }

    private String fetchCorpAccessToken(ProviderConfig config, String corpId, String corpSecret) {
        Map<String, String> params = new LinkedHashMap<>();
        params.put("corpid", corpId);
        params.put("corpsecret", corpSecret);
        String url = FederationHttpClient.withQuery(GET_TOKEN_URL, params);
        FederationHttpResponse response = http.getOnce(url, jsonAcceptHeaders(), true);
        Map<String, Object> body = response.json();
        assertVendorOk(body, response, "企业微信");
        String token = FederationHttpResponse.pick(body, "access_token");
        if (token == null) {
            throw new ProviderException("企业微信未返回 access_token: " + response.snippet(),
                    response.status(), response.snippet(), response.endpoint());
        }
        Integer expiresIn = intOrNull(FederationHttpResponse.pick(body, "expires_in"));
        long ttlSeconds = expiresIn == null ? DEFAULT_TOKEN_TTL_SECONDS
                : Math.max(60L, expiresIn - TOKEN_EXPIRY_MARGIN_SECONDS);
        cache.put(tokenCacheKey(corpId, corpSecret), token, Duration.ofSeconds(ttlSeconds));
        return token;
    }

    @Override
    public ProviderUserInfo authenticate(ProviderConfig config, ProviderCallbackContext context) {
        String accessToken = corpAccessToken(config);

        Map<String, String> params = new LinkedHashMap<>();
        params.put("access_token", accessToken);
        params.put("code", context.code());
        FederationHttpResponse infoResponse = http.getOnce(
                FederationHttpClient.withQuery(GET_USERINFO_URL, params), jsonAcceptHeaders(), true);
        Map<String, Object> infoBody = infoResponse.json();
        assertVendorOk(infoBody, infoResponse, "企业微信");
        String userid = FederationHttpResponse.pick(infoBody, "userid", "UserId");
        String openid = FederationHttpResponse.pick(infoBody, "openid", "OpenId");
        String userTicket = FederationHttpResponse.pick(infoBody, "user_ticket");
        if (userid == null && openid == null) {
            throw new ProviderException("企业微信未返回 userid/openid：该成员可能不属于本企业，"
                    + "或未在应用的可见范围内。上游原文: " + infoResponse.snippet(),
                    infoResponse.status(), infoResponse.snippet(), infoResponse.endpoint());
        }

        Map<String, Object> claims = new LinkedHashMap<>(infoBody);
        if (userid != null) {
            Map<String, String> detailParams = new LinkedHashMap<>();
            detailParams.put("access_token", accessToken);
            detailParams.put("userid", userid);
            FederationHttpResponse detailResponse = http.get(
                    FederationHttpClient.withQuery(USER_GET_URL, detailParams), jsonAcceptHeaders(), true);
            Map<String, Object> detail = detailResponse.json();
            try {
                assertVendorOk(detail, detailResponse, "企业微信");
                detail.forEach(claims::putIfAbsent);
            } catch (ProviderException e) {
                // 应用没有「读取成员」权限时详情接口会报 60011，但 userid 已经足够建立关联
                log.warn("[federation] 企业微信成员详情获取失败，仅用 userid 建立关联: {}", e.getMessage());
            }
        }
        if (userTicket != null) {
            Map<String, Object> ticketBody = new LinkedHashMap<>();
            ticketBody.put("user_ticket", userTicket);
            Map<String, String> ticketParams = new LinkedHashMap<>();
            ticketParams.put("access_token", accessToken);
            FederationHttpResponse privateResponse = http.postJson(
                    FederationHttpClient.withQuery(GET_USERDETAIL_URL, ticketParams), ticketBody,
                    jsonAcceptHeaders(), true, false);
            Map<String, Object> privateInfo = privateResponse.json();
            try {
                assertVendorOk(privateInfo, privateResponse, "企业微信");
                privateInfo.forEach(claims::putIfAbsent);
            } catch (ProviderException e) {
                // 未申请 snsapi_privateinfo 授权时该接口不可用，属正常情况
                log.debug("[federation] 企业微信私密信息获取失败（可能未使用 snsapi_privateinfo）: {}",
                        e.getMessage());
            }
        }

        ProviderUserInfo info = mapGenericUser(claims);
        info.setExternalId(userid != null ? userid : openid);
        info.setUnionId(null);
        info.setUsername(userid);
        info.setDisplayName(FederationHttpResponse.pick(claims, "name"));
        info.setAvatar(FederationHttpResponse.pick(claims, "avatar", "thumb_avatar"));
        info.setPhone(FederationHttpResponse.pick(claims, "mobile"));
        String email = FederationHttpResponse.pick(claims, "biz_mail");
        if (email == null) {
            email = FederationHttpResponse.pick(claims, "email");
        }
        info.setEmail(email);
        // 企业微信不声明邮箱验证状态；企业邮箱由企业自行管理，保守按未验证处理
        info.setEmailVerified(false);
        return info;
    }

    @Override
    public UpstreamTestResultVO verify(ProviderConfig config) {
        long startedAt = System.currentTimeMillis();
        List<UpstreamTestResultVO.Step> steps = new ArrayList<>();
        try {
            String corpId = config.require("corpId");
            String accessToken = fetchCorpAccessToken(config, corpId, config.require("corpSecret"));
            steps.add(step("获取企业 access_token", true, System.currentTimeMillis() - startedAt,
                    GET_TOKEN_URL, 200, "已成功获取（令牌不外显）"));
            Map<String, Object> detail = new LinkedHashMap<>();
            detail.put("tokenObtained", true);
            String agentId = config.str("agentId");
            if (agentId != null) {
                // 同时确认 agentId 有效：用企业 token 取一次应用信息
                Map<String, String> params = new LinkedHashMap<>();
                params.put("access_token", accessToken);
                params.put("agentid", agentId);
                long agentStart = System.currentTimeMillis();
                FederationHttpResponse agentResponse = http.getOnce(FederationHttpClient.withQuery(
                        "https://qyapi.weixin.qq.com/cgi-bin/agent/get", params), jsonAcceptHeaders(), true);
                Map<String, Object> agentBody = agentResponse.json();
                Integer errcode = intOrNull(FederationHttpResponse.pick(agentBody, "errcode"));
                String errmsg = FederationHttpResponse.pick(agentBody, "errmsg");
                boolean agentOk = errcode != null && errcode == 0;
                steps.add(step("校验 agentId", agentOk, System.currentTimeMillis() - agentStart,
                        "https://qyapi.weixin.qq.com/cgi-bin/agent/get", agentResponse.status(),
                        agentOk ? "应用可见，名称 " + FederationHttpResponse.pick(agentBody, "name")
                                : errcode + " " + errmsg));
                if (!agentOk) {
                    return failed(startedAt, "https://qyapi.weixin.qq.com/cgi-bin/agent/get",
                            "corpId/corpSecret 有效，但 agentId=" + agentId + " 校验失败（errcode="
                                    + errcode + " " + errmsg + "）",
                            agentResponse.status(), errcode + " " + errmsg, steps);
                }
                detail.put("agentName", FederationHttpResponse.pick(agentBody, "name"));
            }
            return ok(startedAt, GET_TOKEN_URL, "凭据有效：已成功获取企业微信 access_token"
                    + (agentId == null ? "（未配置 agentId，跳过应用校验）" : "，且 agentId 校验通过"),
                    detail, steps);
        } catch (ProviderException e) {
            log.warn("[federation] WECOM 自检失败: {}", e.getMessage());
            steps.add(step("自检中断", false, System.currentTimeMillis() - startedAt,
                    e.getEndpoint() == null ? GET_TOKEN_URL : e.getEndpoint(), e.getUpstreamStatus(),
                    e.getMessage()));
            UpstreamTestResultVO result = failed(startedAt, e, steps);
            String upstream = e.getUpstreamMessage();
            if (upstream != null && (upstream.contains("40001") || upstream.contains("40013"))) {
                result.setMessage("corpId 或 corpSecret 无效（企业微信 40001=secret 错误，40013=corpid 错误）");
            }
            return result;
        }
    }

    @Override
    public ProviderCatalogVO catalog() {
        List<ProviderFieldSpec> fields = new ArrayList<>();
        fields.add(text("corpId", "企业 ID（corpid）", true, "ww1234567890abcdef",
                "企业微信管理后台 → 我的企业 → 企业信息 → 企业ID"));
        fields.add(secret("corpSecret", "应用 Secret（corpsecret）", true, "••••••••",
                "企业微信管理后台 → 应用管理 → 自建应用 → Secret；落库前加密存储"));
        fields.add(text("agentId", "应用 AgentId", false, "1000002",
                "自建应用的 AgentId；填写后自检会一并校验该应用是否可见"));
        fields.add(select("loginType", "登录类型", false, List.of("CorpApp", "ServiceApp"), "CorpApp",
                "自建应用选 CorpApp，第三方服务商应用选 ServiceApp"));
        fields.add(select("scope", "授权范围", false, List.of("snsapi_base", "snsapi_privateinfo"),
                "snsapi_base", "snsapi_privateinfo 可额外取得手机号/邮箱等私密信息，需在应用里申请"));
        fields.add(select("lang", "扫码页语言", false, List.of("zh", "en"), "zh", null));
        return catalogBuilder("企业微信", "ENTERPRISE",
                "企业微信扫码登录；先换企业级 access_token，再用 code 换 userid，最后取成员详情")
                .fields(fields)
                .authorizeEndpointSample(WWLOGIN_URL + "?login_type=CorpApp&appid={corpId}&agentid=...&state=...")
                .defaultButtonText("企业微信登录")
                .build();
    }
}
