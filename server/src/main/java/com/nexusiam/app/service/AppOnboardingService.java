package com.nexusiam.app.service;

import com.nexusiam.app.catalog.AppOnboardingCatalog;
import com.nexusiam.app.support.AppProtocol;
import com.nexusiam.app.vo.AppDetailVO;
import com.nexusiam.app.vo.AppOnboardingVO;
import com.nexusiam.common.tenant.TenantResolver;
import com.nexusiam.sso.saml.SamlIdpEndpoints;
import lombok.RequiredArgsConstructor;
import org.springframework.security.oauth2.server.authorization.settings.AuthorizationServerSettings;
import org.springframework.stereotype.Service;

import java.util.ArrayList;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;

/**
 * 组装一个应用的应用侧接入指引。
 *
 * <p><b>地址一律取自权威 bean，不在这里第二次推导。</b>OAuth2 端点取
 * {@link AuthorizationServerSettings}（授权服务器自己用的那一份，先例是
 * {@code JwtDirectTokenService}），SAML 端点取 {@link SamlIdpEndpoints}
 * （它的类注释写明了 entityID 必须由同一份配置推导）。管理接口重复推导 URL 会产生不一致：
 * 运维修改 issuer 后协议端点随之变化而指引不变，管理员按过期地址完成配置，
 * 登录在跳转时失败，而两侧配置均显示为已匹配。</p>
 *
 * <p><b>不返回密钥明文。</b>服务端存的是哈希，本来就取不回来；这里只给
 * {@code secretIssued} 布尔位，使界面能区分「公共客户端本来没有密钥」与
 * 「机密客户端的密钥弹窗已被关闭」：前者无需处理，后者只能轮换。</p>
 *
 * <p>租户隔离沿用 {@link AppService#detail(Long)}：它按当前租户取应用，跨租户的 id 直接查不到。
 * 本服务不自己查表，因此不存在第二套隔离口径。SAML 地址需要的 tenantCode 取自
 * <b>应用所属租户</b>而不是登录人的租户：平台管理员切换到其他租户查看应用时，
 * 指引里的 entityID 必须属于该租户，否则据此配置的 SP 会指向错误的 IdP。</p>
 */
@Service
@RequiredArgsConstructor
public class AppOnboardingService {

    /** 与 AppPortalService 同一口径：只有这两种发起方式才存在 IdP-Initiated 入口。 */
    private static final Set<String> IDP_CAPABLE_INITIATIONS = Set.of("IDP", "BOTH");

    private final AppService appService;
    private final AuthorizationServerSettings authorizationServerSettings;
    private final SamlIdpEndpoints samlIdpEndpoints;
    private final TenantResolver tenantResolver;

    public AppOnboardingVO onboarding(Long id) {
        AppDetailVO app = appService.detail(id);
        AppProtocol protocol = AppProtocol.parse(app.getProtocol());
        Map<String, Object> config = app.getConfig() == null ? Map.of() : app.getConfig();

        AppOnboardingVO vo = new AppOnboardingVO();
        vo.setAppId(app.getId());
        vo.setCode(app.getCode());
        vo.setName(app.getName());
        vo.setProtocol(protocol.name());
        vo.setClientId(app.getClientId());
        vo.setSecretIssued(hasText(app.getSecretFingerprint()));
        vo.setRedirectUris(app.getRedirectUris() == null ? List.of() : app.getRedirectUris());
        vo.setPostLogoutRedirectUris(app.getPostLogoutRedirectUris() == null
                ? List.of() : app.getPostLogoutRedirectUris());

        List<String> authMethods = stringList(config.get(OidcClientRegistrar.CFG_CLIENT_AUTH_METHODS));
        // 「公共客户端」的判据与 OidcClientRegistrar 一致：none 必须单独出现，
        // 所以只含 none 就是公共客户端；混用的组合在保存期已经被拒了
        boolean publicClient = authMethods.size() == 1 && "none".equalsIgnoreCase(authMethods.get(0));
        vo.setPublicClient(publicClient);

        String issuer = trimTrailingSlash(authorizationServerSettings.getIssuer());
        String tenantCode = tenantResolver.resolveById(app.getTenantId())
                .map(TenantResolver.TenantInfo::code).orElse(null);

        if (isOidcFamily(protocol)) {
            vo.setIssuer(issuer);
            vo.setScopes(stringList(config.get(OidcClientRegistrar.CFG_SCOPES)));
            vo.setGrantTypes(stringList(config.get(OidcClientRegistrar.CFG_GRANT_TYPES)));
            vo.setClientAuthenticationMethods(authMethods);
            vo.setRequireProofKey(bool(config.get(OidcClientRegistrar.CFG_REQUIRE_PROOF_KEY)));
            vo.setRequireAuthorizationConsent(bool(config.get(OidcClientRegistrar.CFG_REQUIRE_CONSENT)));
        }

        vo.setEndpoints(endpoints(protocol, issuer, tenantCode, app));
        vo.setSteps(steps(protocol, publicClient));
        vo.setTroubleshooting(AppOnboardingCatalog.troubleshooting(protocol));
        vo.setSnippets(snippets(protocol, issuer, app, publicClient));
        vo.setBlockers(blockers(protocol, issuer, app, vo));
        return vo;
    }

    // ============================== 端点 ==============================

    private List<AppOnboardingVO.Endpoint> endpoints(AppProtocol protocol, String issuer, String tenantCode,
                                                     AppDetailVO app) {
        List<AppOnboardingVO.Endpoint> list = new ArrayList<>();
        switch (protocol) {
            case OIDC, OAUTH2_PROXY -> {
                add(list, "发现文档", url(issuer, "/.well-known/openid-configuration"),
                        "填进应用侧 OIDC 库的 discovery / issuer 配置，其余端点让它自己解析");
                add(list, "授权端点", url(issuer, authorizationServerSettings.getAuthorizationEndpoint()),
                        "浏览器跳转的起点，应用侧一般不用手填");
                add(list, "令牌端点", url(issuer, authorizationServerSettings.getTokenEndpoint()),
                        "用 code 换令牌的服务端调用");
                add(list, "用户信息端点", url(issuer, authorizationServerSettings.getOidcUserInfoEndpoint()),
                        "拿 access_token 读用户资料；scope 里没有 openid 时拿不到 sub");
                add(list, "验签公钥（JWKS）", url(issuer, authorizationServerSettings.getJwkSetEndpoint()),
                        "按 kid 选 key，不要硬编码公钥");
                add(list, "登出端点", url(issuer, "/connect/logout"),
                        "RP-Initiated 登出；post_logout_redirect_uri 要在白名单里");
                add(list, "令牌 introspection", url(issuer, authorizationServerSettings.getTokenIntrospectionEndpoint()),
                        "服务端校验一张令牌是否仍然有效");
                add(list, "令牌吊销", url(issuer, authorizationServerSettings.getTokenRevocationEndpoint()),
                        "主动作废一张令牌");
                if (protocol == AppProtocol.OAUTH2_PROXY) {
                    addOauth2ProxyEndpoints(list, issuer);
                }
            }
            case API -> {
                add(list, "令牌端点", url(issuer, authorizationServerSettings.getTokenEndpoint()),
                        "grant_type=client_credentials，必须显式传 scope");
                add(list, "验签公钥（JWKS）", url(issuer, authorizationServerSettings.getJwkSetEndpoint()),
                        "资源方自行验签时用");
                add(list, "令牌 introspection", url(issuer, authorizationServerSettings.getTokenIntrospectionEndpoint()),
                        "服务端校验一张令牌是否仍然有效");
                add(list, "令牌吊销", url(issuer, authorizationServerSettings.getTokenRevocationEndpoint()),
                        "主动作废一张令牌");
            }
            case SAML2 -> {
                add(list, "IdP entityID", samlIdpEndpoints.entityId(tenantCode),
                        "这不是地址而是标识：SP 侧要逐字一致，差一个字符就不认");
                add(list, "IdP 元数据", samlIdpEndpoints.metadataUrl(tenantCode),
                        "在 SP 侧导入这个地址，entityID / SSO 地址 / 验签证书都在里面");
                add(list, "SSO 端点", samlIdpEndpoints.ssoUrl(tenantCode),
                        "SP-Initiated 登录时 AuthnRequest 发到这里");
                add(list, "SLO 端点", samlIdpEndpoints.sloUrl(tenantCode),
                        "单点登出，LogoutRequest / LogoutResponse 都走这里");
                if (idpInitiated(app)) {
                    add(list, "IdP-Initiated 入口", samlIdpEndpoints.ssoInitiateUrl(tenantCode, app.getCode()),
                            "用户从「我的应用」门户点图标直接进应用时走的地址");
                }
            }
            case CAS -> {
                add(list, "CAS 服务端根地址", url(issuer, "/cas"),
                        "多数 CAS 客户端只要这一个值，其余路径它自己拼");
                add(list, "登录端点", url(issuer, "/cas/login"),
                        "浏览器跳转的起点，带 service 参数");
                add(list, "票据校验（带属性）", url(issuer, "/cas/p3/serviceValidate"),
                        "服务端到服务端调用；要拿属性就用这一个");
                add(list, "票据校验（仅用户名）", url(issuer, "/cas/validate"),
                        "CAS 1.0 的老端点，只回用户名");
                add(list, "登出端点", url(issuer, "/cas/logout"), "结束本平台会话");
            }
            case JWT -> {
                add(list, "令牌端点", url(issuer, "/api/v1/apps/" + app.getCode() + "/jwt"),
                        "用当前浏览器会话换令牌，不是 client_credentials");
                add(list, "验签公钥（JWKS）", url(issuer, authorizationServerSettings.getJwkSetEndpoint()),
                        "按 kid 选 key，校验 iss / aud / exp");
            }
            case PROXY, FORWARD_AUTH -> add(list, "网关认证子请求端点", url(issuer, "/forward-auth/verify"),
                    "Nginx auth_request / Traefik forwardAuth 指向这里；要透传原始 host 与 path");
        }
        return list;
    }

    private void addOauth2ProxyEndpoints(List<AppOnboardingVO.Endpoint> list, String issuer) {
        add(list, "oauth2-proxy 认证判定", url(issuer, "/forward-auth/oauth2/auth"),
                "路由模式选 OAUTH2_PROXY 时网关指向这里，而不是 verify");
        add(list, "oauth2-proxy 登录起点", url(issuer, "/forward-auth/oauth2/start"), "未登录时跳这里");
        add(list, "oauth2-proxy 回调", url(issuer, "/forward-auth/oauth2/callback"), "授权码回跳地址");
    }

    // ============================== 步骤 ==============================

    private List<AppOnboardingVO.Step> steps(AppProtocol protocol, boolean publicClient) {
        List<AppOnboardingVO.Step> result = new ArrayList<>();
        for (AppOnboardingCatalog.Step step : AppOnboardingCatalog.steps(protocol, publicClient)) {
            AppOnboardingVO.Step item = new AppOnboardingVO.Step();
            item.setTitle(step.title());
            item.setDetail(step.detail());
            result.add(item);
        }
        if (protocol == AppProtocol.OAUTH2_PROXY) {
            AppOnboardingVO.Step extra = new AppOnboardingVO.Step();
            extra.setTitle("在「反向代理路由」里建 OAUTH2_PROXY 模式的路由");
            extra.setDetail("本应用同时是一个注册过的 OIDC 客户端和一条代理路由的目标："
                    + "oauth2-proxy 用上面的 client_id / 密钥走 OIDC，网关的判定走 /forward-auth/oauth2/* 三个端点。"
                    + "只配了应用没配路由，网关会因为没有任何规则命中而 fail-closed 拒绝");
            result.add(extra);
        }
        return result;
    }

    // ============================== 片段 ==============================

    private List<AppOnboardingVO.Snippet> snippets(AppProtocol protocol, String issuer,
                                                   AppDetailVO app, boolean publicClient) {
        String tokenUrl = url(issuer, authorizationServerSettings.getTokenEndpoint());
        return switch (protocol) {
            case OIDC, OAUTH2_PROXY -> List.of(snippet("token", "用 code 换令牌（curl）",
                    String.join("\n",
                            "# 浏览器走完授权后拿到的 code，只能用一次，且要与授权时的 redirect_uri 完全相同",
                            publicClient
                                    ? "# 公共客户端：不传密钥，改传 PKCE 的 code_verifier"
                                    : "# 机密客户端：-u 传 client_id:client_secret（Basic 头）",
                            "curl -s -X POST '" + tokenUrl + "' \\",
                            "  -H 'Content-Type: application/x-www-form-urlencoded' \\",
                            publicClient
                                    ? "  -d 'client_id=" + nullToPlaceholder(app.getClientId()) + "' \\"
                                    : "  -u '" + nullToPlaceholder(app.getClientId()) + ":<client_secret>' \\",
                            "  -d 'grant_type=authorization_code' \\",
                            "  -d 'code=<授权码>' \\",
                            publicClient
                                    ? "  -d 'code_verifier=<PKCE verifier>' \\"
                                    : "  -d 'redirect_uri=<与授权时逐字相同的回调地址>'")));
            case API -> List.of(snippet("token", "换访问令牌（curl）",
                    String.join("\n",
                            "# scope 必须显式传，且取本应用登记过的值：不传就换到一张没有 scope 声明的令牌",
                            "curl -s -X POST '" + tokenUrl + "' \\",
                            "  -H 'Content-Type: application/x-www-form-urlencoded' \\",
                            "  -u '" + nullToPlaceholder(app.getClientId()) + ":<client_secret>' \\",
                            "  -d 'grant_type=client_credentials' \\",
                            "  -d 'scope=" + scopeSample(app) + "'")));
            case JWT -> List.of(snippet("token", "用当前会话换令牌（curl）",
                    String.join("\n",
                            "# 这个端点认的是浏览器会话 Cookie，不是 client 凭据；",
                            "# 从浏览器开发者工具里复制 Cookie 头，或直接在页面里用 fetch(..., {credentials:'include'})",
                            "curl -s -X POST '" + url(issuer, "/api/v1/apps/" + app.getCode() + "/jwt") + "' \\",
                            "  -H 'Cookie: <浏览器里的会话 Cookie>'")));
            // SAML / CAS / 代理类协议的接入动作是「导入元数据」「改网关配置」，不是一次可复制的请求
            case SAML2, CAS, PROXY, FORWARD_AUTH -> List.of();
        };
    }

    private String scopeSample(AppDetailVO app) {
        List<String> scopes = stringList(app.getConfig() == null
                ? null : app.getConfig().get(OidcClientRegistrar.CFG_SCOPES));
        return scopes.isEmpty() ? "openid" : String.join(" ", scopes);
    }

    // ============================== 前置条件 ==============================

    /**
     * 接入前尚未满足的前置条件。
     *
     * <p>本节在配置开始前列出全部缺口。每一条都对应一个保存期不报错、但登录必然失败的缺口：
     * SAML 应用未绑定 SP、CAS 应用未绑定服务、回调白名单为空、平台未配置对外地址。</p>
     */
    private List<String> blockers(AppProtocol protocol, String issuer, AppDetailVO app, AppOnboardingVO vo) {
        List<String> list = new ArrayList<>();
        if (!hasText(issuer)) {
            list.add("平台没有配置对外地址（nexusiam.issuer 或 nexusiam.base-url），"
                    + "上面所有端点地址都拼不出来，令牌里的 iss 也会缺失。先让运维配上对外域名再接入");
        }
        if (protocol == AppProtocol.SAML2 && app.getSamlSpId() == null) {
            list.add("本应用还没绑定「SAML 服务提供方」记录：先在 SAML 服务提供方页登记 SP 的 entityID 与 ACS 地址，"
                    + "再回到应用里选上它，否则 SAML 登录发起不了");
        }
        if (protocol == AppProtocol.CAS && app.getCasServiceId() == null) {
            list.add("本应用还没绑定「CAS 服务」记录：service 参数的白名单在那条记录里，没绑定等于没有任何合法回调地址");
        }
        if (protocol.supportsRedirectUri() && vo.getRedirectUris().isEmpty()) {
            list.add("回调地址白名单是空的：授权请求会因为 redirect_uri 不匹配被直接拒绝。"
                    + "把应用侧真实使用的回调地址逐字填进应用的协议配置");
        }
        if (protocol == AppProtocol.API && (vo.getScopes() == null || vo.getScopes().isEmpty())) {
            list.add("本应用没有登记任何 scope：client_credentials 换出来的令牌会没有 scope 声明，调用开放 API 一律 401");
        }
        if (isOidcFamily(protocol) && protocol != AppProtocol.API
                && !vo.isPublicClient() && !vo.isSecretIssued()) {
            list.add("这是机密客户端但还没有签发过密钥：应用侧无法通过客户端认证。"
                    + "用「轮换密钥」生成一份，并在弹窗关闭前复制走明文");
        }
        return list;
    }

    // ============================== 内部 ==============================

    private static boolean isOidcFamily(AppProtocol protocol) {
        return protocol == AppProtocol.OIDC || protocol == AppProtocol.OAUTH2_PROXY || protocol == AppProtocol.API;
    }

    private boolean idpInitiated(AppDetailVO app) {
        String initiation = app.getSsoInitiation() == null ? "" : app.getSsoInitiation().trim().toUpperCase(Locale.ROOT);
        return IDP_CAPABLE_INITIATIONS.contains(initiation);
    }

    private static void add(List<AppOnboardingVO.Endpoint> list, String label, String url, String note) {
        AppOnboardingVO.Endpoint endpoint = new AppOnboardingVO.Endpoint();
        endpoint.setLabel(label);
        endpoint.setUrl(url);
        endpoint.setNote(note);
        list.add(endpoint);
    }

    private static AppOnboardingVO.Snippet snippet(String key, String label, String code) {
        AppOnboardingVO.Snippet item = new AppOnboardingVO.Snippet();
        item.setKey(key);
        item.setLabel(label);
        item.setCode(code);
        return item;
    }

    /** issuer 未配置时返回 null 而不是拼出一个 "null/oauth2/token"：无效地址比空地址更易导致误配置。 */
    private static String url(String issuer, String path) {
        return hasText(issuer) ? issuer + path : null;
    }

    private static String nullToPlaceholder(String value) {
        return hasText(value) ? value : "<client_id>";
    }

    private static String trimTrailingSlash(String value) {
        if (value == null) {
            return null;
        }
        String result = value.trim();
        while (result.length() > 1 && result.endsWith("/")) {
            result = result.substring(0, result.length() - 1);
        }
        return result;
    }

    private static boolean hasText(String value) {
        return value != null && !value.isBlank();
    }

    private static List<String> stringList(Object raw) {
        if (!(raw instanceof List<?> list)) {
            return List.of();
        }
        Set<String> result = new LinkedHashSet<>();
        for (Object item : list) {
            if (item != null && hasText(String.valueOf(item))) {
                result.add(String.valueOf(item).trim());
            }
        }
        return List.copyOf(result);
    }

    private static Boolean bool(Object raw) {
        return raw instanceof Boolean value ? value : null;
    }
}