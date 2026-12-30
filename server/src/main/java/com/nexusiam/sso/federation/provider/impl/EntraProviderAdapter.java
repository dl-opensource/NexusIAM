package com.nexusiam.sso.federation.provider.impl;

import com.nexusiam.sso.federation.provider.FederationCache;
import com.nexusiam.sso.federation.provider.FederationHttpClient;
import com.nexusiam.sso.federation.provider.ProviderConfig;
import com.nexusiam.sso.federation.provider.ProviderException;
import com.nexusiam.sso.federation.provider.UpstreamJwtVerifier;
import com.nexusiam.sso.federation.vo.ProviderCatalogVO;
import com.nexusiam.sso.federation.vo.ProviderFieldSpec;
import org.springframework.stereotype.Component;

import java.util.ArrayList;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.regex.Pattern;

/**
 * 微软 Entra ID（原 Azure AD）登录。
 *
 * <p>支持两种租户模式，二者对 id_token 校验的影响完全不同，混用会导致间歇性登录失败：</p>
 * <ul>
 *   <li><b>租户专属</b>（{@code tenantId} 是 GUID）：issuer 就是
 *       {@code https://login.microsoftonline.com/{tenantId}/v2.0}，可严格比对；</li>
 *   <li><b>多租户</b>（{@code common}/{@code organizations}/{@code consumers}）：
 *       微软签发的 id_token 里 {@code iss} 是<b>用户所属租户</b>的 GUID 形式，
 *       而不是 {@code common}。此时若沿用标准 OIDC 的严格 iss 比对，所有登录都会失败。
 *       正确做法是校验 iss 的形状（必须是 login.microsoftonline.com/{GUID}/v2.0），
 *       并在配置了 {@code allowedTenants} 时进一步校验 {@code tid} 在允许清单内。</li>
 * </ul>
 */
@Component
public class EntraProviderAdapter extends OidcProviderAdapter {

    private static final String LOGIN_HOST = "https://login.microsoftonline.com/";
    private static final List<String> MULTI_TENANT_SEGMENTS = List.of("common", "organizations", "consumers");

    /** 微软签发的租户专属 issuer 形状。 */
    private static final Pattern TENANT_ISSUER = Pattern.compile(
            "^https://login\\.microsoftonline\\.com/[0-9a-fA-F]{8}-([0-9a-fA-F]{4}-){3}[0-9a-fA-F]{12}/v2\\.0$");

    public EntraProviderAdapter(FederationHttpClient http, FederationCache cache,
                               UpstreamJwtVerifier jwtVerifier) {
        super(http, cache, jwtVerifier);
    }

    @Override
    public String type() {
        return "ENTRA";
    }

    @Override
    protected String defaultScope() {
        return "openid profile email";
    }

    /** 租户段：GUID 或 common/organizations/consumers。 */
    private String tenantSegment(ProviderConfig config) {
        String tenant = config.str("tenantId");
        if (tenant == null) {
            throw new ProviderException("上游配置缺少必填项: tenantId（Entra 租户 ID 或 common/organizations/consumers）");
        }
        String normalized = tenant.trim();
        while (normalized.endsWith("/")) {
            normalized = normalized.substring(0, normalized.length() - 1);
        }
        if (normalized.contains("/")) {
            throw new ProviderException("tenantId 非法: " + tenant + "，只能填租户 GUID 或 common/organizations/consumers");
        }
        return normalized;
    }

    private boolean multiTenant(ProviderConfig config) {
        String tenant = tenantSegment(config).toLowerCase(Locale.ROOT);
        return MULTI_TENANT_SEGMENTS.contains(tenant);
    }

    @Override
    protected String resolveIssuer(ProviderConfig config) {
        return config.str("issuer", LOGIN_HOST + tenantSegment(config) + "/v2.0");
    }

    @Override
    protected OidcMetadata metadata(ProviderConfig config) {
        String tenant = tenantSegment(config);
        String oauthBase = LOGIN_HOST + tenant + "/oauth2/v2.0/";
        return new OidcMetadata(
                resolveIssuer(config),
                config.str("authorizeUrl", oauthBase + "authorize"),
                config.str("tokenUrl", oauthBase + "token"),
                config.str("userinfoUrl", "https://graph.microsoft.com/oidc/userinfo"),
                config.str("jwksUri", LOGIN_HOST + tenant + "/discovery/v2.0/keys"));
    }

    @Override
    protected Map<String, Object> verifyIdToken(ProviderConfig config, OidcMetadata meta,
                                                String idToken, String expectedNonce) {
        String clientId = config.require("clientId");
        if (!multiTenant(config)) {
            return UpstreamJwtVerifier.toMap(jwtVerifier.verify(idToken, meta.jwksUri(),
                    config.str("clientSecret"), meta.issuer(), clientId, expectedNonce));
        }
        // 多租户模式：iss 是用户所属租户而非 common，只能校验形状 + 可选的租户白名单
        Map<String, Object> claims = UpstreamJwtVerifier.toMap(jwtVerifier.verify(idToken, meta.jwksUri(),
                config.str("clientSecret"), null, clientId, expectedNonce));
        Object issuer = claims.get("iss");
        String issuerText = issuer == null ? null : String.valueOf(issuer);
        if (issuerText == null || !TENANT_ISSUER.matcher(issuerText).matches()) {
            throw new ProviderException("id_token 的 iss 不是合法的 Entra 租户签发者: " + issuerText);
        }
        List<String> allowed = config.list("allowedTenants");
        Object tid = claims.get("tid");
        if (!allowed.isEmpty()) {
            String tidText = tid == null ? "" : String.valueOf(tid).toLowerCase(Locale.ROOT);
            boolean permitted = allowed.stream()
                    .anyMatch(item -> item.toLowerCase(Locale.ROOT).equals(tidText));
            if (!permitted) {
                throw new ProviderException("id_token 所属租户 " + tidText
                        + " 不在 allowedTenants 白名单内，已拒绝登录");
            }
        }
        return claims;
    }

    /**
     * Entra 多租户（common/organizations/consumers）的发现文档发布的是模板形式
     * {@code https://login.microsoftonline.com/{tenantid}/v2.0}，不能按严格相等判定为配置错误。
     */
    @Override
    protected boolean issuerMatches(String configured, String fromDocument) {
        if (super.issuerMatches(configured, fromDocument)) {
            return true;
        }
        return fromDocument != null && fromDocument.toLowerCase(Locale.ROOT).contains("{tenantid}");
    }

    @Override
    public ProviderCatalogVO catalog() {
        List<ProviderFieldSpec> fields = new ArrayList<>();
        fields.add(text("tenantId", "Entra 租户 ID", true, "contoso.onmicrosoft.com 的目录(租户) ID，或 common",
                "填 GUID 表示只允许该租户的成员登录；填 common/organizations/consumers 表示多租户"));
        fields.add(text("clientId", "应用程序(客户端) ID", true,
                "11111111-2222-3333-4444-555555555555", "Entra 管理中心 → 应用注册 → 概述"));
        fields.add(secret("clientSecret", "客户端密码", true, "8Q~xxxxxxxxxxxxxxxxxxxxx",
                "Entra 管理中心 → 应用注册 → 证书和密码；落库前加密存储"));
        fields.add(text("scope", "授权范围 scope", false, defaultScope(),
                "空格分隔；调用 Graph 时需要加上 User.Read"));
        fields.add(text("allowedTenants", "允许的租户 ID 白名单", false,
                "11111111-2222-3333-4444-555555555555,66666666-7777-8888-9999-000000000000",
                "仅多租户模式有意义：逗号分隔的租户 GUID，留空表示接受任意租户"));
        fields.add(text("prompt", "prompt 参数", false, "select_account",
                "select_account 让用户在多个微软账号间选择"));
        fields.add(textarea("extraAuthorizeParams", "附加授权参数（JSON）", false,
                "{\"domain_hint\":\"contoso.com\"}", "domain_hint 可直接把用户导向其所属租户的登录页"));
        fields.add(select("clientAuthMethod", "客户端认证方式", false,
                List.of("client_secret_post", "client_secret_basic"), "client_secret_post",
                "Entra 两种都支持，缺省 client_secret_post"));
        fields.add(ProviderFieldSpec.builder()
                .name("pkce").label("启用 PKCE").widget("switch").required(false)
                .defaultValue("false").help("希望防止授权码拦截时开启（S256）").build());
        fields.add(text("issuer", "签发者 issuer（主权云需修改）", false,
                "https://login.partner.microsoftonline.cn/{tenantId}/v2.0",
                "留空即按 tenantId 推导 login.microsoftonline.com 的 issuer；"
                        + "世纪互联/政务云等主权云必须显式填写"));
        fields.add(text("authorizeUrl", "授权端点覆盖", false,
                "https://login.partner.microsoftonline.cn/{tenantId}/oauth2/v2.0/authorize",
                "留空即按 tenantId 推导；仅主权云需要覆盖"));
        fields.add(text("tokenUrl", "令牌端点覆盖", false,
                "https://login.partner.microsoftonline.cn/{tenantId}/oauth2/v2.0/token",
                "留空即按 tenantId 推导；仅主权云需要覆盖"));
        fields.add(text("userinfoUrl", "用户信息端点覆盖", false, "https://graph.microsoft.com/oidc/userinfo",
                "缺省取全球云的 Graph 端点；主权云需改为其 Graph 地址"));
        fields.add(text("jwksUri", "JWKS 端点覆盖", false,
                "https://login.partner.microsoftonline.cn/{tenantId}/discovery/v2.0/keys",
                "留空即按 tenantId 推导；仅主权云需要覆盖"));
        return catalogBuilder("Microsoft Entra ID", "ENTERPRISE",
                "微软 Entra ID / Azure AD 登录，支持租户专属与 common 多租户两种模式")
                .fields(fields)
                .supportsPkce(true)
                .authorizeEndpointSample(LOGIN_HOST + "{tenantId}/oauth2/v2.0/authorize")
                .defaultButtonText("使用 Microsoft 账号登录")
                .build();
    }
}
