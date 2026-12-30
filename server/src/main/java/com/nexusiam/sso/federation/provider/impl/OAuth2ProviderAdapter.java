package com.nexusiam.sso.federation.provider.impl;

import com.nexusiam.sso.federation.provider.FederationCache;
import com.nexusiam.sso.federation.provider.FederationHttpClient;
import com.nexusiam.sso.federation.provider.ProviderConfig;
import com.nexusiam.sso.federation.provider.UpstreamJwtVerifier;
import com.nexusiam.sso.federation.vo.ProviderCatalogVO;
import com.nexusiam.sso.federation.vo.ProviderFieldSpec;
import org.springframework.stereotype.Component;

import java.util.ArrayList;
import java.util.List;

/**
 * 纯 OAuth2 授权码上游：不发 id_token，身份完全依赖 userinfo 端点的返回。
 *
 * <p>与 {@link OidcProviderAdapter} 的区别只有两点：端点必须由管理员显式给出
 * （没有发现文档可用），以及不强制要求 id_token。若上游<b>确实</b>发了 id_token，
 * 这里同样会验签——有签名可校验却不校验，等于把一道免费的安全检查扔掉。</p>
 */
@Component
public class OAuth2ProviderAdapter extends OidcProviderAdapter {

    public OAuth2ProviderAdapter(FederationHttpClient http, FederationCache cache,
                                 UpstreamJwtVerifier jwtVerifier) {
        super(http, cache, jwtVerifier);
    }

    @Override
    public String type() {
        return "OAUTH2";
    }

    @Override
    protected String defaultScope() {
        return "profile email";
    }

    @Override
    protected boolean requiresIdToken() {
        return false;
    }

    /** 纯 OAuth2 上游没有发现文档，端点必须由管理员配置，因此不做自动发现。 */
    @Override
    protected OidcMetadata metadata(ProviderConfig config) {
        return new OidcMetadata(
                config.str("issuer"),
                config.str("authorizeUrl"),
                config.str("tokenUrl"),
                config.str("userinfoUrl"),
                config.str("jwksUri"));
    }

    @Override
    public ProviderCatalogVO catalog() {
        List<ProviderFieldSpec> fields = new ArrayList<>();
        fields.add(text("authorizeUrl", "授权端点", true, "https://idp.example.com/oauth/authorize",
                "浏览器跳转到的授权页地址"));
        fields.add(text("tokenUrl", "令牌端点", true, "https://idp.example.com/oauth/token",
                "用授权码换 access_token 的地址"));
        fields.add(text("userinfoUrl", "用户信息端点", true, "https://idp.example.com/oauth/userinfo",
                "返回用户资料的地址；纯 OAuth2 上游靠它确定用户身份，必填"));
        fields.add(text("clientId", "客户端 ID", true, "nexusiam", null));
        fields.add(secret("clientSecret", "客户端密钥", true, "••••••••",
                "落库前加密存储，任何接口都不回显明文"));
        fields.add(select("clientAuthMethod", "客户端认证方式", false,
                List.of("client_secret_post", "client_secret_basic"), "client_secret_post", null));
        fields.add(text("scope", "授权范围 scope", false, defaultScope(), "空格分隔"));
        fields.add(text("issuer", "签发者 issuer（可选）", false, "https://idp.example.com",
                "仅当上游也返回 id_token 时用于校验 iss 声明；留空则不比对 iss"));
        fields.add(text("jwksUri", "JWKS 端点（可选）", false, "https://idp.example.com/oauth/jwks",
                "仅当上游也返回 id_token 时需要，用于验签"));
        fields.add(ProviderFieldSpec.builder()
                .name("pkce").label("启用 PKCE").widget("switch").required(false)
                .defaultValue("false").help(null).build());
        fields.add(textarea("extraAuthorizeParams", "附加授权参数（JSON）", false,
                "{\"audience\":\"https://api.example.com\"}", null));
        return catalogBuilder("OAuth2 授权码", "STANDARD",
                "标准 OAuth2 authorization_code 流程，适用于不提供 OIDC 发现文档的上游")
                .fields(fields)
                .supportsPkce(true)
                .authorizeEndpointSample("{authorizeUrl}?response_type=code&client_id=...&state=...")
                .defaultButtonText("企业账号登录")
                .build();
    }
}
