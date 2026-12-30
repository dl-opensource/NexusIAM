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
 * Google 账号登录。
 *
 * <p>本质是 OIDC 特化：issuer 固定为 {@code https://accounts.google.com}，
 * 端点全部来自 Google 的发现文档，因此这里只需固定 issuer，
 * 避免管理员手填出 {@code accounts.google.com/o/oauth2/v2/auth} 这种可跳转但不返回 id_token 的地址。</p>
 */
@Component
public class GoogleProviderAdapter extends OidcProviderAdapter {

    private static final String ISSUER = "https://accounts.google.com";

    public GoogleProviderAdapter(FederationHttpClient http, FederationCache cache,
                                 UpstreamJwtVerifier jwtVerifier) {
        super(http, cache, jwtVerifier);
    }

    @Override
    public String type() {
        return "GOOGLE";
    }

    @Override
    protected String defaultScope() {
        return "openid email profile";
    }

    @Override
    protected String defaultIssuer(ProviderConfig config) {
        // 允许管理员显式覆盖（例如 Workspace 的专用域），但缺省必须是 Google 官方 issuer
        return ISSUER;
    }

    @Override
    protected boolean builtInEndpoints() {
        // 域名固定为 accounts.google.com / www.googleapis.com，不受管理员输入影响
        return true;
    }

    /**
     * Google 的端点一律取自其官方发现文档，不接受任何覆盖。
     *
     * <p>父类允许用 {@code authorizeUrl}/{@code tokenUrl} 覆盖端点，那是给自建 IdP 准备的；
     * 对 Google 开放覆盖会把授权码送到第三方地址上，因此这里显式关掉，
     * 同时也让 {@code catalog()} 声明的键与父类实际读取的键严格一致。</p>
     */
    @Override
    protected OidcMetadata metadata(ProviderConfig config) {
        return discover(ISSUER);
    }

    @Override
    public ProviderCatalogVO catalog() {
        List<ProviderFieldSpec> fields = new ArrayList<>();
        fields.add(text("clientId", "客户端 ID", true,
                "1234567890-abcdefg.apps.googleusercontent.com",
                "Google Cloud Console → API 和服务 → 凭据 → OAuth 2.0 客户端 ID（类型选「Web 应用」）"));
        fields.add(secret("clientSecret", "客户端密钥", true, "GOCSPX-xxxxxxxxxxxxxxxx",
                "落库前加密存储，任何接口都不回显明文"));
        fields.add(text("scope", "授权范围 scope", false, defaultScope(), "空格分隔"));
        fields.add(select("clientAuthMethod", "客户端认证方式", false,
                List.of("client_secret_post", "client_secret_basic"), "client_secret_post",
                "Google 两种都支持，缺省 client_secret_post"));
        fields.add(ProviderFieldSpec.builder()
                .name("pkce").label("启用 PKCE").widget("switch").required(false)
                .defaultValue("false")
                .help("公共客户端或希望防止授权码拦截时开启（S256）").build());
        fields.add(text("prompt", "prompt 参数", false, "select_account",
                "select_account 会让已登录多个 Google 账号的用户重新选择"));
        fields.add(text("extraAuthorizeParams", "附加授权参数（JSON）", false,
                "{\"hd\":\"example.com\"}", "hd 可限制只允许某个 Workspace 域名的账号登录"));
        return catalogBuilder("Google", "SOCIAL",
                "Google 账号登录（OIDC 特化，issuer 固定为 " + ISSUER + "）")
                .fields(fields)
                .supportsPkce(true)
                .authorizeEndpointSample("https://accounts.google.com/o/oauth2/v2/auth")
                .defaultButtonText("使用 Google 登录")
                .build();
    }
}
