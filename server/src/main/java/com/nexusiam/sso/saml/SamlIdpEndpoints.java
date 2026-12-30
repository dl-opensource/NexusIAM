package com.nexusiam.sso.saml;

import lombok.RequiredArgsConstructor;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Component;

/**
 * IdP 端点地址推导。
 *
 * <p>entityID 形如 {@code https://<host>/saml2/{tenantCode}}（未带租户时为 {@code https://<host>/saml2}），
 * 与 SP 元数据里的 entityID 一样是"字符串精确匹配"的标识，因此必须由同一份配置推导，
 * 不能让协议端点与管理接口各算各的。</p>
 */
@Component
@RequiredArgsConstructor
public class SamlIdpEndpoints {

    @Value("${nexusiam.issuer:}")
    private String configuredIssuer;

    @Value("${nexusiam.base-url:http://localhost:8080}")
    private String baseUrl;

    /** 未登录时跳转的控制台登录页，redirect 参数契约由前端实现。 */
    @Value("${nexusiam.saml.login-path:/login}")
    private String loginPath;

    public String issuerRoot() {
        String root = SamlXmlSupport.hasText(configuredIssuer) ? configuredIssuer : baseUrl;
        return trimTrailingSlash(root == null ? "http://localhost:8080" : root.trim());
    }

    /**
     * 部署根地址（始终取 nexusiam.base-url，不受 issuer 覆盖影响）。
     * 协议层用它拼"原始请求完整 URL"，因为 issuer 可能带路径前缀，拼上 servlet 路径就错了。
     */
    public String publicRoot() {
        String root = SamlXmlSupport.hasText(baseUrl) ? baseUrl.trim() : "http://localhost:8080";
        return trimTrailingSlash(root);
    }

    public String entityId(String tenantCode) {
        return base(tenantCode);
    }

    public String metadataUrl(String tenantCode) {
        return base(tenantCode) + "/metadata";
    }

    public String ssoUrl(String tenantCode) {
        return base(tenantCode) + "/sso";
    }

    /**
     * IdP-Initiated SSO 入口，形如 {@code https://<host>/saml2/{tenantCode}/sso/initiate/{appCode}}。
     *
     * <p>appCode 由 {@code AppUpsertRequest} 的 {@code ^[A-Za-z0-9][A-Za-z0-9_-]{1,63}$} 约束，
     * 天然 URL-safe，因此这里不做百分号编码 —— 编码反而会让 SP 侧看到的路径与库里存的编码对不上。</p>
     */
    public String ssoInitiateUrl(String tenantCode, String appCode) {
        return base(tenantCode) + "/sso/initiate/" + appCode;
    }

    public String sloUrl(String tenantCode) {
        return base(tenantCode) + "/slo";
    }

    public String loginPath() {
        return SamlXmlSupport.hasText(loginPath) ? loginPath.trim() : "/login";
    }

    private String base(String tenantCode) {
        String root = issuerRoot();
        return SamlXmlSupport.hasText(tenantCode)
                ? root + "/saml2/" + tenantCode.trim()
                : root + "/saml2";
    }

    private static String trimTrailingSlash(String value) {
        String result = value;
        while (result.length() > 1 && result.endsWith("/")) {
            result = result.substring(0, result.length() - 1);
        }
        return result;
    }
}
