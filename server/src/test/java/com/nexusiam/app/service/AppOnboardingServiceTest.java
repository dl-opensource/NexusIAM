package com.nexusiam.app.service;

import com.nexusiam.app.vo.AppDetailVO;
import com.nexusiam.app.vo.AppOnboardingVO;
import com.nexusiam.common.tenant.TenantResolver;
import com.nexusiam.sso.saml.SamlIdpEndpoints;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.springframework.security.oauth2.server.authorization.settings.AuthorizationServerSettings;
import org.springframework.test.util.ReflectionTestUtils;

import java.lang.reflect.Field;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.ArgumentMatchers.anyLong;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.when;

/**
 * 应用侧接入指引的组装口径。
 *
 * <p>断言三件事：<b>地址只有一份推导</b>（取自授权服务器与 SAML 端点这两个权威 bean，
 * 管理接口不再自行拼接）、<b>租户取应用所属租户</b>（平台管理员切换租户查看其他租户的应用时，
 * entityID 不得变成其自身租户的）、<b>缺口提前列出</b>（未绑定 SP、回调白名单为空、未签发密钥这些
 * 保存期不报错但登录必然失败的形态，必须在配置开始前列出）。</p>
 *
 * <p>{@link AuthorizationServerSettings} 用真实构造而不是 mock：它的端点默认值就是
 * {@code SecurityConfig} 显式声明的那几个，mock 掉会使「地址是否正确」的断言退化为
 * 「打桩返回什么就断言什么」。</p>
 */
class AppOnboardingServiceTest {

    private static final long APP_ID = 11L;
    private static final long OWNING_TENANT = 7L;
    private static final String ISSUER = "https://iam.example.com";

    private final AppService appService = mock(AppService.class);
    private final TenantResolver tenantResolver = mock(TenantResolver.class);
    private final SamlIdpEndpoints samlIdpEndpoints = new SamlIdpEndpoints();
    private AuthorizationServerSettings settings;
    private AppOnboardingService service;

    @BeforeEach
    void setUp() {
        settings = AuthorizationServerSettings.builder().issuer(ISSUER).build();
        ReflectionTestUtils.setField(samlIdpEndpoints, "configuredIssuer", ISSUER);
        ReflectionTestUtils.setField(samlIdpEndpoints, "baseUrl", ISSUER);
        ReflectionTestUtils.setField(samlIdpEndpoints, "loginPath", "/login");
        when(tenantResolver.resolveById(anyLong())).thenReturn(Optional.of(
                new TenantResolver.TenantInfo(OWNING_TENANT, "acme", "Acme", "ACTIVE", false)));
        service = new AppOnboardingService(appService, settings, samlIdpEndpoints, tenantResolver);
    }

    @Test
    @DisplayName("OIDC 端点全部来自授权服务器自身的那一份设置，不是管理接口另行拼接的")
    void oidcEndpointsComeFromTheAuthorizationServerSettings() {
        given(app("OIDC", confidentialConfig()));

        AppOnboardingVO vo = service.onboarding(APP_ID);

        assertEquals(ISSUER, vo.getIssuer());
        assertEquals(ISSUER + "/.well-known/openid-configuration", url(vo, "发现文档"));
        assertEquals(ISSUER + settings.getAuthorizationEndpoint(), url(vo, "授权端点"));
        assertEquals(ISSUER + settings.getTokenEndpoint(), url(vo, "令牌端点"));
        assertEquals(ISSUER + settings.getOidcUserInfoEndpoint(), url(vo, "用户信息端点"));
        assertEquals(ISSUER + settings.getJwkSetEndpoint(), url(vo, "验签公钥（JWKS）"));
        assertEquals(ISSUER + settings.getTokenIntrospectionEndpoint(), url(vo, "令牌 introspection"));
        assertEquals(ISSUER + settings.getTokenRevocationEndpoint(), url(vo, "令牌吊销"));
    }

    @Test
    @DisplayName("issuer 带尾斜杠时不会拼出双斜杠：双斜杠的路径在 SP/网关侧常常无法匹配")
    void trailingSlashIssuerIsNormalized() {
        settings = AuthorizationServerSettings.builder().issuer(ISSUER + "///").build();
        service = new AppOnboardingService(appService, settings, samlIdpEndpoints, tenantResolver);
        given(app("OIDC", confidentialConfig()));

        assertEquals(ISSUER + "/oauth2/token", url(service.onboarding(APP_ID), "令牌端点"));
    }

    @Test
    @DisplayName("SAML 的 entityID 取应用所属租户，不是登录人当前切换到的租户")
    void samlIdentityUsesTheOwningTenantCode() {
        AppDetailVO detail = app("SAML2", Map.of());
        detail.setSamlSpId(3L);
        given(detail);

        AppOnboardingVO vo = service.onboarding(APP_ID);

        // 平台管理员可以切换到任意租户查看应用；此处若取登录人的 tenantCode，
        // 按指引配置的 SP 会指向错误的 IdP，而两侧配置均显示为已匹配
        assertEquals(ISSUER + "/saml2/acme", url(vo, "IdP entityID"));
        assertEquals(ISSUER + "/saml2/acme/metadata", url(vo, "IdP 元数据"));
        assertEquals(ISSUER + "/saml2/acme/sso", url(vo, "SSO 端点"));
        assertEquals(ISSUER + "/saml2/acme/slo", url(vo, "SLO 端点"));
    }

    @Test
    @DisplayName("IdP-Initiated 入口只在发起方式是 IDP / BOTH 时出现，SP-Only 不给一个必然失败的地址")
    void idpInitiatedEntryFollowsTheInitiationSetting() {
        AppDetailVO detail = app("SAML2", Map.of());
        detail.setSamlSpId(3L);
        detail.setSsoInitiation(" both ");
        given(detail);
        assertEquals(ISSUER + "/saml2/acme/sso/initiate/hr-portal",
                url(service.onboarding(APP_ID), "IdP-Initiated 入口"));

        detail.setSsoInitiation("SP");
        assertNull(url(service.onboarding(APP_ID), "IdP-Initiated 入口"));
    }

    @Test
    @DisplayName("认证方式只含 none 即公共客户端：步骤中不得出现「填 client_secret」")
    void publicClientIsRecognisedAndGetsPkceSteps() {
        Map<String, Object> config = new LinkedHashMap<>();
        config.put("clientAuthenticationMethods", List.of("none"));
        config.put("redirectUris", List.of("https://app.example.com/auth/callback"));
        given(app("OIDC", config));

        AppOnboardingVO vo = service.onboarding(APP_ID);

        assertTrue(vo.isPublicClient());
        assertTrue(vo.getSteps().stream().anyMatch(s -> s.getTitle().contains("PKCE")));
        // 使用公共客户端的步骤，不是机密客户端的步骤：后者会要求填写一个不存在的密钥
        assertFalse(vo.getSteps().stream().anyMatch(s -> s.getTitle().equals("填 client_id 与 client_secret")));
        assertTrue(vo.getSteps().stream().anyMatch(s -> s.getTitle().contains("不要找 client_secret")));
        // 公共客户端本来就没有密钥，不该被当成「缺前置条件」
        assertTrue(vo.getBlockers().isEmpty(), "公共客户端被误报成缺密钥: " + vo.getBlockers());
    }

    @Test
    @DisplayName("机密客户端尚未签发密钥时必须提前列出，否则应用侧无法通过客户端认证")
    void confidentialClientWithoutSecretIsBlocked() {
        AppDetailVO detail = app("OIDC", confidentialConfig());
        detail.setSecretFingerprint(null);
        given(detail);

        assertTrue(service.onboarding(APP_ID).getBlockers().stream()
                .anyMatch(text -> text.contains("轮换密钥")));
    }

    @Test
    @DisplayName("SAML 应用未绑定 SP 记录 / CAS 应用未绑定服务记录：均须在接入前拦截")
    void unboundProtocolRecordsAreReportedAsBlockers() {
        given(app("SAML2", Map.of()));
        assertTrue(service.onboarding(APP_ID).getBlockers().stream()
                .anyMatch(text -> text.contains("SAML 服务提供方")));

        given(app("CAS", Map.of()));
        assertTrue(service.onboarding(APP_ID).getBlockers().stream()
                .anyMatch(text -> text.contains("CAS 服务")));
    }

    @Test
    @DisplayName("回调白名单为空的应用：授权请求必然 redirect_uri 不匹配，须提前列出")
    void emptyRedirectWhitelistIsABlocker() {
        Map<String, Object> config = new LinkedHashMap<>(confidentialConfig());
        config.remove("redirectUris");
        AppDetailVO detail = app("OIDC", config);
        detail.setRedirectUris(List.of());
        given(detail);

        assertTrue(service.onboarding(APP_ID).getBlockers().stream()
                .anyMatch(text -> text.contains("回调地址白名单是空的")));
    }

    @Test
    @DisplayName("API 应用未登记 scope：换取的令牌不含 scope 声明，开放 API 一律 401")
    void apiWithoutScopesIsABlocker() {
        given(app("API", Map.of()));

        AppOnboardingVO vo = service.onboarding(APP_ID);

        assertTrue(vo.getBlockers().stream().anyMatch(text -> text.contains("scope")));
        // API 协议没有浏览器跳转，提供授权端点会使管理员误判需要走授权码流程
        assertNull(url(vo, "授权端点"));
        assertNotNull(url(vo, "令牌端点"));
    }

    @Test
    @DisplayName("平台未配置对外地址时端点一律为空，而不是拼出 null/oauth2/token 这类无效地址")
    void missingIssuerYieldsNullUrlsNotEmptyOnes() {
        settings = AuthorizationServerSettings.builder().build();
        service = new AppOnboardingService(appService, settings, samlIdpEndpoints, tenantResolver);
        given(app("OIDC", confidentialConfig()));

        AppOnboardingVO vo = service.onboarding(APP_ID);

        assertNull(url(vo, "令牌端点"));
        assertTrue(vo.getEndpoints().stream().noneMatch(e -> e.getUrl() != null && e.getUrl().contains("null")));
        assertTrue(vo.getBlockers().stream().anyMatch(text -> text.contains("对外地址")));
    }

    @Test
    @DisplayName("OAUTH2_PROXY 既是注册客户端又是代理目标：两套端点都要给")
    void oauth2ProxyGetsBothCredentialAndGatewayEndpoints() {
        given(app("OAUTH2_PROXY", confidentialConfig()));

        AppOnboardingVO vo = service.onboarding(APP_ID);

        assertNotNull(url(vo, "令牌端点"));
        assertEquals(ISSUER + "/forward-auth/oauth2/auth", url(vo, "oauth2-proxy 认证判定"));
        assertEquals(ISSUER + "/forward-auth/oauth2/start", url(vo, "oauth2-proxy 登录起点"));
        assertEquals(ISSUER + "/forward-auth/oauth2/callback", url(vo, "oauth2-proxy 回调"));
        assertTrue(vo.getSteps().stream().anyMatch(s -> s.getTitle().contains("反向代理路由")));
    }

    @Test
    @DisplayName("代理类协议只给 verify 端点，并说明判定是 fail-closed 的")
    void forwardAuthPointsAtVerifyAndSaysFailClosed() {
        given(app("FORWARD_AUTH", Map.of()));

        AppOnboardingVO vo = service.onboarding(APP_ID);

        assertEquals(ISSUER + "/forward-auth/verify", url(vo, "网关认证子请求端点"));
        assertTrue(vo.getTroubleshooting().stream().anyMatch(text -> text.contains("fail-closed")));
        assertTrue(vo.getSnippets().isEmpty(), "网关配置变更不是一次可复制的请求，提供片段等于给出虚构内容");
    }

    @Test
    @DisplayName("JWT 直发的片段用会话 Cookie，且明说它不是 access_token")
    void jwtSnippetUsesTheSessionNotClientCredentials() {
        given(app("JWT", Map.of()));

        AppOnboardingVO vo = service.onboarding(APP_ID);

        assertEquals(ISSUER + "/api/v1/apps/hr-portal/jwt", url(vo, "令牌端点"));
        String code = vo.getSnippets().get(0).getCode();
        assertTrue(code.contains("Cookie"));
        assertFalse(code.contains("client_credentials"));
        assertTrue(vo.getTroubleshooting().stream().anyMatch(text -> text.contains("不是 access_token")));
    }

    @Test
    @DisplayName("指引里没有密钥明文字段，只有「是否签发过」的布尔位")
    void responseCarriesNoSecretMaterial() {
        AppDetailVO detail = app("OIDC", confidentialConfig());
        detail.setClientSecret("this-must-never-leak");
        detail.setSecretFingerprint("SHA256:abc");
        given(detail);

        AppOnboardingVO vo = service.onboarding(APP_ID);

        assertTrue(vo.isSecretIssued());
        for (Field field : AppOnboardingVO.class.getDeclaredFields()) {
            String name = field.getName().toLowerCase();
            assertFalse(name.contains("secret") && !name.equals("secretissued"),
                    "指引 VO 上出现了密钥字段: " + field.getName());
        }
        assertFalse(vo.toString().contains("this-must-never-leak"));
    }

    // ============================== 夹具 ==============================

    private void given(AppDetailVO detail) {
        when(appService.detail(APP_ID)).thenReturn(detail);
    }

    private static Map<String, Object> confidentialConfig() {
        Map<String, Object> config = new LinkedHashMap<>();
        config.put("clientAuthenticationMethods", List.of("client_secret_basic"));
        config.put("grantTypes", List.of("authorization_code", "refresh_token"));
        config.put("scopes", List.of("openid", "profile", "email"));
        config.put("requireProofKey", Boolean.FALSE);
        config.put("requireAuthorizationConsent", Boolean.TRUE);
        config.put("redirectUris", List.of("https://app.example.com/oidc/callback"));
        return config;
    }

    private static AppDetailVO app(String protocol, Map<String, Object> config) {
        AppDetailVO detail = new AppDetailVO();
        detail.setId(APP_ID);
        detail.setTenantId(OWNING_TENANT);
        detail.setCode("hr-portal");
        detail.setName("人事系统");
        detail.setProtocol(protocol);
        detail.setClientId("hr-portal-client");
        detail.setSecretFingerprint("SHA256:abc");
        detail.setConfig(config);
        detail.setRedirectUris(List.of("https://app.example.com/oidc/callback"));
        detail.setPostLogoutRedirectUris(List.of("https://app.example.com/"));
        return detail;
    }

    /**
     * 先定位该行，再取它的 url。
     *
     * <p>不能写成 {@code .map(Endpoint::getUrl).findFirst()}：端点存在但地址为空是本平台未配置对外地址时的
     * 正常形态，而 {@code Stream.findFirst} 遇到 null 元素会抛 NPE，把「地址为空」误报为夹具错误。</p>
     */
    private static String url(AppOnboardingVO vo, String label) {
        return vo.getEndpoints().stream()
                .filter(e -> label.equals(e.getLabel()))
                .findFirst()
                .map(AppOnboardingVO.Endpoint::getUrl)
                .orElse(null);
    }
}