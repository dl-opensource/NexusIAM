package com.nexusiam.app;

import com.nexusiam.app.entity.AppEntity;
import com.nexusiam.app.mapper.AppMapper;
import com.nexusiam.app.service.AppService;
import com.nexusiam.app.service.OidcClientRegistrar;
import com.nexusiam.audit.AuditService;
import com.nexusiam.common.api.BizException;
import com.nexusiam.common.api.ErrorCode;
import com.nexusiam.common.event.IdentityEventPublisher;
import com.nexusiam.common.util.JsonUtils;
import com.nexusiam.crypto.DataCryptoService;
import com.nexusiam.identity.service.TenantQuotaService;
import com.nexusiam.sso.cas.mapper.CasServiceMapper;
import com.nexusiam.sso.saml.SamlSpMapper;
import com.nexusiam.sync.service.SourceConfigSecrets;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.springframework.jdbc.core.JdbcTemplate;

import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.Mockito.mock;

/**
 * 回调地址白名单规则的纯单元测试：不加载 Spring 上下文、不连数据库。
 *
 * <p>被测的这几个方法目前<b>没有生产调用方</b>。OIDC 的回跳校验由授权服务器按
 * 完整字符串比对完成，注册时通配项已被剔除，因此这里验证的通配能力在协议路径上不生效。
 * 本类全部通过不代表回调地址由这套规则校验，详见 {@code AppService.validateRedirectUri} 的注释。</p>
 */
class AppServiceRedirectUriTest {

    private AppService appService;

    @BeforeEach
    void setUp() {
        appService = new AppService(mock(AppMapper.class), mock(DataCryptoService.class),
                mock(SourceConfigSecrets.class), mock(AuditService.class),
                mock(IdentityEventPublisher.class), mock(OidcClientRegistrar.class),
                mock(JdbcTemplate.class), mock(TenantQuotaService.class),
                mock(SamlSpMapper.class), mock(CasServiceMapper.class));
    }

    @Test
    @DisplayName("精确匹配通过，未登记的地址与路径被拒绝")
    void exactMatch() {
        AppEntity app = app("https://app.example.com/callback", "https://app.example.com/silent-renew");

        assertTrue(appService.validateRedirectUri(app, "https://app.example.com/callback"));
        assertTrue(appService.validateRedirectUri(app, "https://app.example.com/silent-renew"));
        assertFalse(appService.validateRedirectUri(app, "https://app.example.com/other"));
        assertFalse(appService.validateRedirectUri(app, "https://evil.example.com/callback"));
        assertFalse(appService.validateRedirectUri(app, "https://app.example.com/callback/"));
    }

    @Test
    @DisplayName("端口必须一致")
    void portMustMatch() {
        AppEntity app = app("https://app.example.com:8443/callback");

        assertTrue(appService.validateRedirectUri(app, "https://app.example.com:8443/callback"));
        assertFalse(appService.validateRedirectUri(app, "https://app.example.com/callback"));
    }

    @Test
    @DisplayName("*.example.org 形式的主机通配按点边界匹配")
    void wildcardHostSuffix() {
        AppEntity app = app("*.example.org");

        assertTrue(appService.validateRedirectUri(app, "https://mail.example.org/callback"));
        assertTrue(appService.validateRedirectUri(app, "https://a.b.example.org/callback"));
        assertTrue(appService.validateRedirectUri(app, "https://example.org/callback"));
        assertFalse(appService.validateRedirectUri(app, "https://evil-example.org/callback"));
        assertFalse(appService.validateRedirectUri(app, "https://example.org.evil.com/callback"));
    }

    @Test
    @DisplayName("https://*.example.com/sso 形式仅主机通配，scheme 与 path 仍需一致")
    void wildcardInsideUrl() {
        AppEntity app = app("https://*.example.com/sso");

        assertTrue(appService.validateRedirectUri(app, "https://tenant-a.example.com/sso"));
        assertFalse(appService.validateRedirectUri(app, "https://tenant-a.example.com/logout"));
        assertFalse(appService.validateRedirectUri(app, "https://tenant-a.other.com/sso"));
    }

    @Test
    @DisplayName("localhost / 127.0.0.1 允许 http，其余主机强制 https")
    void loopbackAllowsHttp() {
        AppEntity app = app("http://localhost:8080/callback", "http://127.0.0.1:9000/callback",
                "https://app.example.com/callback");

        assertTrue(appService.validateRedirectUri(app, "http://localhost:8080/callback"));
        assertTrue(appService.validateRedirectUri(app, "http://127.0.0.1:9000/callback"));
        assertTrue(appService.validateRedirectUri(app, "https://app.example.com/callback"));
        assertFalse(appService.validateRedirectUri(app, "http://app.example.com/callback"));
    }

    @Test
    @DisplayName("含 fragment 的地址一律拒绝")
    void fragmentRejected() {
        AppEntity app = app("https://app.example.com/callback", "*.example.org");

        assertFalse(appService.validateRedirectUri(app, "https://app.example.com/callback#token"));
        assertFalse(appService.validateRedirectUri(app, "https://mail.example.org/callback#"));
    }

    @Test
    @DisplayName("非法输入：空地址、非 http(s) 协议、未登记白名单")
    void invalidInput() {
        AppEntity app = app("https://app.example.com/callback");

        assertFalse(appService.validateRedirectUri(app, null));
        assertFalse(appService.validateRedirectUri(app, "  "));
        assertFalse(appService.validateRedirectUri(app, "javascript:alert(1)"));
        assertFalse(appService.validateRedirectUri(app, "app.example.com/callback"));
        assertFalse(appService.validateRedirectUri(null, "https://app.example.com/callback"));
        assertFalse(appService.validateRedirectUri(appWithoutWhitelist(), "https://app.example.com/callback"));
    }

    @Test
    @DisplayName("校验失败时抛出 REDIRECT_URI_MISMATCH")
    void requireValidRedirectUriThrows() {
        AppEntity app = app("https://app.example.com/callback");

        BizException exception = assertThrows(BizException.class,
                () -> appService.requireValidRedirectUri(app, "https://evil.com/callback"));
        assertEquals(ErrorCode.REDIRECT_URI_MISMATCH, exception.getErrorCode());

        appService.requireValidRedirectUri(app, "https://app.example.com/callback");
    }

    private AppEntity app(String... redirectUris) {
        Map<String, Object> config = new LinkedHashMap<>();
        config.put(AppService.CFG_REDIRECT_URIS, List.of(redirectUris));
        return AppEntity.builder()
                .id(1L)
                .tenantId(0L)
                .code("sample-app")
                .protocol("OIDC")
                .status("ACTIVE")
                .jwtConfig(JsonUtils.toJson(config))
                .build();
    }

    private AppEntity appWithoutWhitelist() {
        return AppEntity.builder()
                .id(2L)
                .tenantId(0L)
                .code("no-uri-app")
                .protocol("SAML2")
                .status("ACTIVE")
                .build();
    }
}
