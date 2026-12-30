package com.nexusiam.sso.saml;

import io.swagger.v3.oas.annotations.Operation;
import io.swagger.v3.oas.annotations.tags.Tag;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.http.CacheControl;
import org.springframework.http.MediaType;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

import java.net.URI;
import java.nio.charset.StandardCharsets;

/**
 * SAML 2.0 IdP 协议端点，路径已在 SecurityConfig 的 PUBLIC_PATHS 与 CSRF_IGNORED 中放行。
 *
 * <p>这些端点直接对浏览器说话，所以返回的不是 R&lt;T&gt; 封套：
 * 元数据是 XML，SSO/SLO 是 302 或自动提交表单，出错是可读 HTML 或 SP 能解析的失败 Response，
 * 任何情况下都不给 500。</p>
 */
@Slf4j
@Tag(name = "SAML 2.0 IdP", description = "IdP 元数据、SSO、SLO 协议端点")
@RestController
@RequestMapping("/saml2")
@RequiredArgsConstructor
public class SamlIdpController {

    private static final MediaType METADATA_MEDIA_TYPE = MediaType.parseMediaType(
            "application/samlmetadata+xml;charset=UTF-8");
    private static final MediaType HTML_MEDIA_TYPE = new MediaType(MediaType.TEXT_HTML, StandardCharsets.UTF_8);
    private static final CacheControl NO_STORE = CacheControl.noStore();

    private final SamlIdpService samlIdpService;

    // ------------------------------------------------------------------ 元数据

    @Operation(summary = "IdP 元数据（默认租户）")
    @GetMapping("/metadata")
    public ResponseEntity<byte[]> metadata() {
        return metadataOf(null);
    }

    @Operation(summary = "IdP 元数据（指定租户）")
    @GetMapping("/{tenantCode}/metadata")
    public ResponseEntity<byte[]> tenantMetadata(@PathVariable String tenantCode) {
        return metadataOf(tenantCode);
    }

    private ResponseEntity<byte[]> metadataOf(String tenantCode) {
        try {
            byte[] xml = samlIdpService.idpMetadata(tenantCode);
            return ResponseEntity.ok()
                    .contentType(METADATA_MEDIA_TYPE)
                    .cacheControl(NO_STORE)
                    .body(xml);
        } catch (RuntimeException e) {
            log.warn("生成 IdP 元数据失败(tenantCode={}): {}", tenantCode, e.getMessage());
            byte[] page = SamlBindingSupport.errorPage("IdP 元数据暂不可用",
                    "无法生成 SAML IdP 元数据。最常见的原因是还没有激活的签名密钥，"
                            + "请先在「签名密钥」中生成并激活一把 RS256 SIGNING 密钥。",
                    SamlXmlSupport.safeMessage(e))
                    .getBytes(StandardCharsets.UTF_8);
            return ResponseEntity.status(503)
                    .contentType(HTML_MEDIA_TYPE)
                    .cacheControl(NO_STORE)
                    .contentLength(page.length)
                    .header("X-Content-Type-Options", "nosniff")
                    .body(page);
        }
    }

    // ------------------------------------------------------------------ SSO

    @Operation(summary = "SSO（HTTP-Redirect 绑定，SAMLRequest 为 raw deflate + Base64）")
    @GetMapping("/sso")
    public ResponseEntity<String> ssoRedirect(HttpServletRequest http, HttpServletResponse response) {
        return apply(samlIdpService.handleSso(null, http, response, true));
    }

    @Operation(summary = "SSO（HTTP-Redirect 绑定，指定租户）")
    @GetMapping("/{tenantCode}/sso")
    public ResponseEntity<String> tenantSsoRedirect(@PathVariable String tenantCode,
                                                    HttpServletRequest http, HttpServletResponse response) {
        return apply(samlIdpService.handleSso(tenantCode, http, response, true));
    }

    @Operation(summary = "SSO（HTTP-POST 绑定，SAMLRequest 为 Base64）")
    @PostMapping("/sso")
    public ResponseEntity<String> ssoPost(HttpServletRequest http, HttpServletResponse response) {
        return apply(samlIdpService.handleSso(null, http, response, false));
    }

    @Operation(summary = "SSO（HTTP-POST 绑定，指定租户）")
    @PostMapping("/{tenantCode}/sso")
    public ResponseEntity<String> tenantSsoPost(@PathVariable String tenantCode,
                                                HttpServletRequest http, HttpServletResponse response) {
        return apply(samlIdpService.handleSso(tenantCode, http, response, false));
    }

    @Operation(summary = "IdP-Initiated SSO（无 AuthnRequest；需已登录，返回自动提交表单）")
    @GetMapping("/sso/initiate/{appCode}")
    public ResponseEntity<String> ssoInitiate(@PathVariable String appCode,
                                              HttpServletRequest http, HttpServletResponse response) {
        return apply(samlIdpService.handleIdpInitiatedSso(null, appCode, http, response));
    }

    @Operation(summary = "IdP-Initiated SSO（指定租户）")
    @GetMapping("/{tenantCode}/sso/initiate/{appCode}")
    public ResponseEntity<String> tenantSsoInitiate(@PathVariable String tenantCode,
                                                    @PathVariable String appCode,
                                                    HttpServletRequest http, HttpServletResponse response) {
        return apply(samlIdpService.handleIdpInitiatedSso(tenantCode, appCode, http, response));
    }

    // ------------------------------------------------------------------ SLO

    @Operation(summary = "SLO（HTTP-POST 绑定）")
    @PostMapping("/slo")
    public ResponseEntity<String> sloPost(HttpServletRequest http, HttpServletResponse response) {
        return apply(samlIdpService.handleSlo(null, http, response, false));
    }

    @Operation(summary = "SLO（HTTP-POST 绑定，指定租户）")
    @PostMapping("/{tenantCode}/slo")
    public ResponseEntity<String> tenantSloPost(@PathVariable String tenantCode,
                                                HttpServletRequest http, HttpServletResponse response) {
        return apply(samlIdpService.handleSlo(tenantCode, http, response, false));
    }

    @Operation(summary = "SLO（HTTP-Redirect 绑定，元数据同时公告了这条绑定）")
    @GetMapping("/slo")
    public ResponseEntity<String> sloRedirect(HttpServletRequest http, HttpServletResponse response) {
        return apply(samlIdpService.handleSlo(null, http, response, true));
    }

    @Operation(summary = "SLO（HTTP-Redirect 绑定，指定租户）")
    @GetMapping("/{tenantCode}/slo")
    public ResponseEntity<String> tenantSloRedirect(@PathVariable String tenantCode,
                                                    HttpServletRequest http, HttpServletResponse response) {
        return apply(samlIdpService.handleSlo(tenantCode, http, response, true));
    }

    // ------------------------------------------------------------------ 输出

    private ResponseEntity<String> apply(SamlHttpOutcome outcome) {
        if (outcome.kind() == SamlHttpOutcome.Kind.REDIRECT) {
            return ResponseEntity.status(302)
                    .location(URI.create(outcome.location()))
                    .cacheControl(NO_STORE)
                    .build();
        }
        return html(outcome.status(), outcome.body());
    }

    private ResponseEntity<String> html(int status, String body) {
        return ResponseEntity.status(status)
                .contentType(HTML_MEDIA_TYPE)
                .cacheControl(NO_STORE)
                .contentLength(body.getBytes(StandardCharsets.UTF_8).length)
                .header("X-Content-Type-Options", "nosniff")
                .body(body);
    }
}
