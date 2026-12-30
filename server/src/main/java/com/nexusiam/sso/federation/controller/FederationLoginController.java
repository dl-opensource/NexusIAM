package com.nexusiam.sso.federation.controller;

import com.nexusiam.common.api.BizException;
import com.nexusiam.common.api.R;
import com.nexusiam.common.util.IpUtils;
import com.nexusiam.sso.federation.dto.LinkAccountRequest;
import com.nexusiam.sso.federation.service.FederationHtmlPages;
import com.nexusiam.sso.federation.service.FederationLoginService;
import com.nexusiam.sso.federation.service.FederationOutcome;
import com.nexusiam.sso.federation.service.FederationRateLimitedException;
import com.nexusiam.sso.federation.service.SamlSpMetadataService;
import com.nexusiam.sso.federation.vo.PublicProviderVO;
import com.nexusiam.sso.saml.SamlBindingSupport;
import com.nexusiam.sso.saml.SamlConstants;
import com.nexusiam.sso.saml.SamlXmlSupport;
import io.swagger.v3.oas.annotations.Operation;
import io.swagger.v3.oas.annotations.Parameter;
import io.swagger.v3.oas.annotations.tags.Tag;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.http.CacheControl;
import org.springframework.http.HttpHeaders;
import org.springframework.http.MediaType;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.ModelAttribute;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;

import java.net.URI;
import java.nio.charset.StandardCharsets;
import java.util.List;

/**
 * 上游联邦登录的浏览器端点，路径已在 SecurityConfig 的 PUBLIC_PATHS 与 CSRF_IGNORED 中放行。
 *
 * <p>除了 {@code /providers}（给登录页的 JS 用，返回 R&lt;T&gt; 封套），其余端点都直接对浏览器说话：
 * 成功是 302，失败是一段可读 HTML。任何情况下都不给 JSON、不给 500 白页——
 * 用户看到的必须是「为什么登不进去、下一步该做什么」。</p>
 *
 * <p>{@code /link} 是 {@code FIRST_LOGIN_MANUAL} 策略下的账号认领表单，一次性令牌走 HttpOnly Cookie
 * 而不是 query 参数，避免它落进访问日志和 Referer。</p>
 *
 * <p>SAML 上游的回调是 {@code POST}：HTTP-POST 绑定在规范里的定义就是「自动提交一个带隐藏字段的
 * 表单」，不是 302，所以这里不能只留 GET。两个回调端点合并为同一个服务方法，
 * 目的是让 state 消费、租户钉定、关联策略、审计这些安全边界只有一份实现。</p>
 */
@Slf4j
@Tag(name = "上游联邦登录", description = "OIDC/OAuth2/厂商扫码/SAML 等上游登录方式的浏览器端点：发起、回调、元数据与账号认领")
@RestController
@RequestMapping("/sso/upstream")
@RequiredArgsConstructor
public class FederationLoginController {

    private static final MediaType HTML_MEDIA_TYPE = new MediaType(MediaType.TEXT_HTML, StandardCharsets.UTF_8);
    private static final MediaType SAML_METADATA_MEDIA_TYPE = MediaType.parseMediaType(
            "application/samlmetadata+xml;charset=UTF-8");
    private static final CacheControl NO_STORE = CacheControl.noStore();

    private final FederationLoginService federationLoginService;
    private final SamlSpMetadataService samlSpMetadataService;

    @Operation(summary = "登录页可展示的上游登录方式；只含渲染按钮所需的展示字段，不含任何配置")
    @GetMapping("/providers")
    public R<List<PublicProviderVO>> providers(
            @Parameter(description = "租户编码，缺省用默认租户") @RequestParam(required = false) String tenant) {
        return R.ok(federationLoginService.providers(tenant));
    }

    @Operation(summary = "发起上游登录：签发一次性 state 并 302 到上游授权页")
    @GetMapping("/{code}/authorize")
    public ResponseEntity<String> authorize(
            @PathVariable("code") String idpCode,
            @Parameter(description = "登录成功后的回跳地址，只允许站内相对路径或白名单主机")
            @RequestParam(required = false) String redirect,
            @RequestParam(required = false) String tenant,
            HttpServletRequest http) {
        return apply(federationLoginService.authorize(tenant, idpCode, redirect, http));
    }

    @Operation(summary = "上游回调（GET）：OIDC/OAuth2 授权码与 CAS 服务票据")
    @GetMapping("/{code}/callback")
    public ResponseEntity<String> callback(
            @PathVariable("code") String idpCode,
            @Parameter(description = "OAuth2/OIDC 授权码") @RequestParam(required = false) String code,
            @Parameter(description = "发起时签发的一次性 state") @RequestParam(required = false) String state,
            @Parameter(description = "CAS 类上游的服务票据") @RequestParam(required = false) String ticket,
            @RequestParam(name = "error", required = false) String error,
            @RequestParam(name = "error_description", required = false) String errorDescription,
            HttpServletRequest http, HttpServletResponse response) {
        // GET 回调没有租户段（OIDC/OAuth2/CAS 靠各自按租户配的 client 凭据定受众），传 null
        return apply(federationLoginService.callback(idpCode, null, code, state, ticket, null,
                error, errorDescription, http, response));
    }

    /**
     * 上游回调（SAML HTTP-POST 绑定）：浏览器自动提交过来的表单，字段名由 SAML 规范定死。
     *
     * <p>{@code RelayState} 就是本站发起时送出的 state：SAML 里它的语义是「上游原样回送的
     * 不透明字符串」，与 OIDC 的 state 等价，因此复用同一参数。</p>
     *
     * <p>两个参数都允许缺失：少了它们要的是可读的错误页，而不是 Spring 的 400 白页，
     * 具体的拒处理由服务层统一完成。</p>
     *
     * <p><b>路径里必须带租户段</b>：{@code nxi_upstream_idp.code} 只在租户内唯一，两个租户可以有
     * 同一个 code；而断言的 {@code Destination}/{@code Recipient}/{@code Audience} 是被签名覆盖的字符串，
     * 只由 code 推导的 ACS 会让两边拿到完全相同的值，断言的租户归属就只剩 state 一个因子。
     * 租户进了路径，被投给另一个租户时 {@code Destination} 比对当场失败；服务层还会再校一次
     * 路径租户与 state 租户是否一致。这一族地址由 {@code SamlUpstreamEndpoints} 单处推导，
     * 与下面那个元数据端点必须同步改动。</p>
     */
    @Operation(summary = "上游回调（POST）：SAML 断言消费地址（ACS），路径带租户段")
    @PostMapping("/{tenantCode}/{code}/callback")
    public ResponseEntity<String> samlCallback(
            @Parameter(description = "租户编码，与登记到上游 IdP 的 ACS 里那一段一致")
            @PathVariable("tenantCode") String tenantCode,
            @PathVariable("code") String idpCode,
            @Parameter(description = "Base64 编码的 SAMLResponse")
            @RequestParam(name = SamlConstants.PARAM_SAML_RESPONSE, required = false) String samlResponse,
            @Parameter(description = "发起时签发的 state，SAML 下由 RelayState 携带")
            @RequestParam(name = SamlConstants.PARAM_RELAY_STATE, required = false) String relayState,
            HttpServletRequest http, HttpServletResponse response) {
        return apply(federationLoginService.callback(idpCode, tenantCode, null, relayState, null,
                samlResponse, null, null, http, response));
    }

    /**
     * 本平台作为 SP 的元数据，供上游 IdP 导入。
     *
     * <p>失败时返回可读 HTML 而不是 XML，跟 IdP 元数据端点保持一致；管理员直接在浏览器里
     * 打开这个地址时，看到的必须是「下一步该做什么」。</p>
     *
     * <p>租户同样在路径里，不再靠 {@code ?tenant=}：服务端来拉元数据时不带登录态，
     * 漏一个查询参数就会拉到默认租户的内容，而且拉到的是一份结构完全合法的元数据，
     * 要到第一次真实登录才以 audience 不匹配的形式暴露。路径里没有租户段就没有租户可解，
     * 这一类错从构造上消失。</p>
     */
    @Operation(summary = "SP 元数据（SAML 上游用它导入本平台），路径带租户段")
    @GetMapping("/{tenantCode}/{code}/saml/metadata")
    public ResponseEntity<byte[]> samlMetadata(
            @Parameter(description = "租户编码") @PathVariable("tenantCode") String tenantCode,
            @PathVariable("code") String idpCode,
            HttpServletRequest http) {
        try {
            return ResponseEntity.ok()
                    .contentType(SAML_METADATA_MEDIA_TYPE)
                    .cacheControl(NO_STORE)
                    .body(samlSpMetadataService.metadataXml(tenantCode, idpCode, IpUtils.clientIp(http)));
        } catch (FederationRateLimitedException e) {
            // 必须排在 BizException 之前：它是 BizException 的子类，而下面那个分支会把一切业务错误判成 404
            return metadataError(429, "SP 元数据请求过于频繁",
                    "同一个来源拉取 SP 元数据的次数过于频繁，已临时拦下。元数据只在登记与密钥轮换时需要拉取，"
                            + "请稍后再试；持续需要拉取说明上游的集成方式不对。"
                            + "本次建议等待 " + Math.max(1L, e.retryAfter().getSeconds()) + " 秒。", e,
                    Math.max(1L, e.retryAfter().getSeconds()));
        } catch (BizException e) {
            // 记录不存在 / 类型不是 SAML：这些是永久错误，返回 404 而不是沿用 IdP 端点的 503
            return metadataError(404, "SP 元数据不可用",
                    "找不到对应的 SAML 上游身份源，或它的类型不是 SAML。"
                            + "请核对地址里的租户与身份源编码。", e);
        } catch (RuntimeException e) {
            return metadataError(503, "SP 元数据暂不可用",
                    "无法生成 SAML SP 元数据。最常见的原因是该租户还没有激活的签名密钥，"
                            + "请先在「签名密钥」中生成并激活一把 RS256 SIGNING 密钥。", e);
        }
    }

    @Operation(summary = "账号认领表单（FIRST_LOGIN_MANUAL）；令牌从 HttpOnly Cookie 读取")
    @GetMapping("/link")
    public ResponseEntity<String> claimPage(HttpServletRequest http) {
        return apply(federationLoginService.claimPage(FederationLoginService.linkTokenFrom(http), http));
    }

    @Operation(summary = "提交账号认领：校验平台口令 → 建立关联 → 完成登录")
    @PostMapping("/link")
    public ResponseEntity<String> claim(@ModelAttribute LinkAccountRequest request,
                                        HttpServletRequest http, HttpServletResponse response) {
        return apply(federationLoginService.claim(request,
                FederationLoginService.linkTokenFrom(http), http, response));
    }

    // ------------------------------------------------------------------ 输出

    private ResponseEntity<String> apply(FederationOutcome outcome) {
        if (outcome.kind() == FederationOutcome.Kind.REDIRECT) {
            URI location;
            try {
                location = URI.create(outcome.location());
            } catch (IllegalArgumentException e) {
                log.warn("[federation] 回跳地址无法解析为 URI: {}", outcome.location());
                return html(400, com.nexusiam.sso.federation.service.FederationHtmlPages.error(
                        "无法跳转", "登录已完成，但回跳地址无法解析，请手动返回应用。",
                        outcome.location()));
            }
            return ResponseEntity.status(302)
                    .location(location)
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

    private ResponseEntity<byte[]> metadataError(int status, String title, String message, RuntimeException e) {
        return metadataError(status, title, message, e, null);
    }

    /**
     * 渲染元数据端点的失败页。
     *
     * @param retryAfterSeconds 限流时递给客户端的等待秒数；其余失败传 null，
     *                          因为 404/503 没有任何理由让调用方按一个固定间隔重试
     */
    private ResponseEntity<byte[]> metadataError(int status, String title, String message, RuntimeException e,
                                                Long retryAfterSeconds) {
        log.warn("[federation] 生成 SP 元数据失败: {}", e.getMessage());
        byte[] page = SamlBindingSupport.errorPage(title, message, SamlXmlSupport.safeMessage(e))
                .getBytes(StandardCharsets.UTF_8);
        ResponseEntity.BodyBuilder builder = ResponseEntity.status(status)
                .contentType(HTML_MEDIA_TYPE)
                .cacheControl(NO_STORE)
                .contentLength(page.length)
                .header("X-Content-Type-Options", "nosniff");
        if (retryAfterSeconds != null) {
            builder.header(HttpHeaders.RETRY_AFTER, String.valueOf(retryAfterSeconds));
        }
        return builder.body(page);
    }
}
