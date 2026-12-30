package com.nexusiam.auth.oidc;

import com.nexusiam.brand.spi.BrandPort;
import com.nexusiam.common.security.SecurityUtils;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.http.MediaType;
import org.springframework.security.core.AuthenticationException;
import org.springframework.security.oauth2.core.OAuth2Error;
import org.springframework.security.oauth2.core.endpoint.OAuth2ParameterNames;
import org.springframework.security.oauth2.server.authorization.authentication.OAuth2AuthorizationCodeRequestAuthenticationException;
import org.springframework.security.oauth2.server.authorization.authentication.OAuth2AuthorizationCodeRequestAuthenticationToken;
import org.springframework.security.web.authentication.AuthenticationFailureHandler;
import org.springframework.util.StringUtils;
import org.springframework.web.util.UriComponentsBuilder;
import org.springframework.web.util.UriUtils;
import org.thymeleaf.TemplateEngine;
import org.thymeleaf.context.Context;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.util.LinkedHashMap;
import java.util.Locale;
import java.util.Map;
import java.util.regex.Pattern;

/**
 * 授权端点（/oauth2/authorize）失败时的响应处理器。
 *
 * <p>SAS 的默认实现 {@code OAuth2AuthorizationEndpointFilter.sendErrorResponse} 分两支：
 * 能重定向的错误 302 回 {@code redirect_uri?error=…}（符合 RFC 6749，必须保留），
 * 不能重定向的错误（client_id 未注册、redirect_uri 缺失/不匹配、非法参数、跨租户）走
 * {@code response.sendError(400, error.toString())}，最终掉进 Spring Boot 的 Whitelabel 页，
 * 用户看到的是一串英文错误码。本处理器只替换后一支：改成品牌化中文页面。</p>
 *
 * <p>安全约定与同意页一致：页面上只输出<b>固定词表</b>映射出的中文说明与经过白名单校验的
 * error code，绝不回显 {@code redirect_uri} / {@code client_id} 等外部可控原文，避免反射型注入
 * 与开放重定向。error code 走 {@link #ERROR_CODE} 正则过滤，不符合的一律不显示。</p>
 */
@Slf4j
@RequiredArgsConstructor
public class OidcAuthorizeErrorResponseHandler implements AuthenticationFailureHandler {

    private static final String ERROR_VIEW = "oauth2/authorize-error";
    private static final String CONSENT_PAGE_TYPE = "CONSENT";
    private static final String DEFAULT_PLATFORM_NAME = "NexusIAM";
    private static final String SPLIT_LAYOUT_CLASS = "layout-split";
    private static final int SC_BAD_REQUEST = 400;

    /** RFC 6749 的错误码一律小写下划线；不符合的不显示，避免把任意字符串渲染进页面。 */
    private static final Pattern ERROR_CODE = Pattern.compile("^[a-z][a-z0-9_]{0,63}$");
    private static final Pattern CSS_VAR_NAME = Pattern.compile("--[A-Za-z0-9_-]{1,64}");
    private static final String FONT_STACK = "-apple-system, BlinkMacSystemFont, \"Segoe UI\", "
            + "\"PingFang SC\", \"Hiragino Sans GB\", \"Microsoft YaHei\", "
            + "\"Noto Sans CJK SC\", \"Source Han Sans SC\", sans-serif";

    private final TemplateEngine templateEngine;
    private final BrandPort brandPort;

    @Override
    public void onAuthenticationFailure(HttpServletRequest request, HttpServletResponse response,
                                        AuthenticationException exception) throws IOException {
        if (exception instanceof OAuth2AuthorizationCodeRequestAuthenticationException authException
                && redirectToClientIfPossible(response, authException)) {
            // 能重定向的错误交回应用处理，与 SAS 默认行为逐字一致，不破坏协议
            return;
        }
        OAuth2Error error = exception instanceof OAuth2AuthorizationCodeRequestAuthenticationException e
                ? e.getError() : null;
        renderErrorPage(request, response, error);
    }

    /**
     * 复刻 SAS 默认的可重定向分支：令牌非空且 redirect_uri 已通过校验时，
     * 把 error / error_description / error_uri / state 拼回 redirect_uri 后 302。
     * 返回 true 表示已处理，调用方不再渲染页面。
     */
    private boolean redirectToClientIfPossible(HttpServletResponse response,
                                               OAuth2AuthorizationCodeRequestAuthenticationException exception)
            throws IOException {
        OAuth2AuthorizationCodeRequestAuthenticationToken token =
                exception.getAuthorizationCodeRequestAuthentication();
        if (token == null || !StringUtils.hasText(token.getRedirectUri())) {
            return false;
        }
        OAuth2Error error = exception.getError();
        UriComponentsBuilder builder = UriComponentsBuilder.fromUriString(token.getRedirectUri())
                .queryParam(OAuth2ParameterNames.ERROR, error.getErrorCode());
        if (StringUtils.hasText(error.getDescription())) {
            builder.queryParam(OAuth2ParameterNames.ERROR_DESCRIPTION,
                    UriUtils.encode(error.getDescription(), StandardCharsets.UTF_8));
        }
        if (StringUtils.hasText(error.getUri())) {
            builder.queryParam(OAuth2ParameterNames.ERROR_URI,
                    UriUtils.encode(error.getUri(), StandardCharsets.UTF_8));
        }
        if (StringUtils.hasText(token.getState())) {
            builder.queryParam(OAuth2ParameterNames.STATE,
                    UriUtils.encode(token.getState(), StandardCharsets.UTF_8));
        }
        response.sendRedirect(builder.build(true).toUriString());
        return true;
    }

    private void renderErrorPage(HttpServletRequest request, HttpServletResponse response, OAuth2Error error)
            throws IOException {
        String code = error == null ? null : error.getErrorCode();
        String uri = error == null ? null : error.getUri();
        Copy copy = copyOf(code, uri);
        Context context = new Context(request.getLocale() == null ? Locale.SIMPLIFIED_CHINESE : request.getLocale());
        applyBranding(context, request);
        context.setVariable("pageTitle", copy.title());
        context.setVariable("errorTitle", copy.title());
        context.setVariable("errorDetail", copy.detail());
        context.setVariable("errorCode", code != null && ERROR_CODE.matcher(code).matches() ? code : null);

        String html;
        try {
            html = templateEngine.process(ERROR_VIEW, context);
        } catch (RuntimeException e) {
            // 模板都渲染不出来时退回一句纯文本，绝不把异常栈交给浏览器
            log.warn("渲染授权错误页失败: {}", e.getMessage());
            html = "<!doctype html><meta charset=\"utf-8\"><title>" + copy.title()
                    + "</title><p>" + copy.detail() + "</p>";
        }
        // 保持 400：OidcEndpointObservationFilter 靠 status>=400 把这一跳记成 AUTHORIZE_FAILED
        response.setStatus(SC_BAD_REQUEST);
        response.setContentType(MediaType.TEXT_HTML_VALUE);
        response.setCharacterEncoding(StandardCharsets.UTF_8.name());
        response.setHeader("Cache-Control", "no-store");
        response.setHeader("Pragma", "no-cache");
        response.getWriter().write(html);
    }

    /**
     * 把 error code 映射为可理解、可执行的中文文案。全部是本文件里的固定字面量。
     *
     * <p><b>{@code access_denied} 必须再看 {@code error_uri}。</b>这一个协议错误码对应四种
     * 完全不同的成因（跨租户 / EXPLICIT 缺授权行 / 策略拒绝 / 授权模式配错），只按码取文案会把
     * 「未被授权」表述为「租户不匹配」，用户退出重登后回到同一个页面得到同一个错误结论。
     * 标记由 {@link OidcAuthorizeDenyReason} 产出；无法识别的一律使用通用文案，
     * 不为未知原因给出具体理由。</p>
     *
     * <p>包内可见只为单测能直接取得渲染用的文案：本类的输出是一段 HTML，
     * 本约束的目标是「同一个错误码不再表述为同一个原因」，
     * 需要断言的是文案本身而不是模板渲染。</p>
     */
    static Copy copyOf(String code, String errorUri) {
        if (code == null) {
            return new Copy("授权无法继续",
                    "这次登录请求无法完成。请返回应用重新发起登录；若持续出现请联系管理员。");
        }
        return switch (code) {
            case "invalid_client" -> new Copy("应用未注册或已停用",
                    "发起登录的应用没有在本平台注册，或已经被停用。请返回该应用后重新发起登录，或联系管理员核对应用配置。");
            case "invalid_request" -> new Copy("登录请求参数不合法",
                    "这次授权请求缺少必要参数，或回调地址（redirect_uri）与应用注册的信息不匹配。"
                            + "请返回应用重新发起登录；若你是管理员，请核对该应用配置的回调地址白名单。");
            case "unauthorized_client" -> new Copy("应用未被授权使用该登录方式",
                    "该应用没有被允许使用当前的授权类型。请返回应用重新发起登录，或联系管理员。");
            case "unsupported_response_type" -> new Copy("不支持的响应类型",
                    "这次请求要求的响应类型本平台不支持。请返回应用重新发起登录，或联系管理员核对应用配置。");
            case "invalid_scope" -> new Copy("授权范围不合法",
                    "这次请求包含的权限范围（scope）无效或超出了应用被允许的范围。请返回应用重新发起登录。");
            case "access_denied" -> accessDeniedCopy(errorUri);
            case "server_error", "temporarily_unavailable" -> new Copy("服务暂时不可用",
                    "授权服务暂时无法处理这次请求，请稍后重试；若持续出现请联系管理员。");
            default -> new Copy("授权无法继续",
                    "这次登录请求无法完成。请返回应用重新发起登录；若持续出现请联系管理员。");
        };
    }

    /** access_denied 的分支：按 {@link OidcAuthorizeDenyReason} 标记取文案，无标记时只说不敢肯定成因。 */
    private static Copy accessDeniedCopy(String errorUri) {
        OidcAuthorizeDenyReason reason = OidcAuthorizeDenyReason.fromUri(errorUri);
        if (reason == null) {
            return new Copy("授权被拒绝",
                    "本次登录没有获得授权，因此未签发令牌。请返回应用重新发起登录；若你是管理员，"
                            + "请核对该应用的授权模式与「应用授权」里的授权行，日志里那条拒绝记录会写明原因。");
        }
        return switch (reason) {
            case CROSS_TENANT -> new Copy("登录账号与应用不匹配",
                    "当前登录账号与发起登录的应用不属于同一个租户，为避免跨租户授权已中止。"
                            + "请退出后使用对应租户的账号重新登录。");
            case FEDERATION_APP_DENIED -> new Copy("这个应用不在跨租户联邦授权范围内",
                    "你的账号所属租户与应用所属租户之间已经建立了跨租户联邦，但这条授权没有把当前应用列进可访问清单。"
                            + "换账号重新登录不会改变结果，请联系平台管理员在「平台设置 → 租户联邦」里"
                            + "把该应用加入这条授权的「可访问应用」，或清空该清单表示不限制应用。");
            case GRANT_REQUIRED -> new Copy("你还没有这个应用的访问权限",
                    "该应用的授权模式是 EXPLICIT，只允许拿到过应用授权的人登录，而你名下没有生效的授权行。"
                            + "请联系管理员在「SSO 与应用 → 应用授权」里把你的用户、所属用户组、角色或组织授予这个应用；"
                            + "如果这个应用本该让本租户所有人登录，则把它的授权模式改成 ALL。");
            case POLICY_DENIED -> new Copy("授权策略拒绝登录该应用",
                    "该应用的授权模式是 POLICY，策略引擎判定你当前不能登录它。"
                            + "请联系管理员检查针对该应用（资源 app:应用编码、动作 login）的 ALLOW 策略，"
                            + "以及判定是否给出了「需要再认证」这类结论。");
            case MODE_UNKNOWN -> new Copy("应用的授权模式配置无法识别",
                    "该应用的 authorization_mode 不是一个合法取值，只支持 EXPLICIT / POLICY / ALL。"
                            + "为了让配置写错时不会反而变得更宽松，平台按拒绝处理。请联系管理员修正该应用的授权模式。");
            case UNAUTHENTICATED -> new Copy("登录状态已失效",
                    "判定应用访问权限时拿不到登录主体。请返回应用重新发起登录；若持续出现，请先退出再重新登录。");
        };
    }

    /** 品牌外壳，与同意页取同一份 CONSENT 配置；解析不到就退回黑白默认值。 */
    private void applyBranding(Context context, HttpServletRequest request) {
        String platformName = DEFAULT_PLATFORM_NAME;
        String slogan = null;
        String logoUrl = null;
        String copyrightText = null;
        boolean showLogo = false;
        boolean showFooter = false;
        boolean splitLayout = false;
        String styleBlock = "";
        try {
            BrandPort.LoginPageView view = brandPort.resolveLoginPage(currentTenantId(), CONSENT_PAGE_TYPE, host(request));
            if (view != null) {
                Map<String, Object> config = view.config() == null ? Map.of() : view.config();
                platformName = text(config.get("platformName"), platformName);
                slogan = text(config.get("slogan"), null);
                logoUrl = safeUrl(text(config.get("logoLightUrl"), null));
                copyrightText = text(config.get("copyrightText"), null);
                showLogo = flag(config.get("showLogo")) && logoUrl != null;
                showFooter = flag(config.get("showFooter")) && copyrightText != null;
                splitLayout = view.layout() != null && view.layout().toUpperCase(Locale.ROOT).startsWith("SPLIT");
                styleBlock = styleBlock(view.cssVariables(), brandCustomCss(request),
                        text(config.get("customCss"), null));
            }
        } catch (RuntimeException e) {
            log.warn("解析授权错误页品牌配置失败，使用默认外壳: {}", e.getMessage());
        }
        context.setVariable("platformName", platformName);
        context.setVariable("slogan", slogan);
        context.setVariable("logoUrl", logoUrl);
        context.setVariable("showLogo", showLogo);
        context.setVariable("copyrightText", copyrightText);
        context.setVariable("showFooter", showFooter);
        context.setVariable("layoutClass", splitLayout ? SPLIT_LAYOUT_CLASS : "");
        context.setVariable("hasStyle", !styleBlock.isEmpty());
        context.setVariable("styleBlock", styleBlock);
    }

    /**
     * 品牌级 customCss，门户所有页面共用的那一份。
     *
     * <p>单独兜异常：品牌解析失败不该把 CONSENT 页那一份 CSS 也一起丢掉，
     * 否则一次品牌表故障会让授权错误页连租户自己配的样式都退回黑白默认值。</p>
     */
    private String brandCustomCss(HttpServletRequest request) {
        try {
            BrandPort.BrandView brand = brandPort.resolveBrand(currentTenantId(), host(request));
            return brand == null ? null : text(brand.customCss(), null);
        } catch (RuntimeException e) {
            log.warn("解析品牌自定义 CSS 失败，忽略: {}", e.getMessage());
            return null;
        }
    }

    /**
     * 拼出可以安全放进 &lt;style&gt; 的一段文本，与同意页同一套口径。
     *
     * <p>顺序是 CSS 变量 → 品牌级 customCss → 页面级 customCss。品牌那份对门户所有页面生效，
     * 页面那份只对本页生效、更具体，同为一段样式文本时层叠顺序按出现先后决定优先级，
     * 排在后面的页面级规则覆盖品牌级规则。</p>
     *
     * <p>变量名走白名单，变量值剔除 {@code < > }}，两份 customCss 都剔除 {@code </} ——
     * HTML 解析器结束 style 元素只认 {@code </style}，去掉这个前缀就无法逃逸，
     * 同时保留了 CSS 子选择器里的 {@code >}。</p>
     *
     * <p>包内可见只为单测能直接断言这个顺序与过滤，理由同 {@link #copyOf}。</p>
     */
    static String styleBlock(Map<String, String> cssVariables, String brandCss, String pageCss) {
        StringBuilder sb = new StringBuilder();
        if (cssVariables != null && !cssVariables.isEmpty()) {
            sb.append(":root{");
            cssVariables.forEach((name, value) -> {
                if (name == null || value == null || !CSS_VAR_NAME.matcher(name).matches()) {
                    return;
                }
                String safe = stripMarkup(value);
                if ("--font-family".equals(name) && !safe.contains("sans-serif")) {
                    safe = safe + ", " + FONT_STACK;
                }
                sb.append(name).append(':').append(safe).append(';');
            });
            sb.append('}');
        }
        if (brandCss != null) {
            sb.append(brandCss.replace("</", ""));
        }
        if (pageCss != null) {
            sb.append(pageCss.replace("</", ""));
        }
        return sb.toString();
    }

    private static String stripMarkup(String value) {
        return value.replace("<", "").replace(">", "").replace("}", "");
    }

    private static Long currentTenantId() {
        Long tenantId = SecurityUtils.currentTenantId();
        return tenantId == null ? 0L : tenantId;
    }

    private static String host(HttpServletRequest request) {
        String serverName = request.getServerName();
        if (!StringUtils.hasText(serverName) || "localhost".equals(serverName)) {
            return request.getHeader("Host");
        }
        return serverName;
    }

    private static String text(Object value, String fallback) {
        if (value == null) {
            return fallback;
        }
        String text = String.valueOf(value).trim();
        return text.isEmpty() ? fallback : text;
    }

    private static boolean flag(Object value) {
        if (value instanceof Number number) {
            return number.intValue() == 1;
        }
        return value instanceof Boolean bool && bool;
    }

    private static String safeUrl(String url) {
        if (url == null || url.length() > 512) {
            return null;
        }
        String trimmed = url.trim();
        if (trimmed.isEmpty() || trimmed.startsWith("//")) {
            return null;
        }
        String lower = trimmed.toLowerCase(Locale.ROOT);
        if (lower.startsWith("/") || lower.startsWith("http://") || lower.startsWith("https://")) {
            return trimmed;
        }
        return null;
    }

    record Copy(String title, String detail) {
    }
}