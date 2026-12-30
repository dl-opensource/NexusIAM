package com.nexusiam.auth.security;

import com.nexusiam.app.entity.AppEntity;
import com.nexusiam.app.service.AppService;
import com.nexusiam.auth.oidc.OidcRequestContext;
import com.nexusiam.auth.oidc.OidcTokenPhaseClassifier;
import com.nexusiam.auth.oidc.OidcTokenPhases;
import com.nexusiam.auth.oidc.OidcTokenRecordService;
import com.nexusiam.brand.spi.BrandPort;
import com.nexusiam.common.security.SecurityUtils;
import com.nexusiam.identity.principal.UserPrincipal;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.security.core.Authentication;
import org.springframework.security.oauth2.core.AuthorizationGrantType;
import org.springframework.security.oauth2.server.authorization.OAuth2Authorization;
import org.springframework.security.oauth2.server.authorization.OAuth2AuthorizationConsent;
import org.springframework.security.oauth2.server.authorization.OAuth2AuthorizationConsentService;
import org.springframework.security.oauth2.server.authorization.OAuth2AuthorizationService;
import org.springframework.security.oauth2.server.authorization.OAuth2TokenType;
import org.springframework.security.oauth2.server.authorization.client.RegisteredClient;
import org.springframework.security.oauth2.server.authorization.client.RegisteredClientRepository;
import org.springframework.security.oauth2.server.authorization.settings.AuthorizationServerSettings;
import org.springframework.stereotype.Controller;
import org.springframework.ui.Model;
import org.springframework.util.StringUtils;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RequestParam;

import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.regex.Pattern;

/**
 * OAuth2/OIDC 授权同意页。
 *
 * <p>必须是协议链上的服务端渲染页面，不能是 React 路由：SAS 的 consentPage 只接受一个
 * 渲染表单、并把 {@code client_id}/{@code state}/每个已勾选的 {@code scope} 回 POST 给
 * 授权端点的服务端端点；而 {@code SecurityConfig.authorizationServerFilterChain} 没有配 CORS，
 * 跨源的 SPA 根本发不出这次请求。第三方客户端来自任意源，同意页不能依赖同源前端。</p>
 *
 * <p>本页在登录之后才可达，但入参全部来自浏览器地址栏，一律按不可信处理：取值只经
 * {@code th:text} / {@code th:value} 输出（Thymeleaf 默认转义），不进模板名、不进 class / id、
 * 不进 SpEL；scope 还要先与客户端注册的范围取交集，交集之后才是管理员配置过的内容。
 * 唯一的 {@code th:utext} 是样式块，内容在 Java 侧过滤完才交给模板。</p>
 */
@Slf4j
@Controller
@RequiredArgsConstructor
public class OAuth2ConsentController {

    private static final String CONSENT_VIEW = "oauth2/consent";
    private static final String ERROR_VIEW = "oauth2/consent-error";

    /** LoginPageService.PAGE_TYPES 里的同意页类型，控制台发布的就是这一份配置。 */
    private static final String CONSENT_PAGE_TYPE = "CONSENT";

    /**
     * JdbcOAuth2AuthorizationService.findByToken 按 tokenType 的值挑查询列，
     * "state" 对应 oauth2_authorization.state，也就是 SAS 生成的同意态票据所在列。
     */
    private static final OAuth2TokenType STATE_TOKEN_TYPE = new OAuth2TokenType("state");

    private static final String DEFAULT_PLATFORM_NAME = "NexusIAM";
    private static final String DEFAULT_TITLE = "请求访问你的账号";
    /** 页面配置里没有"拒绝按钮文案"这一项，同意按钮才复用 submitButtonText。 */
    private static final String DEFAULT_DENY_TEXT = "拒绝";
    private static final String SPLIT_LAYOUT_CLASS = "layout-split";
    private static final int MAX_SCOPE_LENGTH = 128;
    private static final int MAX_SCOPES = 32;
    private static final int MAX_URL_LENGTH = 512;
    private static final Pattern CSS_VAR_NAME = Pattern.compile("--[A-Za-z0-9_-]{1,64}");

    /** 品牌字体通常是拉丁字体，整段替换会让中文掉回浏览器默认字体，因此追加兜底字体栈。 */
    private static final String FONT_STACK = "-apple-system, BlinkMacSystemFont, \"Segoe UI\", "
            + "\"PingFang SC\", \"Hiragino Sans GB\", \"Microsoft YaHei\", "
            + "\"Noto Sans CJK SC\", \"Source Han Sans SC\", sans-serif";

    private final RegisteredClientRepository registeredClientRepository;
    private final OAuth2AuthorizationService authorizationService;
    private final OAuth2AuthorizationConsentService authorizationConsentService;
    private final AuthorizationServerSettings authorizationServerSettings;
    private final BrandPort brandPort;
    private final AppService appService;
    /**
     * 同意页的结果要由本控制器自己记进链路流水：八种错误屏一律返回 HTTP 200 的视图，
     * 端点过滤器从响应状态上根本判不出成功还是失败，只有这里知道渲染的是哪一屏。
     */
    private final OidcTokenRecordService tokenRecordService;

    @GetMapping("/oauth2/consent")
    public String consent(HttpServletRequest request, HttpServletResponse response, Model model,
                          @RequestParam(name = "client_id", required = false) String clientId,
                          @RequestParam(name = "state", required = false) String state,
                          @RequestParam(name = "user_code", required = false) String userCode) {
        // state 是一次性票据，页面进缓存或留在浏览历史里都可能被复用
        response.setHeader("Cache-Control", "no-store");
        response.setHeader("Pragma", "no-cache");
        try {
            String view = render(request, model, clientId, state, userCode);
            // 错误屏由 error() 自己记（它是八种错误屏唯一的收口），这里只记成功渲染的那一跳，
            // 两条路加起来对一次请求恰好留一条流水，不重不漏
            if (!ERROR_VIEW.equals(view)) {
                recordConsent(OidcTokenPhases.CONSENT_PAGE_VIEWED, "SUCCESS", clientId, state, null, null);
            }
            return view;
        } catch (RuntimeException e) {
            log.warn("渲染授权同意页失败, client_id={}: {}", clientId, e.getMessage());
            return error(request, model, "授权无法继续",
                    "处理这次授权请求时出现异常，请关闭本页后重新从应用发起登录。");
        }
    }

    /**
     * 记一跳同意页流水。
     *
     * <p>失败一律捕获后不抛出：这是一条观测路径，同意页无法渲染对用户是硬故障，
     * 而流水少一行不是，不得因记录失败而使同意页返回 500。</p>
     *
     * @param state 同意态票据。带上它才能把这一跳挂到对应的授权行上，
     *              否则「看过同意页」与后来「签出授权码」两跳在链路上是断开的
     */
    private void recordConsent(String phase, String result, String clientId, String state,
                               String errorCode, String errorMessage) {
        try {
            String authorizationId = null;
            if (StringUtils.hasText(state)) {
                OAuth2Authorization authorization = findAuthorization(state.trim());
                authorizationId = authorization == null ? null : authorization.getId();
            }
            UserPrincipal principal = SecurityUtils.currentPrincipal().orElse(null);
            Map<String, Object> detail = new LinkedHashMap<>();
            detail.put("endpoint", OidcTokenPhaseClassifier.ENDPOINT_CONSENT);
            if (clientId != null) {
                detail.put("clientId", clientId);
            }
            tokenRecordService.record(new OidcTokenRecordService.EventDraft(phase, result, authorizationId,
                            null, clientId, principal == null ? null : principal.getUsername(), principal,
                            errorCode, errorMessage, null, detail, false, null),
                    OidcRequestContext.current());
        } catch (RuntimeException e) {
            log.debug("记录同意页链路失败: phase={}, err={}", phase, e.getMessage());
        }
    }

    // ------------------------------------------------------------------ 渲染

    private String render(HttpServletRequest request, Model model, String clientId, String state, String userCode) {
        Authentication authentication = SecurityUtils.authentication().orElse(null);
        if (authentication == null || !authentication.isAuthenticated()) {
            return error(request, model, "尚未登录", "请先登录后再确认这次授权。");
        }
        // SAS 用 principal.getName() 作为同意记录的主键，这里必须取同一个值，否则读不到已存的同意
        String principalName = authentication.getName();

        if (!StringUtils.hasText(clientId)) {
            return error(request, model, "缺少应用标识",
                    "这次授权请求没有带上应用标识（client_id），无法确认是哪个应用在请求访问。");
        }
        RegisteredClient client = registeredClientRepository.findByClientId(clientId.trim());
        if (client == null) {
            log.warn("授权同意页收到未注册的 client_id={}", clientId);
            return error(request, model, "应用未注册",
                    "请求授权的应用没有在本平台注册，或已经被停用。请返回该应用后重新发起登录。");
        }
        if (!StringUtils.hasText(state)) {
            return error(request, model, "授权状态缺失",
                    "这次授权请求缺少状态票据（state），可能已超时或链接被截断。请返回应用重新发起登录。");
        }
        OAuth2Authorization authorization = findAuthorization(state.trim());
        if (authorization == null) {
            log.warn("授权同意页收到无法识别的 state, client_id={}", clientId);
            return error(request, model, "授权已失效",
                    "这次授权请求已超时或已被处理。请返回应用重新发起登录。");
        }
        if (!client.getId().equals(authorization.getRegisteredClientId())
                || !principalName.equals(authorization.getPrincipalName())) {
            log.warn("授权同意页 state 与请求不匹配, client_id={}, principal={}", clientId, principalName);
            return error(request, model, "授权请求不匹配",
                    "这次授权请求不属于当前登录的账号或应用，为避免误授权已中止。请返回应用重新发起登录。");
        }

        Set<String> requested = requestedScopes(request, client.getScopes());
        if (requested.isEmpty()) {
            return error(request, model, "没有需要授权的权限",
                    "这次请求没有包含该应用可用的任何权限范围。请返回应用后重新发起登录。");
        }

        OAuth2AuthorizationConsent current = authorizationConsentService.findById(client.getId(), principalName);
        Set<String> consented = current == null ? Set.of() : current.getScopes();
        List<ConsentScopeCatalog.Scope> pending = new ArrayList<>();
        List<ConsentScopeCatalog.Scope> granted = new ArrayList<>();
        for (String scope : requested) {
            if (consented.contains(scope)) {
                granted.add(ConsentScopeCatalog.describe(scope));
            } else {
                pending.add(ConsentScopeCatalog.describe(scope));
            }
        }

        boolean deviceFlow = AuthorizationGrantType.DEVICE_CODE.equals(authorization.getAuthorizationGrantType());
        // 同意结果由哪个端点接收取决于授权类型；端点取自 AuthorizationServerSettings，
        // 不与协议链分别定义。补上 contextPath，与 SAS 生成同意页地址的做法一致。
        String endpoint = deviceFlow
                ? authorizationServerSettings.getDeviceVerificationEndpoint()
                : authorizationServerSettings.getAuthorizationEndpoint();
        model.addAttribute("postAction", request.getContextPath() + endpoint);
        model.addAttribute("clientId", client.getClientId());
        // 设备码流程必须把 user_code 原样带回，SAS 靠它定位是哪台设备在等确认
        model.addAttribute("userCode", deviceFlow && StringUtils.hasText(userCode) ? userCode.trim() : null);
        model.addAttribute("state", state.trim());
        model.addAttribute("principalName", displayName(authentication));
        model.addAttribute("pendingScopes", pending);
        model.addAttribute("grantedScopes", granted);
        model.addAttribute("hasPending", !pending.isEmpty());
        model.addAttribute("hasGranted", !granted.isEmpty());
        model.addAttribute("alwaysSharedNote", ConsentScopeCatalog.ALWAYS_SHARED);
        applyClient(model, client);
        applyBranding(model, request);

        if (pending.isEmpty()) {
            // 全部权限此前已同意（同意记录与本次请求之间被改过的竞态才会走到这里）。
            // 无法用 302 交回控制权：下一步是浏览器向授权端点发 POST，而应用自己的
            // state / redirect_uri 我拿不到，只有 SAS 能凭同意态票据补全。
            // 因此提交一个只带已同意 scope 的表单：脚本在场时自动提交，无脚本时用户点按钮。
            model.addAttribute("autoSubmit", true);
            // 覆盖 applyBranding 写进去的品牌文案：这一屏没有新权限要批准，按钮语义是"继续"
            model.addAttribute("approveText", "继续");
            return CONSENT_VIEW;
        }
        model.addAttribute("autoSubmit", false);
        return CONSENT_VIEW;
    }

    /** state 反查授权记录。存储层出问题时按"无效"处理，不把异常抛给浏览器。 */
    private OAuth2Authorization findAuthorization(String state) {
        try {
            return authorizationService.findByToken(state, STATE_TOKEN_TYPE);
        } catch (RuntimeException e) {
            log.warn("按 state 查询授权记录失败: {}", e.getMessage());
            return null;
        }
    }

    /**
     * SAS 把请求的 scope 用空格连接后放进单个 scope 参数，但重复参数同样合法，两种形态都收下。
     *
     * <p>随后与客户端注册的 scope 取交集：交集之后的取值来自管理员在控制台配置的应用，
     * 不再是浏览器可任意伪造的内容，因此后续把它写进表单 value 是安全的。</p>
     */
    private static Set<String> requestedScopes(HttpServletRequest request, Set<String> registered) {
        String[] values = request.getParameterValues("scope");
        if (values == null || registered == null || registered.isEmpty()) {
            return Set.of();
        }
        Set<String> scopes = new LinkedHashSet<>();
        for (String value : values) {
            if (value == null) {
                continue;
            }
            for (String scope : value.split("\\s+")) {
                String trimmed = scope.trim();
                if (trimmed.isEmpty() || trimmed.length() > MAX_SCOPE_LENGTH || !registered.contains(trimmed)) {
                    continue;
                }
                scopes.add(trimmed);
                if (scopes.size() >= MAX_SCOPES) {
                    return scopes;
                }
            }
        }
        return scopes;
    }

    /**
     * 应用名与图标。{@code nxi_app} 是控制台里持续维护的那一份，改名换图标立刻生效；
     * 客户端注册表由 DataBootstrap 播种后不再同步，只作兜底。
     */
    private void applyClient(Model model, RegisteredClient client) {
        String clientName = client.getClientName();
        String description = null;
        String logoUrl = null;
        try {
            AppEntity app = appService.findByClientId(client.getClientId());
            if (app != null) {
                clientName = text(app.getName(), clientName);
                description = text(app.getDescription(), null);
                logoUrl = safeUrl(app.getLogo());
            }
        } catch (RuntimeException e) {
            // 应用注册表是补充信息，读不到就用客户端注册表里的名字，不值得中断授权
            log.debug("读取 nxi_app 失败, client_id={}: {}", client.getClientId(), e.getMessage());
        }
        model.addAttribute("clientName", text(clientName, client.getClientId()));
        model.addAttribute("clientDescription", description);
        model.addAttribute("clientLogoUrl", logoUrl);
    }

    /**
     * 品牌外壳，取管理员在控制台发布的 CONSENT 页配置。解析不到就退回一套黑白默认值。
     *
     * <p>只注入编译后的 CSS 变量与两级 customCss（品牌级在前、CONSENT 页级在后）。
     * customJs 与 customHtmlTop / customHtmlBottom 一律丢弃：同意页是凭证页，
     * 一段来自数据库的脚本或原始 HTML 就是现成的钓鱼基座，
     * 而它只需要一次管理员账号失陷就能对所有用户生效，代价与收益完全不对等。</p>
     */
    private void applyBranding(Model model, HttpServletRequest request) {
        String platformName = DEFAULT_PLATFORM_NAME;
        String pageTitle = DEFAULT_TITLE;
        String subtitle = null;
        String approveText = "同意并继续";
        String copyrightText = null;
        String slogan = null;
        String logoUrl = null;
        boolean showLogo = false;
        boolean showFooter = false;
        boolean splitLayout = false;
        String styleBlock = "";
        try {
            BrandPort.LoginPageView view = brandPort.resolveLoginPage(currentTenantId(), CONSENT_PAGE_TYPE, host(request));
            if (view != null) {
                Map<String, Object> config = view.config() == null ? Map.of() : view.config();
                platformName = text(config.get("platformName"), platformName);
                pageTitle = text(config.get("titleText"), pageTitle);
                subtitle = text(config.get("subtitleText"), null);
                approveText = text(config.get("submitButtonText"), approveText);
                copyrightText = text(config.get("copyrightText"), null);
                slogan = text(config.get("slogan"), null);
                logoUrl = safeUrl(text(config.get("logoLightUrl"), null));
                showLogo = flag(config.get("showLogo")) && logoUrl != null;
                showFooter = flag(config.get("showFooter")) && copyrightText != null;
                splitLayout = view.layout() != null && view.layout().toUpperCase(Locale.ROOT).startsWith("SPLIT");
                styleBlock = styleBlock(view.cssVariables(), brandCustomCss(request),
                        text(config.get("customCss"), null));
            }
        } catch (RuntimeException e) {
            // 品牌是装饰，解析失败不能让授权流程中断
            log.warn("解析 CONSENT 页品牌配置失败，使用默认外壳: {}", e.getMessage());
        }
        model.addAttribute("platformName", platformName);
        model.addAttribute("pageTitle", pageTitle);
        model.addAttribute("subtitle", subtitle);
        model.addAttribute("slogan", slogan);
        model.addAttribute("approveText", approveText);
        model.addAttribute("denyText", DEFAULT_DENY_TEXT);
        model.addAttribute("copyrightText", copyrightText);
        model.addAttribute("logoUrl", logoUrl);
        model.addAttribute("showLogo", showLogo);
        model.addAttribute("showFooter", showFooter);
        // 布局名走白名单映射，数据库里的自由文本不会落进 class 属性
        model.addAttribute("layoutClass", splitLayout ? SPLIT_LAYOUT_CLASS : "");
        model.addAttribute("hasStyle", !styleBlock.isEmpty());
        model.addAttribute("styleBlock", styleBlock);
    }

    /**
     * 品牌级 customCss，门户所有页面共用的那一份。
     *
     * <p>单独兜异常：品牌解析失败不该把 CONSENT 页那一份 CSS 也一起丢掉，
     * 否则一次品牌表故障会让同意页连租户自己配的样式都退回黑白默认值。</p>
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
     * 拼出可以安全放进 &lt;style&gt; 的一段文本。
     *
     * <p>顺序是 CSS 变量 → 品牌级 customCss → 页面级 customCss。品牌那份对门户所有页面生效，
     * 页面那份只对本页生效、更具体，同为一段样式文本时层叠顺序按出现先后决定优先级，
     * 排在后面的页面级规则覆盖品牌级规则。</p>
     *
     * <p>变量名走白名单，变量值剔除 {@code < > }}，两份 customCss 都剔除 {@code </} ——
     * HTML 解析器结束 style 元素只认 {@code </style}，去掉这个前缀就无法逃逸，
     * 同时保留了 CSS 子选择器里的 {@code >}。</p>
     *
     * <p>包内可见只为单测能直接断言这个顺序与过滤：本方法的输出经 {@code th:utext} 原样写入页面，
     * 顺序错误表现为页面级配置不生效，过滤缺失表现为样式块逃逸。</p>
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

    private String error(HttpServletRequest request, Model model, String title, String detail) {
        // 八种错误屏唯一的收口。它们一律返回 HTTP 200 的视图，端点过滤器从响应状态上
        // 完全判不出这是一次失败的授权，只有这里知道——所以这一跳必须由本控制器自己记。
        // 标题当错误码、详情当错误消息：两者都是本文件里的固定中文字面量，不含任何请求内容，
        // 因此不存在把用户输入回显进流水的问题。
        recordConsent(OidcTokenPhases.CONSENT_DENIED, "DENIED",
                request.getParameter("client_id"), request.getParameter("state"), title, detail);
        applyBranding(model, request);
        // 错误屏不该顶着"请求访问你的账号"这个标题，浏览器标签页也一并换掉
        model.addAttribute("pageTitle", title);
        model.addAttribute("errorTitle", title);
        model.addAttribute("errorDetail", detail);
        model.addAttribute("principalName", SecurityUtils.authentication()
                .map(OAuth2ConsentController::displayName)
                .orElse("未登录"));
        return ERROR_VIEW;
    }

    // ------------------------------------------------------------------ 取值工具

    /** 展示名优先取 displayName —— 那是用户在控制台上看到的名字，比登录名更像"我"。 */
    private static String displayName(Authentication authentication) {
        UserPrincipal principal = SecurityUtils.currentPrincipal().orElse(null);
        if (principal != null) {
            if (StringUtils.hasText(principal.getDisplayName())) {
                return principal.getDisplayName();
            }
            if (StringUtils.hasText(principal.getUsername())) {
                return principal.getUsername();
            }
        }
        return authentication.getName();
    }

    private static Long currentTenantId() {
        Long tenantId = SecurityUtils.currentTenantId();
        return tenantId == null ? 0L : tenantId;
    }

    /** 与 PublicBrandController 同一套域名判定：serverName 缺失或为 localhost 时退回 Host 头。 */
    private static String host(HttpServletRequest request) {
        String serverName = request.getServerName();
        if (!StringUtils.hasText(serverName) || "localhost".equals(serverName)) {
            return request.getHeader("Host");
        }
        return serverName;
    }

    /** 数据库里的文案可能被清空，空串一律退回默认值，避免渲染出空白标题。 */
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

    /**
     * 只接受站内相对路径与 http(s) 绝对地址，挡掉 javascript: / data: 之类伪协议；
     * 以 // 开头的协议相对地址同样拒绝，它会把图片请求送到任意外部域。
     */
    private static String safeUrl(String url) {
        if (url == null || url.length() > MAX_URL_LENGTH) {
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
}
