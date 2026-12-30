package com.nexusiam.auth;

import com.nexusiam.auth.dto.ChangePasswordRequest;
import com.nexusiam.auth.dto.CurrentUserVO;
import com.nexusiam.auth.dto.ForgotPasswordRequest;
import com.nexusiam.auth.dto.LoginRequest;
import com.nexusiam.auth.dto.LoginResult;
import com.nexusiam.auth.dto.MagicLinkRequest;
import com.nexusiam.auth.dto.MagicLinkVerifyRequest;
import com.nexusiam.auth.dto.MfaChallengeWebRequest;
import com.nexusiam.auth.dto.MfaVerifyWebRequest;
import com.nexusiam.auth.dto.OtpLoginRequest;
import com.nexusiam.auth.dto.OtpLoginVerifyRequest;
import com.nexusiam.auth.dto.PasskeyLoginRequest;
import com.nexusiam.brand.spi.BrandPort;
import com.nexusiam.captcha.CaptchaService;
import com.nexusiam.common.api.ErrorCode;
import com.nexusiam.common.api.R;
import com.nexusiam.common.tenant.TenantContext;
import com.nexusiam.mfa.spi.MfaPort;
import com.nexusiam.session.spi.SessionPort;
import io.swagger.v3.oas.annotations.Operation;
import io.swagger.v3.oas.annotations.tags.Tag;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import jakarta.validation.Valid;
import lombok.RequiredArgsConstructor;
import org.springframework.beans.factory.ObjectProvider;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;

import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

@Tag(name = "认证", description = "登录、二段 MFA、无密码登录、登出与当前用户")
@RestController
@RequestMapping("/api/v1/auth")
@RequiredArgsConstructor
public class AuthController {

    private final LoginOrchestrator loginOrchestrator;
    private final ObjectProvider<BrandPort> brandPortProvider;
    private final ObjectProvider<MfaPort> mfaPortProvider;
    private final CaptchaService captchaService;

    @Operation(summary = "口令登录", description = "成功时返回用户信息；需要二段认证时返回 MFA_REQUIRED 与 mfaToken")
    @PostMapping("/login")
    public R<LoginResult> login(@Valid @RequestBody LoginRequest request,
                                HttpServletRequest http, HttpServletResponse response) {
        return R.ok(loginOrchestrator.login(request, http, response));
    }

    @Operation(summary = "下发 MFA 验证码", description = "支持 EMAIL_OTP / SMS_OTP / PUSH / MAGIC_LINK")
    @PostMapping("/mfa/challenge")
    public R<MfaPort.MfaChallenge> mfaChallenge(@Valid @RequestBody MfaChallengeWebRequest request,
                                                HttpServletRequest http) {
        return R.ok(loginOrchestrator.issueMfaChallenge(request, http));
    }

    @Operation(summary = "查询推送挑战状态", description = "推送类因子在移动端确认后由本接口返回状态，避免反复调用 verify 消耗重试额度")
    @GetMapping("/mfa/challenge-status")
    public R<Map<String, Object>> mfaChallengeStatus(@RequestParam String mfaToken,
                                                     @RequestParam String challengeId) {
        Map<String, Object> body = new LinkedHashMap<>();
        body.put("challengeId", challengeId);
        body.put("status", loginOrchestrator.mfaChallengeStatus(mfaToken, challengeId));
        return R.ok(body);
    }

    @Operation(summary = "校验 MFA 并完成登录")
    @PostMapping("/mfa/verify")
    public R<LoginResult> mfaVerify(@Valid @RequestBody MfaVerifyWebRequest request,
                                    HttpServletRequest http, HttpServletResponse response) {
        return R.ok(loginOrchestrator.verifyMfa(request, http, response));
    }

    @Operation(summary = "申请 Magic Link 无密码登录")
    @PostMapping("/magic-link")
    public R<Map<String, Object>> magicLink(@Valid @RequestBody MagicLinkRequest request,
                                            HttpServletRequest http) {
        return R.ok(loginOrchestrator.requestMagicLink(request, http));
    }

    @Operation(summary = "校验 Magic Link 并登录")
    @PostMapping("/magic-link/verify")
    public R<LoginResult> magicLinkVerify(@Valid @RequestBody MagicLinkVerifyRequest request,
                                          HttpServletRequest http, HttpServletResponse response) {
        return R.ok(loginOrchestrator.verifyMagicLink(request, http, response));
    }

    @Operation(summary = "发起 Passkey 无密码登录挑战", description = "匿名接口：不提交用户名，由认证器列出可发现凭证")
    @PostMapping("/passkey/options")
    public R<MfaPort.MfaChallenge> passkeyOptions(HttpServletRequest http) {
        return R.ok(loginOrchestrator.beginPasskeyLogin(http));
    }

    @Operation(summary = "提交 Passkey 断言完成登录")
    @PostMapping("/passkey/verify")
    public R<LoginResult> passkeyVerify(@Valid @RequestBody PasskeyLoginRequest request,
                                        HttpServletRequest http, HttpServletResponse response) {
        return R.ok(loginOrchestrator.verifyPasskeyLogin(request, http, response));
    }

    @Operation(summary = "申请登录验证码",
            description = "把 6 位数字验证码发到账号绑定的邮箱或手机。匿名接口，响应与账号是否存在、"
                                        + "状态是否可用、是否绑定该通道、投递是否成功均无关，一律返回相同的 "
                                + "sent/channel/ttlSeconds/resendAfterSeconds：任何差异都会成为账号枚举探针。")
    @PostMapping("/otp-login")
    public R<Map<String, Object>> otpLogin(@Valid @RequestBody OtpLoginRequest request,
                                           HttpServletRequest http) {
        return R.ok(loginOrchestrator.requestOtpLogin(request, http));
    }

    @Operation(summary = "校验登录验证码并登录",
            description = "身份只来自验证码本身（签发时已绑定用户），因此不再要求提交一次 loginId。"
                    + "需要二段认证时与口令登录一样返回 MFA_REQUIRED 与 mfaToken。")
    @PostMapping("/otp-login/verify")
    public R<LoginResult> otpLoginVerify(@Valid @RequestBody OtpLoginVerifyRequest request,
                                         HttpServletRequest http, HttpServletResponse response) {
        return R.ok(loginOrchestrator.verifyOtpLogin(request, http, response));
    }

    @Operation(summary = "登出", description = "销毁本地会话并触发单点登出")
    @PostMapping("/logout")
    public R<Void> logout(HttpServletRequest http, HttpServletResponse response) {
        // 刻意不接收 reason 查询参数。本端点是自助登出，用户对自身会话只能声明主动退出；
        // 由客户端选择原因等于允许它向审计可见的列写入 ADMIN / HIJACK / ALERT。
        // 该参数也不生效：词表外的值一律被 SessionService.normalizeReason 静默回落成 USER。
        // 移除声明是线级兼容的：Spring 对未声明的查询参数直接忽略，旧客户端发 ?reason=USER 仍返回 200。
        // 需要区分下线原因的是协议路径（RP-Initiated Logout / SAML SLO / CAS renew）与管理端点，
        // 它们各自直接调用 LoginOrchestrator.logout 或 SessionController，不经过本端点。
        loginOrchestrator.logout(http, response, SessionPort.REASON_USER);
        return R.ok();
    }

    @Operation(summary = "当前登录用户", description = "返回主体、角色、权限与会话到期时间")
    @GetMapping("/me")
    public R<CurrentUserVO> me(HttpServletRequest http) {
        return R.ok(loginOrchestrator.currentUser(http));
    }

    @Operation(summary = "忘记密码：申请重置令牌",
            description = "匿名接口。无论账号是否存在、是否可用，响应都完全一致，不泄露任何账号信息；"
                    + "拿到令牌后调用 /api/v1/one-time-tokens/password-reset 设置新口令")
    @PostMapping("/password/forgot")
    public R<Map<String, Object>> forgotPassword(@Valid @RequestBody ForgotPasswordRequest request,
                                                 HttpServletRequest http) {
        return R.ok(loginOrchestrator.requestPasswordReset(request, http));
    }

    @Operation(summary = "自助修改口令", description = "不校验旧口令，修改完成后终止该用户的其它会话，当前会话保持在线。"
            + "携带 passwordChangeToken 时使用一次性票据（首登强制改密 / 口令过期），该分支没有会话可保留，需要重新登录")
    @PostMapping("/password/change")
    public R<Void> changePassword(@Valid @RequestBody ChangePasswordRequest request, HttpServletRequest http) {
        loginOrchestrator.changePassword(request, http);
        boolean byToken = request.getPasswordChangeToken() != null && !request.getPasswordChangeToken().isBlank();
        return R.ok(null, byToken ? "口令已设置，请用新口令重新登录" : "口令已修改，其他设备上的会话已终止");
    }

    @Operation(summary = "登录页可用配置", description = "匿名接口：返回当前租户的品牌、布局与已启用的登录方式；"
            + "pageType 取 LOGIN/REGISTER/FORGOT/MFA/CONSENT，门户各页面按自己的类型取配置")
    @GetMapping("/login-options")
    public R<Map<String, Object>> loginOptions(@RequestParam(defaultValue = "LOGIN") String pageType,
                                               HttpServletRequest http) {
        Map<String, Object> options = new LinkedHashMap<>();
        options.put("tenantCode", TenantContext.tenantCode());
        options.put("tenantId", TenantContext.tenantId());

        BrandPort brandPort = brandPortProvider.getIfAvailable();
        if (brandPort != null) {
            Long tenantId = TenantContext.tenantId();
            String host = http.getServerName();

            BrandPort.BrandView brand = brandPort.resolveBrand(tenantId, host);
            if (brand != null) {
                Map<String, Object> brandMap = new LinkedHashMap<>();
                brandMap.put("platformName", brand.platformName());
                brandMap.put("shortName", brand.shortName());
                brandMap.put("slogan", brand.slogan());
                brandMap.put("copyrightText", brand.copyrightText());
                brandMap.put("logoLightUrl", brand.logoLightUrl());
                brandMap.put("logoDarkUrl", brand.logoDarkUrl());
                brandMap.put("faviconUrl", brand.faviconUrl());
                brandMap.put("primaryColor", brand.primaryColor());
                brandMap.put("colorScheme", brand.colorScheme());
                brandMap.put("loginBackgroundType", brand.loginBackgroundType());
                brandMap.put("loginBackgroundValue", brand.loginBackgroundValue());
                brandMap.put("borderRadius", brand.borderRadius());
                brandMap.put("fontFamily", brand.fontFamily());
                brandMap.put("themePreset", brand.themePreset());
                brandMap.put("cssVariables", brand.cssVariables());
                brandMap.put("themeTokens", brand.themeTokens());
                brandMap.put("consoleLayout", brand.consoleLayout());
                brandMap.put("customCss", brand.customCss());
                brandMap.put("customJs", brand.customJs());
                brandMap.put("customHeadHtml", brand.customHeadHtml());
                brandMap.put("footerLinks", brand.footerLinks());
                options.put("brand", brandMap);
            }

            BrandPort.LoginPageView page = brandPort.resolveLoginPage(tenantId, pageType, host);
            if (page != null) {
                Map<String, Object> pageMap = new LinkedHashMap<>();
                pageMap.put("pageType", page.pageType());
                pageMap.put("layout", page.layout());
                pageMap.put("config", page.config());
                pageMap.put("socialProviders", page.socialProviders());
                pageMap.put("registerFields", page.registerFields());
                pageMap.put("enabledMethods", page.enabledMethods());
                pageMap.put("defaultMethod", page.defaultMethod());
                pageMap.put("cssVariables", page.cssVariables());
                // 控制台里配的「多语言覆盖」扁平化成 "locale.key" -> 文案，门户按当前语言取用
                pageMap.put("i18n", page.i18n());
                pageMap.put("allowSelfRegister", page.allowSelfRegister());
                pageMap.put("configVersion", page.configVersion());
                options.put("loginPage", pageMap);
            }
            options.put("locales", brandPort.supportedLocales(tenantId));
        }

        MfaPort mfaPort = mfaPortProvider.getIfAvailable();
        options.put("mfaAvailable", mfaPort != null);
        // 必须显式下发这个布尔量，不能让门户自行读取 loginPage.config 里的 enableCaptcha：
        // 那是租户级开关，运维还可用 nexusiam.captcha.enabled=false 关闭全局开关。全局关闭后租户开关
        // 依旧显示为开，门户会渲染一个后端不校验的输入框，用户填写后仍无法通过。
        // host 口径与上面的 resolveBrand / resolveLoginPage 完全一致：两处不一致会产生
        // 「门户未渲染输入框、后端却要求校验」的不可恢复状态，其影响大于缺少一道人机校验。
        options.put("captchaEnabled", captchaService.requiredForPage(
                TenantContext.tenantId(), pageType, http.getServerName()));
        options.putIfAbsent("locales", List.of("zh-CN", "en-US"));
        return R.ok(options);
    }

    @Operation(summary = "健康探针", description = "匿名接口，用于前端探测服务可达性")
    @GetMapping("/ping")
    public R<Map<String, Object>> ping() {
        Map<String, Object> body = new LinkedHashMap<>();
        body.put("service", "nexusiam");
        body.put("status", "UP");
        body.put("tenantCode", TenantContext.tenantCode());
        body.put("code", ErrorCode.SUCCESS.getCode());
        return R.ok(body);
    }
}
