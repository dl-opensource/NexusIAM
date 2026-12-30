package com.nexusiam.auth;

import com.nexusiam.audit.AuditCategory;
import com.nexusiam.audit.AuditEvent;
import com.nexusiam.audit.AuditResult;
import com.nexusiam.audit.AuditService;
import com.nexusiam.audit.AuditSeverity;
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
import com.nexusiam.auth.support.AuthRateLimiter;
import com.nexusiam.auth.support.ContactChannels;
import com.nexusiam.brand.spi.BrandPort;
import com.nexusiam.captcha.CaptchaService;
import com.nexusiam.common.api.BizException;
import com.nexusiam.common.api.ErrorCode;
import com.nexusiam.common.event.IdentityEvent;
import com.nexusiam.common.event.IdentityEventPublisher;
import com.nexusiam.common.event.IdentityEvents;
import com.nexusiam.common.security.SecurityUtils;
import com.nexusiam.common.tenant.TenantContext;
import com.nexusiam.common.util.CodecUtils;
import com.nexusiam.common.util.IpUtils;
import com.nexusiam.common.web.TenantPortalUrls;
import com.nexusiam.crypto.PasswordHasher;
import com.nexusiam.device.DeviceService;
import com.nexusiam.device.TrustedDeviceService;
import com.nexusiam.device.entity.DeviceEntity;
import com.nexusiam.identity.entity.UserEntity;
import com.nexusiam.identity.principal.UserPrincipal;
import com.nexusiam.identity.service.OneTimeTokenService;
import com.nexusiam.identity.service.PasswordService;
import com.nexusiam.identity.service.UserService;
import com.nexusiam.identity.spi.UserDirectoryPort;
import com.nexusiam.mfa.impl.MfaPortImpl;
import com.nexusiam.mfa.spi.MfaPort;
import com.nexusiam.notify.spi.NotificationPort;
import com.nexusiam.policy.engine.LoginStepUpAdvisor;
import com.nexusiam.risk.spi.RiskEnginePort;
import com.nexusiam.session.spi.SessionPort;
import com.nexusiam.session.spi.SessionRevocationScope;
import com.nexusiam.sync.spi.DirectoryPasswordPort;
import com.nexusiam.template.TemplateSeedData;
import jakarta.servlet.http.Cookie;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import jakarta.servlet.http.HttpSession;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.beans.factory.ObjectProvider;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.core.context.SecurityContext;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.security.web.context.HttpSessionSecurityContextRepository;
import org.springframework.security.web.context.SecurityContextRepository;
import org.springframework.stereotype.Service;

import java.time.Duration;
import java.time.LocalDateTime;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;

/**
 * 登录编排：口令校验 → 账号状态 → 设备识别 → 风险评分 → 自适应 MFA → 策略升级认证
 * → 会话登记 → 上下文持久化。
 * 协议层（OIDC/SAML/CAS）复用 completeLogin 完成同一段逻辑，保证多入口一致。
 */
@Slf4j
@Service
@RequiredArgsConstructor
public class LoginOrchestrator {

    private static final String STAGE_MFA = PendingAuthentication.STAGE_MFA;
    private static final String STAGE_PASSWORD_CHANGE = PendingAuthentication.STAGE_PASSWORD_CHANGE;
    private static final String FIRST_FACTOR_PASSWORD = "PASSWORD";
    /** 会话与审计里的认证方式词表，与门户 {@code enabledMethods} 用的是同一套字面量。 */
    private static final String FIRST_FACTOR_SMS_OTP = "SMS_OTP";
    private static final String FIRST_FACTOR_EMAIL_OTP = "EMAIL_OTP";

    /**
     * 一次性令牌 payload 里的用途标记。
     *
     * <p>注册核验码是 {@code EMAIL_VERIFY}/{@code MOBILE_VERIFY} + {@code purpose=SELF_REGISTER}，
     * 登录验证码是 {@code LOGIN_OTP} + {@code purpose=OTP_LOGIN}。类型之外再查一次用途，
     * 因为核销侧同时接受 {@code null}（历史行）与本值：两道校验并存，
     * 任一道被放宽也不会让注册验证码变成登录凭据。</p>
     */
    private static final String PURPOSE_KEY = "purpose";
    private static final String PURPOSE_OTP_LOGIN = "OTP_LOGIN";

    private final UserDirectoryPort userDirectory;
    private final UserService userService;
    private final PasswordService passwordService;
    private final PasswordHasher passwordHasher;
    private final DeviceService deviceService;
    private final PendingAuthStore pendingAuthStore;
    private final AuditService auditService;
    private final IdentityEventPublisher eventPublisher;
    private final ObjectProvider<MfaPort> mfaPortProvider;
    private final ObjectProvider<RiskEnginePort> riskEngineProvider;
    private final ObjectProvider<SessionPort> sessionPortProvider;
    private final ObjectProvider<NotificationPort> notificationPortProvider;
    private final ObjectProvider<LoginStepUpAdvisor> stepUpAdvisorProvider;
    private final OneTimeTokenService oneTimeTokenService;
    /**
     * 图形验证码。无条件装配的 {@code @Service}，不像 {@code MfaPort} / {@code RiskEnginePort}
     * 可能缺席，故直接注入而非 {@code ObjectProvider}。
     */
    private final CaptchaService captchaService;
    /**
     * 匿名端点限流。短信验证码是按次计费的匿名通道，配额必须落在 Redis 上供多节点共算；
     * {@code NhiRateLimiter} 是进程内滑窗，不适用。同为 {@code @Component}，直接注入。
     */
    private final AuthRateLimiter rateLimiter;
    /**
     * 邮件中回到门户的链接。相比 {@code @Value} 字符串，它按租户拼上 {@code /t/{编码}} 前缀；
     * 裸链接会使非默认租户的用户落到默认租户，导致账号无法命中。
     */
    private final TenantPortalUrls portalUrls;
    /**
     * 可信设备凭证的签发与校验。豁免二次验证必须依据这份加密凭证而非可推导的指纹明文，
     * 故登录链路需读取并续签它。与 {@code deviceService} 同为无条件装配的 {@code @Service}。
     */
    private final TrustedDeviceService trustedDeviceService;
    /** 登录页配置端口：魔法链接开关与门户渲染同源，缺席时按未禁用降级，理由同 MfaPort / RiskEnginePort。 */
    private final ObjectProvider<BrandPort> brandPortProvider;
    /**
     * 外部目录（LDAP / AD）口令校验端口。同步进来的账号没有可同步的口令，本地哈希那一档永远不匹配，
     * 域口令只能由目录自身判定。缺席即该能力未启用，与开关关闭同义。
     */
    private final ObjectProvider<DirectoryPasswordPort> directoryPasswordProvider;

    private final SecurityContextRepository securityContextRepository = new HttpSessionSecurityContextRepository();

    @Value("${nexusiam.session.absolute-timeout-minutes:480}")
    private int absoluteTimeoutMinutes;

    @Value("${nexusiam.session.idle-timeout-minutes:30}")
    private int idleTimeoutMinutes;

    @Value("${nexusiam.mfa.trusted-device-bypass:true}")
    private boolean trustedDeviceBypassMfa;

    @Value("${nexusiam.mfa.magic-link.ttl-seconds:600}")
    private int magicLinkTtlSeconds;

    // ---- 验证码首因子登录（匿名端点，以下几项是唯一的滥用防线，需可配置）----

    @Value("${nexusiam.login.otp.ttl-seconds:300}")
    private int otpTtlSeconds;

    @Value("${nexusiam.login.otp.digits:6}")
    private int otpDigits;

    @Value("${nexusiam.login.otp.max-attempts:5}")
    private int otpMaxAttempts;

    @Value("${nexusiam.login.otp.resend-interval-seconds:60}")
    private int otpResendIntervalSeconds;

    @Value("${nexusiam.login.otp.limit-per-login-id-hour:5}")
    private int otpLimitPerLoginIdHour;

    @Value("${nexusiam.login.otp.limit-per-ip-10min:20}")
    private int otpLimitPerIp10min;

    @Value("${nexusiam.login.otp.limit-per-ip-day:200}")
    private int otpLimitPerIpDay;

    // ---- 魔法链接 / 忘记密码（同样是匿名端点，配额口径与验证码登录一致）----

    @Value("${nexusiam.login.magic-link.limit-per-login-id-hour:5}")
    private int magicLinkLimitPerLoginIdHour;

    @Value("${nexusiam.login.magic-link.limit-per-ip-10min:20}")
    private int magicLinkLimitPerIp10min;

    @Value("${nexusiam.login.magic-link.limit-per-ip-day:200}")
    private int magicLinkLimitPerIpDay;

    @Value("${nexusiam.login.magic-link.resend-interval-seconds:60}")
    private int magicLinkResendIntervalSeconds;

    @Value("${nexusiam.login.password-reset.limit-per-login-id-hour:5}")
    private int passwordResetLimitPerLoginIdHour;

    @Value("${nexusiam.login.password-reset.limit-per-ip-10min:20}")
    private int passwordResetLimitPerIp10min;

    @Value("${nexusiam.login.password-reset.limit-per-ip-day:100}")
    private int passwordResetLimitPerIpDay;

    @Value("${nexusiam.login.password-reset.resend-interval-seconds:60}")
    private int passwordResetResendIntervalSeconds;

    @Value("${nexusiam.security.password-reset-ttl-seconds:1800}")
    private int passwordResetTtlSeconds;

    @Value("${nexusiam.security.password-algorithm:bcrypt}")
    private String preferredPasswordAlgorithm;

    // ------------------------------------------------------------------ 口令登录

    public LoginResult login(LoginRequest request, HttpServletRequest http, HttpServletResponse response) {
        long tenantId = TenantContext.tenantId();
        String ip = IpUtils.clientIp(http);
        String userAgent = http.getHeader("User-Agent");
        String fingerprint = DeviceService.deriveFingerprint(
                request.getDeviceFingerprint(), userAgent, ip);

        // 人机校验必须在任何口令比对之前，把脚本挡在 bcrypt/argon2 之外，避免攻击者消耗哈希 CPU。
        // 票据是一次性的（Redis GETDEL），置于最前才能让失败登录同样消耗票据，不留重试窗口。
        // 是否校验由 LOGIN 页配置与运维总闸共同决定，与 login-options 下发的 captchaEnabled
        // 共用同一方法、同一 host 口径。
        captchaService.requireVerifiedForPage(tenantId, "LOGIN", http.getServerName(),
                request.getCaptchaToken(), request.getCaptchaCode());

        Optional<UserPrincipal> found = userDirectory.findByLoginId(tenantId, request.getLoginId());
        if (found.isEmpty()) {
            // 用户不存在时仍执行一次等价耗时校验，避免通过响应时间枚举账号
            passwordHasher.matches(request.getPassword(), DUMMY_HASH);
            auditLoginFailure(tenantId, null, request.getLoginId(), ip, userAgent, "USER_NOT_FOUND");
            eventPublisher.publish(IdentityEvent.of(IdentityEvents.LOGIN_FAILURE, tenantId)
                    .with("loginId", request.getLoginId())
                    .with("reason", "USER_NOT_FOUND")
                    .with("ip", ip));
            throw new BizException(ErrorCode.BAD_CREDENTIALS);
        }

        UserPrincipal principal = found.get();
        assertAccountUsable(tenantId, principal, ip, userAgent, request.getLoginId());

        UserDirectoryPort.PasswordCredential credential =
                userDirectory.findPasswordCredential(tenantId, principal.getId()).orElse(null);
        String storedHash = credential == null ? null : credential.secret();
        boolean passwordOk = storedHash != null && passwordHasher.matches(request.getPassword(), storedHash,
                credential.algorithm(), credential.salt());
        // 本地哈希不匹配（或同步账号没有哈希）时才问外部目录：这是第一因子口令校验的另一个后端，
        // 不是联邦登录。判定只补充 passwordOk，不绕过任何下游闸门；未通过时落入既有失败分支。
        DirectoryPasswordPort.VerifiedSource directorySource = passwordOk
                ? null
                : verifyByDirectory(tenantId, principal, request.getPassword());
        if (directorySource != null) {
            passwordOk = true;
        }
        if (!passwordOk) {
            userService.recordLoginFailure(tenantId, principal.getId());
            auditLoginFailure(tenantId, principal.getId(), principal.getUsername(), ip, userAgent, "BAD_CREDENTIALS");
            eventPublisher.publish(IdentityEvent.of(IdentityEvents.LOGIN_FAILURE, tenantId)
                    .with("userId", principal.getId())
                    .with("username", principal.getUsername())
                    .with("reason", "BAD_CREDENTIALS")
                    .with("ip", ip));
            UserEntity after = findUserOrNull(tenantId, principal.getId());
            if (after != null && userService.isLocked(after)) {
                throw new BizException(ErrorCode.ACCOUNT_LOCKED);
            }
            throw new BizException(ErrorCode.BAD_CREDENTIALS);
        }

        DeviceService.DeviceSnapshot device = observeDevice(tenantId, principal.getId(),
                request.getDeviceFingerprint(), userAgent, ip, http);
        if (device.isBlocked()) {
            auditLoginFailure(tenantId, principal.getId(), principal.getUsername(), ip, userAgent, "DEVICE_BLOCKED");
            throw new BizException(ErrorCode.FORBIDDEN, "当前设备已被管理员封禁");
        }

        RiskEnginePort.RiskAssessment risk = assessRisk(tenantId, principal, ip, userAgent,
                fingerprint, request.getAppId(), "PASSWORD", device.isTrusted());

        // 域口令校验通过时不重算本地哈希：那会把 AD 口令写进 nxi_credential，存下承诺不保存的域口令，
        // 且 AD 侧改密后该副本仍可登录。credential 为 null 时该方法本就返回，
        // 但存量账号可能带着不匹配的旧哈希，必须显式跳过。
        if (directorySource == null) {
            upgradePasswordHashIfNeeded(tenantId, principal.getId(), request.getPassword(), credential);
        }

        MfaPort mfaPort = mfaPortProvider.getIfAvailable();
        boolean trustedBypass = trustedDeviceBypassMfa && device.isTrusted();
        MfaPort.MfaRequirement requirement = mfaPort == null
                ? null
                : mfaPort.evaluate(MfaPort.MfaEvaluationContext.builder()
                        .tenantId(tenantId)
                        .userId(principal.getId())
                        .username(principal.getUsername())
                        .appId(request.getAppId())
                        .ip(ip)
                        .userAgent(userAgent)
                        .deviceFingerprint(fingerprint)
                        .riskScore(risk.getScore())
                        .trustedDevice(trustedBypass)
                        .firstFactorPasswordless(false)
                        .build());

        // 豁免只由 MfaPortImpl 判定，它已按策略实现「ALWAYS 不豁免」与「remember_device_days=0 不豁免」。
        // 在此再叠一个全局 trustedBypass 会覆盖这两条策略，使 ALWAYS 与 CRITICAL 风险分下的
        // 可信设备仍免验证。全局开关的语义收敛为「可信设备能否参与豁免」，经 trustedBypass 传入，
        // 不在此二次放行。
        if (requirement != null && requirement.isRequired()) {
            return beginSecondFactor(tenantId, principal, FIRST_FACTOR_PASSWORD,
                    Boolean.TRUE.equals(request.getRememberMe()), request.getAppId(), request.getLocale(),
                    ip, userAgent, fingerprint, device, risk,
                    requirement.getAvailableFactors(), requirement.getPreferredFactor(), requirement.getReason(),
                    null, "login.mfa_required");
        }

        // 域口令校验通过时不过强制改密 / 口令到期闸门：两者判的都是 nxi_credential 里的本地口令，
        // 而目录账号的口令由域管理。同步建号一律置 must_change_password=1，不跳过会让域口令登录
        // 永远停在改密页；而一旦改出本地口令，它在下次登录会抢先匹配，域侧改密与禁用随之失效。
        LoginResult passwordGate = directorySource != null ? null
                : passwordChangeGate(tenantId, principal.getId(), FIRST_FACTOR_PASSWORD, ip,
                userAgent, fingerprint, device.isTrusted(), Boolean.TRUE.equals(request.getRememberMe()),
                request.getAppId(), risk);
        if (passwordGate != null) {
            return passwordGate;
        }

        // 策略升级认证：控制台配置的 STEP_UP 策略需在真实登录中生效。
        // 必须放在强制改密之后，否则会先引到二段票据，改完密码直接建会话，绕过强制改密。
        LoginStepUpAdvisor.Verdict stepUp = adviseStepUp(tenantId, principal, request.getAppId(), ip, userAgent,
                fingerprint, risk, device, requirement);
        switch (stepUp.outcome()) {
            case BLOCKED -> {
                auditLoginFailure(tenantId, principal.getId(), principal.getUsername(), ip, userAgent,
                        "STEP_UP_UNAVAILABLE");
                throw new BizException(ErrorCode.STEP_UP_REQUIRED,
                        "策略引擎暂时无法判定本次登录的认证强度要求，当前配置为拒绝登录，请稍后重试");
            }
            case REQUIRED -> {
                return beginSecondFactor(tenantId, principal, FIRST_FACTOR_PASSWORD,
                        Boolean.TRUE.equals(request.getRememberMe()), request.getAppId(), request.getLocale(),
                        ip, userAgent, fingerprint, device, risk,
                        stepUp.factors(), preferredStepUpFactor(stepUp.factors(), requirement), stepUp.reason(),
                        stepUp.factors(), "login.step_up_required");
            }
            case UNENFORCEABLE -> auditStepUpNotEnforced(tenantId, principal, ip, userAgent, stepUp,
                    "该账号没有任何可满足策略要求的因子");
            case UNAVAILABLE_OPEN -> auditStepUpNotEnforced(tenantId, principal, ip, userAgent, stepUp,
                    "策略引擎不可用，按 fail-open 放行本次登录");
            case NOT_REQUIRED -> log.debug("登录升级认证判定放行: userId={}, reason={}",
                    principal.getId(), stepUp.reason());
        }

        return completeLogin(tenantId, principal.getId(), FIRST_FACTOR_PASSWORD, null, ip, userAgent, fingerprint,
                device.isTrusted(), Boolean.TRUE.equals(request.getRememberMe()), request.getAppId(),
                risk, http, response, directorySource == null ? null : directorySource.sourceType());
    }

    /**
     * 向外部目录请求一次口令判定。端口缺席、未开启、bind 未通过都返回 null。
     *
     * <p>异常一律按认证失败处理（fail-closed）：目录不可达不应变成 500，更不能放行。
     * 只记异常类型，异常文本可能含连接配置。</p>
     */
    private DirectoryPasswordPort.VerifiedSource verifyByDirectory(long tenantId, UserPrincipal principal,
                                                                   String password) {
        DirectoryPasswordPort port = directoryPasswordProvider.getIfAvailable();
        if (port == null) {
            return null;
        }
        try {
            return port.verify(tenantId, principal.getId(), principal.getUsername(), principal.getEmail(), password)
                    .orElse(null);
        } catch (RuntimeException e) {
            log.warn("外部目录口令校验异常，按认证失败处理: userId={}, cause={}",
                    principal.getId(), e.getClass().getSimpleName());
            return null;
        }
    }

    private static final String DUMMY_HASH =
            "$2a$10$N9qo8uLOickgx2ZMRZoMyeIjZAgcfl7p92ldGxad68LJZdL17lhWy";

    /**
     * 一段认证已过、还需要补一个更强因子时的唯一出口：签发 MFA 阶段票据、落审计、返回 MFA_REQUIRED。
     *
     * <p>MFA 策略要求与升级认证共用这段机制，门户报文形状一致；差别只在 stepUpFactors 是否有值，
     * 有值时 {@link #verifyMfa} 拒绝名单外因子。</p>
     *
     * <p>刻意不收 {@code LoginRequest}：验证码首因子登录也走这里但请求类型不同。实际只用
     * rememberMe / appId / locale 三项，摊平后两条一段认证路径复用同一张二段票据。</p>
     */
    private LoginResult beginSecondFactor(long tenantId, UserPrincipal principal, String firstFactor,
                                          boolean rememberMe, Long appId, String locale,
                                          String ip, String userAgent, String fingerprint,
                                          DeviceService.DeviceSnapshot device,
                                          RiskEnginePort.RiskAssessment risk,
                                          List<String> availableFactors, String preferredFactor, String reason,
                                          List<String> stepUpFactors, String auditAction) {
        /*
         * 「要求二段」与「无可用因子」可同时成立，必须在此明确失败。该状态可达：ALWAYS 下任何
         * 未注册因子的账号都命中，enforce_enrollment=1 必然命中（MfaPortImpl 正因 enrolled 为空
         * 才把 required 抬为 true），而注册入口 MfaSelfServiceController 都在登录之后。
         * 若仍签发 availableFactors 为空的票据，控制台 MfaStep 退回渲染 TOTP 输入框，用户对未注册
         * 的因子永远无法通过校验；新库播种的管理员无因子，风险分达阈值即无法登录、只能改库。
         * 失败关闭须给出可执行的提示。
         */
        if (availableFactors == null || availableFactors.isEmpty()) {
            auditLoginFailure(tenantId, principal.getId(), principal.getUsername(), ip, userAgent, "MFA_NO_FACTOR");
            throw new BizException(ErrorCode.MFA_FAILED,
                    "当前策略要求二次验证，但该账号尚未注册任何可用的验证因子，无法完成登录。"
                            + "请联系管理员为账号注册因子，或调整 MFA 策略后重试");
        }
        boolean stepUp = stepUpFactors != null && !stepUpFactors.isEmpty();
        PendingAuthentication.PendingAuthenticationBuilder builder = PendingAuthentication.builder()
                .tenantId(tenantId)
                .userId(principal.getId())
                .username(principal.getUsername())
                .stage(STAGE_MFA)
                .firstFactor(firstFactor)
                .ip(ip)
                .userAgent(userAgent)
                .deviceFingerprint(fingerprint)
                .trustedDevice(device.isTrusted())
                .rememberMe(rememberMe)
                .appId(appId)
                .locale(locale)
                .riskScore(risk.getScore())
                .riskLevel(risk.getLevel())
                .availableFactors(availableFactors)
                .preferredFactor(preferredFactor)
                .mfaAttempts(0);
        if (stepUp) {
            builder.stepUpFactors(stepUpFactors);
        }
        String token = pendingAuthStore.create(builder.build());

        AuditEvent auditEvent = AuditEvent.builder()
                .tenantId(tenantId)
                .category(AuditCategory.AUTHENTICATION)
                .eventType(IdentityEvents.MFA_REQUIRED)
                .action(auditAction)
                .result(AuditResult.SUCCESS)
                .severity(AuditSeverity.INFO)
                .actorType(UserPrincipal.TYPE_USER)
                .actorId(String.valueOf(principal.getId()))
                .actorName(principal.getUsername())
                .actorIp(ip)
                .actorUserAgent(userAgent)
                .resource("login")
                .build();
        auditEvent.addDetail("reason", reason);
        auditEvent.addDetail("firstFactor", firstFactor);
        auditEvent.addDetail("availableFactors", availableFactors);
        if (stepUp) {
            auditEvent.addDetail("stepUpFactors", stepUpFactors);
        }
        auditService.record(auditEvent);

        return LoginResult.builder()
                .status(LoginResult.STATUS_MFA_REQUIRED)
                .mfaToken(token)
                .mfaTokenExpiresIn(pendingAuthStore.ttlSeconds())
                .availableFactors(availableFactors)
                .preferredFactor(preferredFactor)
                .mfaReason(reason)
                .riskLevel(risk.getLevel())
                .riskExplain(risk.getExplainText())
                .build();
    }

    /**
     * 向策略引擎查询本次登录是否需要升级认证强度。
     *
     * <p>探测数据全部取自登录链路已有的风险评分、设备快照与 MFA 评估结果，不额外查库；
     * 引擎未装配时按不需要升级处理，与 MFA / 风险端口的降级方式一致。</p>
     */
    private LoginStepUpAdvisor.Verdict adviseStepUp(long tenantId, UserPrincipal principal, Long appId, String ip,
                                                    String userAgent, String fingerprint,
                                                    RiskEnginePort.RiskAssessment risk,
                                                    DeviceService.DeviceSnapshot device,
                                                    MfaPort.MfaRequirement requirement) {
        LoginStepUpAdvisor advisor = stepUpAdvisorProvider.getIfAvailable();
        if (advisor == null) {
            return new LoginStepUpAdvisor.Verdict(LoginStepUpAdvisor.Outcome.NOT_REQUIRED, List.of(),
                    "策略引擎未装配", null);
        }
        // 已注册因子取 MFA 评估结果那份：它已按租户 MFA 策略过滤，即门户能渲染的集合。
        // 改用未过滤的注册清单会出现「策略禁用短信、升级认证却要求短信」的矛盾。
        List<String> enrolled = requirement == null || requirement.getAvailableFactors() == null
                ? List.of() : requirement.getAvailableFactors();
        return advisor.advise(LoginStepUpAdvisor.Probe.builder()
                .tenantId(tenantId)
                .userId(principal.getId())
                .username(principal.getUsername())
                .subjectType(principal.getPrincipalType())
                .appId(appId)
                .ip(ip)
                .userAgent(userAgent)
                .deviceFingerprint(fingerprint)
                .riskScore(risk.getScore())
                .riskLevel(risk.getLevel())
                .deviceCompliant(complianceFlag(device))
                .trustedDevice(device.isTrusted())
                .firstFactor(FIRST_FACTOR_PASSWORD)
                .enrolledFactors(enrolled)
                .build());
    }

    /** 升级认证的推荐因子：优先沿用 MFA 策略的首选因子，前提是它确实在被要求的名单里。 */
    private static String preferredStepUpFactor(List<String> factors, MfaPort.MfaRequirement requirement) {
        String preferred = requirement == null ? null : requirement.getPreferredFactor();
        if (preferred != null && factors.stream().anyMatch(factor -> LoginStepUpAdvisor
                .accepts(List.of(factor), preferred))) {
            return preferred;
        }
        return factors.isEmpty() ? null : factors.get(0);
    }

    /**
     * 升级认证要求未落地时必须留痕：策略要求升级而实际放行，只能从审计中看出，
     * 不能与「判定过且不需要」混同。
     */
    private void auditStepUpNotEnforced(long tenantId, UserPrincipal principal, String ip, String userAgent,
                                        LoginStepUpAdvisor.Verdict verdict, String detail) {
        log.warn("登录升级认证未执行: tenantId={}, userId={}, outcome={}, policy={}, detail={}",
                tenantId, principal.getId(), verdict.outcome(), verdict.policyCode(), detail);
        AuditEvent auditEvent = AuditEvent.builder()
                .tenantId(tenantId)
                .category(AuditCategory.AUTHENTICATION)
                .eventType(IdentityEvents.MFA_REQUIRED)
                .action("login.step_up_not_enforced")
                .result(AuditResult.FAILURE)
                .severity(AuditSeverity.WARN)
                .actorType(UserPrincipal.TYPE_USER)
                .actorId(String.valueOf(principal.getId()))
                .actorName(principal.getUsername())
                .actorIp(ip)
                .actorUserAgent(userAgent)
                .resource("login")
                .errorCode(ErrorCode.STEP_UP_REQUIRED.name())
                .errorMessage(detail)
                .build();
        auditEvent.addDetail("outcome", verdict.outcome().name());
        auditEvent.addDetail("policyCode", verdict.policyCode());
        auditEvent.addDetail("policyReason", verdict.reason());
        auditService.record(auditEvent);
    }

    /** 设备合规状态转成策略可判定的布尔；未知时给 null，让 DSL 按「属性缺失即条件为假」处理。 */
    private static Boolean complianceFlag(DeviceService.DeviceSnapshot device) {
        String status = device == null ? null : device.getComplianceStatus();
        if (DeviceEntity.COMPLIANCE_COMPLIANT.equals(status)) {
            return Boolean.TRUE;
        }
        return DeviceEntity.COMPLIANCE_NON_COMPLIANT.equals(status) ? Boolean.FALSE : null;
    }

    // ------------------------------------------------------------------ MFA 二段

    public MfaPort.MfaChallenge issueMfaChallenge(MfaChallengeWebRequest request, HttpServletRequest http) {
        PendingAuthentication pending = pendingAuthStore.requireStage(request.getMfaToken(), STAGE_MFA);
        MfaPort mfaPort = requireMfaPort();
        String ip = pending.getIp() != null ? pending.getIp() : IpUtils.clientIp(http);
        String userAgent = pending.getUserAgent() != null ? pending.getUserAgent() : http.getHeader("User-Agent");
        requireAllowedFactor(pending, request.getFactor(), ip, userAgent);

        MfaPort.MfaChallenge challenge = mfaPort.issueChallenge(MfaPort.MfaChallengeRequest.builder()
                .tenantId(pending.getTenantId())
                .userId(pending.getUserId())
                .username(pending.getUsername())
                .factor(request.getFactor())
                .locale(pending.getLocale())
                .appId(pending.getAppId())
                .ip(ip)
                .deviceName(userAgent == null ? null : IpUtils.userAgentBrowser(userAgent))
                .browser(userAgent == null ? null : IpUtils.userAgentBrowser(userAgent))
                .forceResend(Boolean.TRUE.equals(request.getForceResend()))
                .build());

        auditService.record(AuditEvent.builder()
                .tenantId(pending.getTenantId())
                .category(AuditCategory.AUTHENTICATION)
                .eventType(IdentityEvents.MFA_CHALLENGE_ISSUED)
                .action("mfa.issue")
                .actorType(UserPrincipal.TYPE_USER)
                .actorId(String.valueOf(pending.getUserId()))
                .actorName(pending.getUsername())
                .actorIp(ip)
                .resource("login")
                .build());
        return challenge;
    }

    /**
     * 推送类因子的状态轮询。
     *
     * <p>必须持有仍处于 MFA 阶段的票据，否则任何人可用一个 challengeId 窥探他人登录进展。</p>
     */
    public String mfaChallengeStatus(String mfaToken, String challengeId) {
        pendingAuthStore.requireStage(mfaToken, STAGE_MFA);
        return requireMfaPort().challengeStatus(challengeId);
    }

    /**
     * 二段票据里的可用因子名单必须按原样复核。
     *
     * <p>{@code MfaPortImpl.dispatch} 只按客户端上报的 factor 分派，不看策略的因子白名单，
     * 也不看 {@code allow_recovery_code}：两者只影响 {@code evaluate} 算出的 {@code availableFactors}。
     * 因此必须在此复核，否则策略写「禁用恢复码」时改 factor 为 RECOVERY_CODE 仍可登录，
     * 写「只允许 TOTP」时改成 EMAIL_OTP 同理 —— EMAIL_OTP / SMS_OTP 无需注册因子，
     * 有联系方式即可下发。</p>
     *
     * <p>名单为空一律拒绝：「无可用因子却要求二段」本就无法完成，放行会成为绕过路径。</p>
     */
    private void requireAllowedFactor(PendingAuthentication pending, String factor, String ip, String userAgent) {
        List<String> allowed = pending.getAvailableFactors();
        if (allowed == null || allowed.isEmpty() || !LoginStepUpAdvisor.accepts(allowed, factor)) {
            auditLoginFailure(pending.getTenantId(), pending.getUserId(), pending.getUsername(),
                    ip, userAgent, "MFA_FACTOR_NOT_ALLOWED:" + factor);
            throw new BizException(ErrorCode.MFA_FAILED, "当前策略不允许使用该认证因子");
        }
    }

    public LoginResult verifyMfa(MfaVerifyWebRequest request, HttpServletRequest http, HttpServletResponse response) {
        PendingAuthentication pending = pendingAuthStore.requireStage(request.getMfaToken(), STAGE_MFA);
        MfaPort mfaPort = requireMfaPort();
        String ip = pending.getIp() != null ? pending.getIp() : IpUtils.clientIp(http);
        String userAgent = pending.getUserAgent() != null ? pending.getUserAgent() : http.getHeader("User-Agent");
        requireAllowedFactor(pending, request.getFactor(), ip, userAgent);
        String fingerprint = request.getDeviceFingerprint() != null && !request.getDeviceFingerprint().isBlank()
                ? DeviceService.deriveFingerprint(request.getDeviceFingerprint(), userAgent, ip)
                : pending.getDeviceFingerprint();

        // 升级认证因子由服务端复核：MfaPort 只原样回传请求里的 factor，
        // 不复核则策略要求 PASSKEY 时一条短信验证码也能通过。
        // 放在 verify 之前，使选错因子不消耗 MFA 次数、票据继续有效。
        List<String> stepUpFactors = pending.getStepUpFactors();
        if (stepUpFactors != null && !stepUpFactors.isEmpty()
                && !LoginStepUpAdvisor.accepts(stepUpFactors, request.getFactor())) {
            auditLoginFailure(pending.getTenantId(), pending.getUserId(), pending.getUsername(),
                    ip, userAgent, "STEP_UP_FACTOR_REJECTED:" + request.getFactor());
            throw new BizException(ErrorCode.STEP_UP_REQUIRED, "策略要求的认证因子为 "
                    + String.join("/", stepUpFactors) + "，请改用该因子完成升级认证");
        }

        MfaPort.MfaVerifyResult result = mfaPort.verify(MfaPort.MfaVerifyRequest.builder()
                .tenantId(pending.getTenantId())
                .userId(pending.getUserId())
                .factor(request.getFactor())
                .code(request.getCode())
                .credentialId(request.getCredentialId())
                .authenticatorResponseJson(request.getAuthenticatorResponseJson())
                .challengeId(request.getChallengeId())
                .ip(ip)
                .userAgent(userAgent)
                .deviceFingerprint(fingerprint)
                .build());

        if (!result.isSuccess()) {
            pending.setMfaAttempts(pending.getMfaAttempts() + 1);
            pendingAuthStore.update(pending);
            auditLoginFailure(pending.getTenantId(), pending.getUserId(), pending.getUsername(),
                    ip, userAgent, "MFA_FAILED:" + request.getFactor());
            eventPublisher.publish(IdentityEvent.of(IdentityEvents.MFA_FAILED, pending.getTenantId())
                    .with("userId", pending.getUserId())
                    .with("factor", request.getFactor())
                    .with("reason", result.getFailureReason())
                    .with("ip", ip));
            if (result.getRemainingAttempts() <= 0) {
                pendingAuthStore.delete(pending.getToken());
                throw new BizException(ErrorCode.MFA_FAILED, "验证失败次数过多，请重新登录");
            }
            throw new BizException(ErrorCode.MFA_FAILED,
                    result.getFailureReason() == null ? "验证失败" : result.getFailureReason());
        }

        pendingAuthStore.delete(pending.getToken());
        eventPublisher.publish(IdentityEvent.of(IdentityEvents.MFA_VERIFIED, pending.getTenantId())
                .with("userId", pending.getUserId())
                .with("factor", result.getFactor())
                .with("ip", ip));

        RiskEnginePort.RiskAssessment risk = RiskEnginePort.RiskAssessment.builder()
                .score(pending.getRiskScore())
                .level(pending.getRiskLevel() == null ? "LOW" : pending.getRiskLevel())
                .build();

        // 二段必须再过一次闸门：开启 MFA 的强制改密用户在口令一段即被引去二段票据，
        // 走不到一段的闸门，MFA 通过后直接建会话会绕过 must_change_password。
        // 上面删除的是 MFA 票据，闸门另签一张 STAGE_PASSWORD_CHANGE 票据，两者不冲突。
        LoginResult gate = passwordChangeGate(pending.getTenantId(), pending.getUserId(),
                pending.getFirstFactor() + "+" + result.getFactor(), ip, userAgent, fingerprint,
                pending.isTrustedDevice(), pending.isRememberMe(), pending.getAppId(), risk);
        if (gate != null) {
            return gate;
        }

        return completeLogin(pending.getTenantId(), pending.getUserId(),
                pending.getFirstFactor() + "+" + result.getFactor(), result.getFactor(),
                ip, userAgent, fingerprint, pending.isTrustedDevice(), pending.isRememberMe(),
                pending.getAppId(), risk, http, response);
    }

    // ------------------------------------------------------------------ Magic Link

    /**
     * 申请魔法链接：签发 MAGIC_LINK 令牌并投递到用户邮箱。
     *
     * <p>这是匿名接口，响应与账号是否存在、状态是否可用、是否绑定邮箱、投递是否成功均无关，
     * 一律返回相同的 sent/ttlSeconds。任何差异（含抛错或 {@code sent=false} 附解释）
     * 都会成为账号枚举与状态探测信号。{@link #requestOtpLogin} 与 {@link #requestPasswordReset}
     * 沿用同一口径。</p>
     */
    public Map<String, Object> requestMagicLink(MagicLinkRequest request, HttpServletRequest http) {
        long tenantId = TenantContext.tenantId();
        String ip = IpUtils.clientIp(http);
        String loginId = request.getLoginId() == null ? "" : request.getLoginId().trim();

        Map<String, Object> result = new LinkedHashMap<>();
        result.put("sent", true);
        result.put("ttlSeconds", magicLinkTtlSeconds);

        // 限流键取自提交的 loginId 与 IP，且全部落在查账号之前，理由同 requestOtpLogin
        String loginIdHash = ContactChannels.hash(loginId);
        String ipHash = ContactChannels.hash(ip);
        rateLimiter.acquire("nexusiam:login:magic:ip:" + ipHash + ":10m", 600, magicLinkLimitPerIp10min, "魔法链接");
        rateLimiter.acquire("nexusiam:login:magic:ip:" + ipHash + ":1d", 86400, magicLinkLimitPerIpDay, "魔法链接");
        rateLimiter.acquire("nexusiam:login:magic:id:" + loginIdHash + ":1h", 3600, magicLinkLimitPerLoginIdHour, "魔法链接");
        rateLimiter.acquire("nexusiam:login:magic:sent:" + loginIdHash, magicLinkResendIntervalSeconds, 1, "魔法链接");

        // 租户关闭魔法链接则不签发，响应与「账号不存在」逐字段相同：开关状态也不能成为探针
        if (!magicLinkEnabled(tenantId, http)) {
            return result;
        }
        Optional<UserPrincipal> found = loginId.isBlank()
                ? Optional.empty()
                : userDirectory.findByLoginId(tenantId, loginId);
        if (found.isEmpty()) {
            return result;
        }
        UserPrincipal principal = found.get();
        // 未绑邮箱或状态非 ACTIVE 都不签发，响应仍与「账号不存在」逐字段相同：
        // 安全侧 fail closed（凭据不发给停用 / 离职 / 待激活账号），可用性侧 fail open（不可分辨）。
        // 刻意不调 assertAccountUsable：其 ACCOUNT_LOCKED / ACCOUNT_SUSPENDED 本身就是状态探测。
        // 口令登录需要明确报错（用户已交出凭据），匿名申请链接没有这个前提，一律回「已发送」。
        if (principal.getEmail() == null || principal.getEmail().isBlank()
                || !"ACTIVE".equals(principal.getStatus())) {
            return result;
        }

        OneTimeTokenService.IssuedToken issued = oneTimeTokenService.issue(tenantId,
                OneTimeTokenService.TYPE_MAGIC_LINK, principal.getId(), principal.getEmail(),
                "EMAIL",
                Map.of("redirectUri", request.getRedirectUri() == null ? "" : request.getRedirectUri()),
                magicLinkTtlSeconds, 1);

        String magicLink = portalUrls.link(tenantId, "/login/magic?token=" + issued.getToken());

        NotificationPort notify = notificationPortProvider.getIfAvailable();
        if (notify != null) {
            Map<String, Object> variables = new LinkedHashMap<>();
            variables.put("username", principal.getDisplayName());
            // 变量名对齐 builtin.email.magic-link 的 {{loginUrl}}；令牌本身不进 variables：
            // 模板不渲染它，而 variables 会原样写进 nxi_send_log，多存一份明文一次性凭据
            variables.put("loginUrl", magicLink);
            variables.put("ttlMinutes", Math.max(1, magicLinkTtlSeconds / 60));
            deliverQuietly(notify, NotificationPort.SendRequest.builder()
                    .tenantId(tenantId)
                    .channel("EMAIL")
                    .templateCode(TemplateSeedData.builtinCode("EMAIL", "MAGIC_LINK"))
                    .scene("MAGIC_LINK")
                    .recipients(List.of(principal.getEmail()))
                    .recipientUserId(principal.getId())
                    .recipientName(principal.getDisplayName())
                    .locale(request.getLocale())
                    .variables(variables)
                    .bizType("MAGIC_LINK")
                    .build());
        }
        return result;
    }

    public LoginResult verifyMagicLink(MagicLinkVerifyRequest request, HttpServletRequest http,
                                       HttpServletResponse response) {
        OneTimeTokenService.ConsumedToken consumed = oneTimeTokenService.consume(
                request.getToken(), OneTimeTokenService.TYPE_MAGIC_LINK, null);
        long tenantId = consumed.getTenantId();
        String ip = IpUtils.clientIp(http);
        String userAgent = http.getHeader("User-Agent");
        String fingerprint = DeviceService.deriveFingerprint(request.getDeviceFingerprint(), userAgent, ip);

        // 开关与门户渲染同源：租户关闭魔法链接后，签发侧静默、核销侧明确拒绝。
        // 此处精确报错不构成枚举探针，调用方已交出一枚有效的一次性凭据
        if (!magicLinkEnabled(tenantId, http)) {
            auditLoginFailure(tenantId, consumed.getUserId(), null, ip, userAgent, "MAGIC_LINK_DISABLED");
            throw new BizException(ErrorCode.UNSUPPORTED, "当前租户未开放魔法链接登录");
        }

        /*
         * 签发与核销之间管理员可能已停用、离职或锁定账号，故需这道闸。与验证码登录同一口径：
         * 调用方已交出有效一次性凭据，精确报错不构成枚举探针。
         * 用基础主体而非 loadFullPrincipal：assertAccountUsable 只读 status/id/username，
         * 后者会连角色、权限、组织一起加载，且它是 completeLogin 的第一行，提前调用会混淆
         * 「闸门是否拦下」的证据。读不到主体时不在此下结论，completeLogin 会报 USER_NOT_FOUND。
         */
        UserPrincipal principal = userDirectory.findById(tenantId, consumed.getUserId()).orElse(null);
        if (principal != null) {
            assertAccountUsable(tenantId, principal, ip, userAgent, principal.getUsername());
        }
        String username = principal == null ? null : principal.getUsername();

        // 必须使用 observe 的返回值判定设备封禁，否则管理员封禁的机器仍可通过魔法链接登录。
        DeviceService.DeviceSnapshot device = observeDevice(tenantId, consumed.getUserId(),
                request.getDeviceFingerprint(), userAgent, ip, http);
        if (device.isBlocked()) {
            auditLoginFailure(tenantId, consumed.getUserId(), username, ip, userAgent, "DEVICE_BLOCKED");
            throw new BizException(ErrorCode.FORBIDDEN, "当前设备已被管理员封禁");
        }
        RiskEnginePort.RiskAssessment risk = assessRisk(tenantId, principal, ip, userAgent, fingerprint,
                null, "MAGIC_LINK", device.isTrusted());

        return TenantContext.runAs(tenantId, false, () -> {
            // 魔法链接是单因子凭据（持有一个邮箱），必须过 MFA 策略引擎，否则开启魔法链接
            // 等于为这批用户关闭 MFA。passwordless=true 复用无密码那一档判定，
            // MODE_ALWAYS 与关闭 passwordlessExempt 时仍要求二段
            boolean trustedBypass = trustedDeviceBypassMfa && device.isTrusted();
            MfaPort.MfaRequirement requirement = evaluateMfaFor(tenantId, consumed.getUserId(), username, null,
                    ip, userAgent, fingerprint, risk.getScore(), trustedBypass, true);
            // 豁免只在 MfaPortImpl 判一次，此处不二次放行，理由同口令登录
            if (requirement != null && requirement.isRequired() && principal != null) {
                return beginSecondFactor(tenantId, principal, "MAGIC_LINK", false, null, null,
                        ip, userAgent, fingerprint, device, risk,
                        requirement.getAvailableFactors(), requirement.getPreferredFactor(), requirement.getReason(),
                        null, "login.magic_mfa_required");
            }
            // 闸门放在 runAs 里面：findUserOrNull 与 pendingAuthStore 都按当前租户作用域取数
            LoginResult gate = passwordChangeGate(tenantId, consumed.getUserId(), "MAGIC_LINK",
                    ip, userAgent, fingerprint, device.isTrusted(), false, null, risk);
            if (gate != null) {
                return gate;
            }
            return completeLogin(tenantId, consumed.getUserId(), "MAGIC_LINK", null,
                    ip, userAgent, fingerprint, device.isTrusted(), false, null, risk, http, response);
        });
    }

    // ------------------------------------------------------------------ 验证码首因子登录

    /**
     * 申请登录验证码：签发 {@code LOGIN_OTP} 令牌，把 6 位数字投递到邮箱或手机。
     *
     * <p>反枚举口径同 {@link #requestMagicLink}：一律返回相同的
     * {@code sent/channel/ttlSeconds/resendAfterSeconds}，与账号是否存在、状态是否可用、
     * 是否绑定该通道、投递是否成功均无关。</p>
     *
     * <p>与魔法链接的两点刻意差异：</p>
     * <ul>
     *   <li><b>要过人机校验</b>：魔法链接的滥用由按地址 + 按 IP 限流约束，而短信<b>按条计费</b>，
     *       匿名批量发送即成本攻击，须在签发前挡掉脚本。运维总闸关闭时 {@code requiredForPage} 返回
     *       false，门户 {@code login-options} 的 {@code captchaEnabled} 同源为 false，
     *       不会出现后端要校验而前端无输入框。</li>
     *   <li><b>验证码只走手工输入，不拼进链接</b>：一次性登录凭据进入浏览器历史 / Referer /
     *       邮件网关日志即视为泄露。</li>
     * </ul>
     */
    public Map<String, Object> requestOtpLogin(OtpLoginRequest request, HttpServletRequest http) {
        long tenantId = TenantContext.tenantId();
        String ip = IpUtils.clientIp(http);
        String channel = ContactChannels.normalizeChannel(request.getChannel());
        String notifyChannel = ContactChannels.notifyChannelOf(channel);
        String loginId = request.getLoginId() == null ? "" : request.getLoginId().trim();

        Map<String, Object> result = new LinkedHashMap<>();
        result.put("sent", true);
        result.put("channel", notifyChannel);
        result.put("ttlSeconds", otpTtlSeconds);
        // 重发间隔一并下发，门户倒计时读它而非写死 60（MfaChallenge 同做法）：
        // 调大 resend-interval-seconds 后，前端写死的数字会让用户提前重发并撞限流。
        // 三项均取自配置、与账号无关，不影响恒定响应。
        result.put("resendAfterSeconds", otpResendIntervalSeconds);

        // 人机校验在限流之前：验证码拦脚本，限流拦人；顺序颠倒会让脚本先耗尽正常用户配额。
        captchaService.requireVerifiedForPage(tenantId, "LOGIN", http.getServerName(),
                request.getCaptchaToken(), request.getCaptchaCode());

        // 限流键一律取自提交的 loginId 与 IP，不取解析出的联系方式：若只有账号存在才撞限流，
        // 「同一请求连发两次是否被限」即成为账号存在性探针，破坏恒定响应。
        // 代价是同一人的用户名 / 邮箱 / 手机号各有一份配额（至多三倍放大），
        // 按 IP 的 10 分钟与日窗口是硬上限。魔法链接与重置口令沿用同一口径。
        String loginIdHash = ContactChannels.hash(loginId);
        String ipHash = ContactChannels.hash(ip);
        rateLimiter.acquire("nexusiam:login:otp:ip:" + ipHash + ":10m", 600, otpLimitPerIp10min, "登录验证码");
        rateLimiter.acquire("nexusiam:login:otp:ip:" + ipHash + ":1d", 86400, otpLimitPerIpDay, "登录验证码");
        rateLimiter.acquire("nexusiam:login:otp:id:" + loginIdHash + ":1h", 3600, otpLimitPerLoginIdHour, "登录验证码");
                // 重发间隔单独一个键：窗口等于间隔、阈值为 1，第二次请求即触发限流
        rateLimiter.acquire("nexusiam:login:otp:sent:" + loginIdHash, otpResendIntervalSeconds, 1, "登录验证码");

        Optional<UserPrincipal> found = loginId.isBlank()
                ? Optional.empty()
                : userDirectory.findByLoginId(tenantId, loginId);
        if (found.isEmpty()) {
            return result;
        }
        UserPrincipal principal = found.get();
        String stored = ContactChannels.MOBILE.equals(channel) ? principal.getMobile() : principal.getEmail();
        // 归一化库里的值必须用不抛异常的版本：抛出「手机号格式不正确」会泄露
        // 「账号存在、只是手机号非法」这一信息。
        String target = ContactChannels.normalizeOrNull(channel, stored);
        // 未绑该通道或状态非 ACTIVE 都不签发，响应仍与「账号不存在」逐字段相同：
        // 安全侧 fail closed，可用性侧 fail open（不可分辨）。刻意不调 assertAccountUsable，
        // 其 ACCOUNT_LOCKED / ACCOUNT_SUSPENDED 本身即状态探测，理由同 requestMagicLink。
        if (target == null || !"ACTIVE".equals(principal.getStatus())) {
            return result;
        }

        String code = CodecUtils.numericOtp(Math.max(4, Math.min(10, otpDigits)));
        oneTimeTokenService.issue(tenantId, OneTimeTokenService.TYPE_LOGIN_OTP, principal.getId(), target,
                notifyChannel, Map.of(PURPOSE_KEY, PURPOSE_OTP_LOGIN), otpTtlSeconds, 1, code);

        NotificationPort notify = notificationPortProvider.getIfAvailable();
        if (notify != null) {
            Map<String, Object> variables = new LinkedHashMap<>();
            variables.put("username", principal.getDisplayName());
            // 与魔法链接相反，code 必须进 variables：MFA_CODE 两张模板都渲染 {{code}}。
            // 「令牌不进 variables」的前提是模板不渲染它，此处不成立。
            variables.put("code", code);
            variables.put("ttlMinutes", Math.max(1, otpTtlSeconds / 60));
            deliverQuietly(notify, NotificationPort.SendRequest.builder()
                    .tenantId(tenantId)
                    .channel(notifyChannel)
                    // 复用 MFA_CODE 场景：两张内置模板文案即「登录验证码」「仅用于本次登录」，
                    // 首因子登录与二段因子在渲染上无区别；凭据存储位置不同
                    // （此处落 nxi_one_time_token，MFA 二段落 Redis），互不可用，无安全耦合。
                    .templateCode(TemplateSeedData.builtinCode(notifyChannel, "MFA_CODE"))
                    .scene("MFA_CODE")
                    .recipients(List.of(target))
                    .recipientUserId(principal.getId())
                    .recipientName(principal.getDisplayName())
                    .locale(request.getLocale())
                    .variables(variables)
                    .bizType("OTP_LOGIN")
                    .build());
        }
        return result;
    }

    /**
     * 核销登录验证码并完成一段登录。
     *
     * <p>身份只来自令牌：{@code LOGIN_OTP} 签发时已绑定 userId 与投递目标，故<b>不再要求 loginId</b>，
     * 再问一次只会多出「申请填用户名、核销填邮箱」被判不一致的失败点，无安全增益。</p>
     *
     * <p>验证码一经证明正确立刻核销，与 {@link #verifyMagicLink} 同构：验过仍有效就不再是一次性凭据。
     * 后续闸门（账号状态、设备封禁）失败时用户本就登不进来，核销不损失可用凭据。</p>
     *
     * <p>租户取自令牌并与请求解析出的租户比对，不一致直接拒：魔法链接以令牌租户为准是因为它有 128 位、
     * 不可猜测，而 6 位数字码必须绑定调用方正在对话的租户。拒绝文案与「验证码不正确」相同，
     * 不构成探针 —— Host 解析错误时签发阶段 {@code findByLoginId} 就找不到人，不会有码发出。</p>
     */
    public LoginResult verifyOtpLogin(OtpLoginVerifyRequest request, HttpServletRequest http,
                                      HttpServletResponse response) {
        long tenantId = TenantContext.tenantId();
        String ip = IpUtils.clientIp(http);
        String userAgent = http.getHeader("User-Agent");
        String fingerprint = DeviceService.deriveFingerprint(request.getDeviceFingerprint(), userAgent, ip);
        String code = request.getCode() == null ? "" : request.getCode().trim();
        // 失败计数只能按 IP 落键：此刻无法确定主体，按令牌哈希落键则每换一枚验证码即换一把计数，
        // 等于没有上限。
        String failKey = "nexusiam:login:otp:fail:" + ContactChannels.hash(ip);
        // 6 位数字在 5 分钟有效期内有被穷举的可能，试错次数必须封顶
        rateLimiter.rejectIfExhausted(failKey, otpMaxAttempts, "验证码登录");

        OneTimeTokenService.ConsumedToken peeked;
        try {
            peeked = oneTimeTokenService.peek(code, OneTimeTokenService.TYPE_LOGIN_OTP);
        } catch (BizException e) {
            boolean expired = ErrorCode.TOKEN_EXPIRED.equals(e.getErrorCode());
            throw rejectOtp(failKey, tenantId, ip, userAgent,
                    expired ? ErrorCode.TOKEN_EXPIRED : ErrorCode.OTP_INVALID,
                    expired ? "验证码已过期，请重新获取" : "验证码不正确或已过期");
        }

        // 类型不匹配已由 peek 挡掉（注册核验码是 EMAIL_VERIFY / MOBILE_VERIFY），此处再查用途标记：
        // 两道校验并存，任一道被放宽也不会让注册验证码变成登录凭据。
        boolean foreignToken = !PURPOSE_OTP_LOGIN.equals(peeked.getPayload().get(PURPOSE_KEY))
                || peeked.getTenantId() == null || peeked.getTenantId() != tenantId
                || peeked.getUserId() == null;
        if (foreignToken) {
            throw rejectOtp(failKey, tenantId, ip, userAgent, ErrorCode.OTP_INVALID, "验证码不正确或已过期");
        }
                // peek 只检查过期与类型，不检查使用次数，已用判定需在此补充
        if (peeked.getUsedCount() != null && peeked.getUsedCount() >= 1) {
            throw rejectOtp(failKey, tenantId, ip, userAgent, ErrorCode.OTP_INVALID, "验证码已被使用，请重新获取");
        }

        OneTimeTokenService.ConsumedToken consumed;
        try {
            consumed = oneTimeTokenService.consume(code, OneTimeTokenService.TYPE_LOGIN_OTP, peeked.getUserId());
        } catch (BizException e) {
            throw rejectOtp(failKey, tenantId, ip, userAgent, ErrorCode.OTP_INVALID, "验证码不正确或已过期");
        }

        Long userId = consumed.getUserId();
        String firstFactor = "SMS".equalsIgnoreCase(consumed.getChannel())
                ? FIRST_FACTOR_SMS_OTP : FIRST_FACTOR_EMAIL_OTP;
        UserPrincipal principal = userDirectory.loadFullPrincipal(tenantId, userId);
        if (principal == null) {
            auditLoginFailure(tenantId, userId, null, ip, userAgent, "USER_NOT_FOUND");
            throw new BizException(ErrorCode.USER_NOT_FOUND);
        }
        // 签发与核销之间管理员可能已停用或锁定账号。此处精确报错不构成枚举探针：
        // 调用方已交出有效的一次性凭据，与匿名申请验证码的前提不同。
        assertAccountUsable(tenantId, principal, ip, userAgent, principal.getUsername());

        DeviceService.DeviceSnapshot device = observeDevice(tenantId, userId,
                request.getDeviceFingerprint(), userAgent, ip, http);
        if (device.isBlocked()) {
            auditLoginFailure(tenantId, userId, principal.getUsername(), ip, userAgent, "DEVICE_BLOCKED");
            throw new BizException(ErrorCode.FORBIDDEN, "当前设备已被管理员封禁");
        }

        RiskEnginePort.RiskAssessment risk = assessRisk(tenantId, principal, ip, userAgent,
                fingerprint, null, firstFactor, device.isTrusted());

        // 验证码是单因子凭据（持有一个邮箱 / 一部手机），仍须过 MFA 策略引擎，
        // 否则开启短信登录等于为这批用户关闭 MFA。passwordless=true 复用无密码那一档判定，
        // 默认配置下可观测行为与魔法链接一致；MODE_ALWAYS 与关闭豁免开关时仍生效。
        boolean trustedBypass = trustedDeviceBypassMfa && device.isTrusted();
        MfaPort.MfaRequirement requirement = evaluateMfaFor(tenantId, userId, principal.getUsername(), null,
                ip, userAgent, fingerprint, risk.getScore(), trustedBypass, true);
        // 豁免只在 MfaPortImpl 判一次，此处不二次放行，理由同口令登录。
        if (requirement != null && requirement.isRequired()) {
            return beginSecondFactor(tenantId, principal, firstFactor, false, null, null,
                    ip, userAgent, fingerprint, device, risk,
                    requirement.getAvailableFactors(), requirement.getPreferredFactor(), requirement.getReason(),
                    null, "login.otp_mfa_required");
        }

        LoginResult passwordGate = passwordChangeGate(tenantId, userId, firstFactor, ip, userAgent, fingerprint,
                device.isTrusted(), false, null, risk);
        if (passwordGate != null) {
            return passwordGate;
        }

        return completeLogin(tenantId, userId, firstFactor, null, ip, userAgent, fingerprint,
                device.isTrusted(), false, null, risk, http, response);
    }

    /**
     * 记一次试错、留一条登录失败审计，再抛出。
     *
     * <p>比 {@code RegisterService#reject} 多一条审计：本方法是<b>登录</b>端点，UEBA 的暴力破解判定读
     * {@code login_failure} 行，缺审计会让验证码登录成为检测盲区。刻意不发 {@code LOGIN_FAILURE}
     * 身份事件：它扇出到租户 webhook，而此处失败上限为 5，审计行已够 UEBA 使用。</p>
     *
     * <p>userId 与 username 一律传 null：核销阶段无法确定主体，填值会污染审计归因。</p>
     */
    private BizException rejectOtp(String failKey, long tenantId, String ip, String userAgent,
                                   ErrorCode code, String message) {
        rateLimiter.countFailure(failKey, otpTtlSeconds);
        auditLoginFailure(tenantId, null, null, ip, userAgent, "OTP_LOGIN_FAILED");
        return new BizException(code, message);
    }

    // ------------------------------------------------------------------ 忘记密码

    /**
     * 申请重置口令：签发 PASSWORD_RESET 令牌并投递到邮箱或手机。
     *
     * <p>反枚举口径同 {@link #requestMagicLink}：一律返回相同的 sent/channel/ttlSeconds，
     * 与账号是否存在、状态是否可用、是否绑定邮箱、投递是否成功均无关。</p>
     *
     * <p>收到令牌的用户走 POST /api/v1/one-time-tokens/password-reset 设置新口令；
     * 邮件里的链接回到登录页并带上令牌。</p>
     */
    public Map<String, Object> requestPasswordReset(ForgotPasswordRequest request, HttpServletRequest http) {
        long tenantId = TenantContext.tenantId();
        String ip = IpUtils.clientIp(http);
        boolean bySms = "SMS".equalsIgnoreCase(request.getChannel());
        String channel = bySms ? "SMS" : "EMAIL";

        Map<String, Object> result = new LinkedHashMap<>();
        result.put("sent", true);
        result.put("channel", channel);
        result.put("ttlSeconds", passwordResetTtlSeconds);

        // 键取自提交的 loginId 与 IP、全部落在查账号之前，口径同 requestOtpLogin。
        // 重置链接可改口令，匿名无配额批量发送既构成邮件滥发，也构成一次性凭据的批量投放
        String loginId = request.getLoginId() == null ? "" : request.getLoginId().trim();
        String loginIdHash = ContactChannels.hash(loginId);
        String ipHash = ContactChannels.hash(ip);
        rateLimiter.acquire("nexusiam:login:reset:ip:" + ipHash + ":10m", 600, passwordResetLimitPerIp10min, "重置口令");
        rateLimiter.acquire("nexusiam:login:reset:ip:" + ipHash + ":1d", 86400, passwordResetLimitPerIpDay, "重置口令");
        rateLimiter.acquire("nexusiam:login:reset:id:" + loginIdHash + ":1h", 3600, passwordResetLimitPerLoginIdHour, "重置口令");
        rateLimiter.acquire("nexusiam:login:reset:sent:" + loginIdHash, passwordResetResendIntervalSeconds, 1, "重置口令");

        Optional<UserPrincipal> found = loginId.isBlank()
                ? Optional.empty()
                : userDirectory.findByLoginId(tenantId, loginId);
        if (found.isEmpty()) {
            return result;
        }
        UserPrincipal principal = found.get();
        String target = bySms ? principal.getMobile() : principal.getEmail();
        // 挂起 / 离职 / 锁定账号不发重置链接，但仍然回同样的响应
        if (target == null || target.isBlank() || !"ACTIVE".equals(principal.getStatus())) {
            return result;
        }

        OneTimeTokenService.IssuedToken issued = oneTimeTokenService.issue(tenantId,
                OneTimeTokenService.TYPE_PASSWORD_RESET, principal.getId(), target, channel,
                Map.of("loginId", request.getLoginId()),
                passwordResetTtlSeconds, 1);

        String resetUrl = portalUrls.link(tenantId, "/login?reset=" + issued.getToken());

        NotificationPort notify = notificationPortProvider.getIfAvailable();
        if (notify != null) {
            Map<String, Object> variables = new LinkedHashMap<>();
            variables.put("username", principal.getDisplayName());
            variables.put("resetUrl", resetUrl);
            variables.put("code", issued.getToken());
            variables.put("ttlMinutes", Math.max(1, passwordResetTtlSeconds / 60));
            deliverQuietly(notify, NotificationPort.SendRequest.builder()
                    .tenantId(tenantId)
                    .channel(channel)
                    // 按渠道取内置模板：邮件与短信各有一张 password-reset，不能一律传场景名
                    // "PASSWORD_RESET"（库里查不到）。本接口响应恒定以防账号枚举，
                    // 模板取错时用户看到「已发送」却收不到任何通知
                    .templateCode(TemplateSeedData.builtinCode(channel, "PASSWORD_RESET"))
                    .scene("PASSWORD_RESET")
                    .recipients(List.of(target))
                    .recipientUserId(principal.getId())
                    .recipientName(principal.getDisplayName())
                    .locale(request.getLocale())
                    .variables(variables)
                    .bizType("PASSWORD_RESET")
                    .build());
        }

        eventPublisher.publish(IdentityEvent.of(IdentityEvents.USER_PASSWORD_RESET_REQUESTED, tenantId)
                .with("userId", principal.getId())
                .with("channel", channel)
                .with("ip", ip));
        return result;
    }

    // ------------------------------------------------------------------ Passkey 无密码登录

    /**
     * 发起 Passkey 一段登录挑战。
     *
     * <p>不要求先提交用户名：挑战不带 allowCredentials，由认证器列出本机可发现凭证，
     * 用户选定后服务端从凭证反查主体。这是无密码优先的入口。</p>
     */
    public MfaPort.MfaChallenge beginPasskeyLogin(HttpServletRequest http) {
        long tenantId = TenantContext.tenantId();
        MfaPort mfaPort = requireMfaPort();
        String ip = IpUtils.clientIp(http);
        String userAgent = http.getHeader("User-Agent");
        return mfaPort.issueChallenge(MfaPort.MfaChallengeRequest.builder()
                .tenantId(tenantId)
                .factor("PASSKEY")
                .usernameless(true)
                .ip(ip)
                .deviceName(userAgent == null ? null : IpUtils.userAgentBrowser(userAgent))
                .browser(userAgent == null ? null : IpUtils.userAgentBrowser(userAgent))
                .build());
    }

    public LoginResult verifyPasskeyLogin(PasskeyLoginRequest request, HttpServletRequest http,
                                          HttpServletResponse response) {
        long tenantId = TenantContext.tenantId();
        MfaPort mfaPort = requireMfaPort();
        String ip = IpUtils.clientIp(http);
        String userAgent = http.getHeader("User-Agent");
        String fingerprint = DeviceService.deriveFingerprint(request.getDeviceFingerprint(), userAgent, ip);

        MfaPort.MfaVerifyRequest verifyRequest = MfaPort.MfaVerifyRequest.builder()
                .tenantId(tenantId)
                .factor("PASSKEY")
                .challengeId(request.getChallengeId())
                .credentialId(request.getCredentialId())
                .authenticatorResponseJson(request.getAuthenticatorResponseJson())
                .ip(ip)
                .userAgent(userAgent)
                .deviceFingerprint(fingerprint)
                .build();
        // SPI 的 MfaVerifyResult 不带 UV 位，而是否执行过用户验证决定该凭证是否构成完成 MFA，
        // 故本平台适配器在场时走 verifyDetailed 取回该位；其他实现一律按未验证处理
        MfaPort.MfaVerifyResult result;
        boolean userVerified;
        if (mfaPort instanceof MfaPortImpl impl) {
            MfaPortImpl.DetailedOutcome detailed = impl.verifyDetailed(verifyRequest);
            result = detailed.getResult();
            userVerified = detailed.isUserVerified();
        } else {
            result = mfaPort.verify(verifyRequest);
            userVerified = false;
        }

        if (!result.isSuccess() || result.getUserId() == null) {
            auditLoginFailure(tenantId, null, null, ip, userAgent, "PASSKEY_FAILED");
            eventPublisher.publish(IdentityEvent.of(IdentityEvents.MFA_FAILED, tenantId)
                    .with("factor", "PASSKEY")
                    .with("reason", result.getFailureReason())
                    .with("ip", ip));
            throw new BizException(ErrorCode.WEBAUTHN_FAILED,
                    result.getFailureReason() == null ? "Passkey 校验失败" : result.getFailureReason());
        }

        // 凭证可能注册在别的租户下（平台级 Passkey），以校验结果为准
        long resolvedTenant = result.getTenantId() == null ? tenantId : result.getTenantId();
        // Passkey 校验通过只证明持有私钥，不证明账号此刻可用，故必须过 assertAccountUsable，
        // 否则停用 / 离职 / 锁定账号仍可登录。与魔法链接同一口径：基础主体够用，
        // loadFullPrincipal 留给 completeLogin。
        UserPrincipal principal = userDirectory.findById(resolvedTenant, result.getUserId()).orElse(null);
        if (principal != null) {
            assertAccountUsable(resolvedTenant, principal, ip, userAgent, principal.getUsername());
        }
        String username = principal == null ? null : principal.getUsername();

        // 与口令、验证码、魔法链接同一口径：必须使用 observe 的返回值判定设备封禁。
        DeviceService.DeviceSnapshot device = observeDevice(resolvedTenant, result.getUserId(),
                request.getDeviceFingerprint(), userAgent, ip, http);
        if (device.isBlocked()) {
            auditLoginFailure(resolvedTenant, result.getUserId(), username, ip, userAgent, "DEVICE_BLOCKED");
            throw new BizException(ErrorCode.FORBIDDEN, "当前设备已被管理员封禁");
        }
        RiskEnginePort.RiskAssessment risk = assessRisk(resolvedTenant, principal, ip, userAgent, fingerprint,
                null, "PASSKEY", device.isTrusted());
        if (userVerified) {
            eventPublisher.publish(IdentityEvent.of(IdentityEvents.MFA_VERIFIED, resolvedTenant)
                    .with("userId", result.getUserId())
                    .with("factor", "PASSKEY")
                    .with("ip", ip));
        }

        return TenantContext.runAs(resolvedTenant, false, () -> {
            // 只有执行过用户验证（PIN / 生物识别）的断言才构成「持有 + 本人」两因素。免 PIN 的凭证只证明持有，
            // 不能记为已完成 MFA，也不适用无密码豁免（该豁免的前提是断言含本人证明）。
            // 刻意不直接拒绝：只持有一枚免 PIN 凭证的用户仍可按策略补一个因子登录
            boolean trustedBypass = trustedDeviceBypassMfa && device.isTrusted();
            MfaPort.MfaRequirement requirement = evaluateMfaFor(resolvedTenant, result.getUserId(), username, null,
                    ip, userAgent, fingerprint, risk.getScore(), trustedBypass, userVerified);
            if (requirement != null && requirement.isRequired() && principal != null) {
                return beginSecondFactor(resolvedTenant, principal, "PASSKEY", false, null, null,
                        ip, userAgent, fingerprint, device, risk,
                        requirement.getAvailableFactors(), requirement.getPreferredFactor(), requirement.getReason(),
                        null, "login.passkey_mfa_required");
            }
                        // Passkey 全程不涉及口令，必须经过这道闸门，否则「首登必须设口令」在该路径上不生效
            LoginResult gate = passwordChangeGate(resolvedTenant, result.getUserId(), "PASSKEY",
                    ip, userAgent, fingerprint, device.isTrusted(), false, null, risk);
            if (gate != null) {
                return gate;
            }
            return completeLogin(resolvedTenant, result.getUserId(), "PASSKEY", userVerified ? "PASSKEY" : null,
                    ip, userAgent, fingerprint, device.isTrusted(), false, null, risk, http, response);
        });
    }

    // ------------------------------------------------------------------ 登录收尾

    /**
     * 强制改密闸门：需要拦截时返回带 {@code passwordChangeToken} 的待定结果，不需要时返回 {@code null}。
     *
     * <p>外部身份源同步的用户无 {@code nxi_credential} 行，{@code UserService#createFromSource}
     * 给这批人打上首登必须改密标记。该标记不能只在口令登录读取：开启 MFA 的用户在一段即被引去二段票据、
     * MFA 通过后直接建会话，魔法链接与 Passkey 又不经过口令。故闸门挂在四条「控制台有页面能渲染结果」的
     * {@link #completeLogin} 之前。</p>
     *
     * <p>刻意不放进 {@code completeLogin} 内部：协议层（OIDC / SAML / CAS / Forward Auth）也调它，
     * 那些是重定向流程，非 SUCCESS 状态无页面能接。联邦登录（{@code completeExternalLogin}）同样不拦：
     * 上游 JIT 建号显式把标记写为 false，该标记只可能来自管理员手工设置，卡在改密页会中断 SSO。</p>
     *
     * <p>用户读不到时返回 {@code null}，由 {@code completeLogin} 报 USER_NOT_FOUND。</p>
     */
    private LoginResult passwordChangeGate(long tenantId, Long userId, String firstFactor, String ip,
                                           String userAgent, String fingerprint, boolean trustedDevice,
                                           boolean rememberMe, Long appId, RiskEnginePort.RiskAssessment risk) {
        UserEntity entity = findUserOrNull(tenantId, userId);
        if (entity == null) {
            return null;
        }
        boolean mustChange = Integer.valueOf(1).equals(entity.getMustChangePassword());
        boolean expired = passwordService.isExpired(entity);
        if (!mustChange && !expired) {
            return null;
        }
        String level = risk == null ? "LOW" : risk.getLevel();
        String token = pendingAuthStore.create(PendingAuthentication.builder()
                .tenantId(tenantId)
                .userId(userId)
                .username(entity.getUsername())
                .stage(STAGE_PASSWORD_CHANGE)
                .firstFactor(firstFactor)
                .ip(ip)
                .userAgent(userAgent)
                .deviceFingerprint(fingerprint)
                .trustedDevice(trustedDevice)
                .rememberMe(rememberMe)
                .appId(appId)
                .riskScore(risk == null ? 0 : risk.getScore())
                .riskLevel(level)
                .mfaAttempts(0)
                .build());
        return LoginResult.builder()
                .status(mustChange ? LoginResult.STATUS_MUST_CHANGE_PASSWORD : LoginResult.STATUS_PASSWORD_EXPIRED)
                .passwordChangeToken(token)
                .mfaTokenExpiresIn(pendingAuthStore.ttlSeconds())
                .riskLevel(level)
                .build();
    }

    /**
     * 认证成功后的统一收尾：加载完整主体 → 登记会话 → 写入 SecurityContext → 审计与事件。
     * 协议层（OIDC/SAML/CAS/Forward Auth）同样调用此方法，确保行为一致。
     */
    public LoginResult completeLogin(long tenantId, Long userId, String authMethod, String mfaUsed,
                                     String ip, String userAgent, String fingerprint, boolean trustedDevice,
                                     boolean rememberMe, Long appId,
                                     RiskEnginePort.RiskAssessment risk,
                                     HttpServletRequest http, HttpServletResponse response) {
        return completeLogin(tenantId, userId, authMethod, mfaUsed, ip, userAgent, fingerprint, trustedDevice,
                rememberMe, appId, risk, http, response, null);
    }

    /**
     * {@code passwordBackend} 非空时只多一个审计 detail 键，用于区分口令由外部目录校验。
     * 为 null 时 {@code addDetail} 直接忽略，既有路径的审计行不变；
     * 不新造审计类别，也不改 authMethod 词表（会话与门户 enabledMethods 共用同一套字面量）。
     */
    private LoginResult completeLogin(long tenantId, Long userId, String authMethod, String mfaUsed,
                                      String ip, String userAgent, String fingerprint, boolean trustedDevice,
                                      boolean rememberMe, Long appId,
                                      RiskEnginePort.RiskAssessment risk,
                                      HttpServletRequest http, HttpServletResponse response,
                                      String passwordBackend) {
        UserPrincipal principal = userDirectory.loadFullPrincipal(tenantId, userId);
        if (principal == null) {
            throw new BizException(ErrorCode.USER_NOT_FOUND);
        }

        HttpSession oldSession = http.getSession(false);
        if (oldSession != null) {
            oldSession.invalidate();
        }
        HttpSession session = http.getSession(true);

        principal.setLoginIp(ip);
        principal.setDeviceFingerprint(fingerprint);
        principal.setMfaCompleted(mfaUsed != null);
        principal.setRiskScore(risk == null ? 0 : risk.getScore());
        principal.setSessionId(session.getId());
        principal.setLastLoginAt(LocalDateTime.now());

        SessionPort sessionPort = sessionPortProvider.getIfAvailable();
        SessionPort.SessionInfo sessionInfo = null;
        if (sessionPort != null) {
            sessionInfo = sessionPort.register(SessionPort.RegisterRequest.builder()
                    .tenantId(tenantId)
                    .userId(userId)
                    .principalName(principal.getUsername())
                    .principalType(principal.getPrincipalType())
                    .httpSessionId(session.getId())
                    .ip(ip)
                    .userAgent(userAgent)
                    .deviceFingerprint(fingerprint)
                    .authMethod(authMethod)
                    .mfaUsed(mfaUsed)
                    .riskScore(risk == null ? 0 : risk.getScore())
                    .riskLevel(risk == null ? "LOW" : risk.getLevel())
                    .appId(appId)
                    .rememberMe(rememberMe)
                    .build());
        }

        int absoluteMinutes = applySessionTimeout(session, sessionInfo, rememberMe);

        SecurityContext context = SecurityContextHolder.createEmptyContext();
        context.setAuthentication(new UsernamePasswordAuthenticationToken(
                principal, null, principal.getAuthorities()));
        SecurityContextHolder.setContext(context);
        securityContextRepository.saveContext(context, http, response);

        writeDeviceCookies(response, tenantId, userId, fingerprint, absoluteMinutes, trustedDevice, mfaUsed);

        userService.recordLoginSuccess(tenantId, userId, ip);

        AuditEvent auditEvent = AuditEvent.builder()
                .tenantId(tenantId)
                .category(AuditCategory.AUTHENTICATION)
                .eventType(IdentityEvents.LOGIN_SUCCESS)
                .action("login")
                .result(AuditResult.SUCCESS)
                .severity(AuditSeverity.INFO)
                .actorType(principal.getPrincipalType())
                .actorId(String.valueOf(userId))
                .actorName(principal.getUsername())
                .actorIp(ip)
                .actorUserAgent(userAgent)
                .actorDevice(fingerprint)
                .resource("login")
                .build();
        auditEvent.addDetail("authMethod", authMethod);
        auditEvent.addDetail("passwordBackend", passwordBackend);
        auditEvent.addDetail("mfaUsed", mfaUsed);
        auditEvent.addDetail("riskScore", risk == null ? 0 : risk.getScore());
        auditEvent.addDetail("riskLevel", risk == null ? "LOW" : risk.getLevel());
        auditEvent.addDetail("rememberMe", rememberMe);
        auditService.record(auditEvent);

        eventPublisher.publish(IdentityEvent.of(IdentityEvents.LOGIN_SUCCESS, tenantId)
                .with("userId", userId)
                .with("username", principal.getUsername())
                .with("authMethod", authMethod)
                .with("mfaUsed", mfaUsed)
                .with("ip", ip)
                .with("riskLevel", risk == null ? "LOW" : risk.getLevel())
                .with("sessionId", session.getId()));

        if (risk != null && risk.isAtLeast(70)) {
            eventPublisher.publish(IdentityEvent.of(IdentityEvents.RISK_DETECTED, tenantId)
                    .with("userId", userId)
                    .with("score", risk.getScore())
                    .with("level", risk.getLevel())
                    .with("explain", risk.getExplainText())
                    .with("ip", ip));
        }

        // 与 /me 保持同一份字段：magic link 落地页直接用 LoginResult.user 填 session store，
        // 少给 verified 两列会让界面持续显示「未验证」直到下次刷新。
        CurrentUserVO user = toCurrentUser(principal, findUserOrNull(tenantId, userId),
                sessionInfo, session.getId(), absoluteMinutes);
        return LoginResult.builder()
                .status(LoginResult.STATUS_SUCCESS)
                .user(user)
                .sessionId(session.getId())
                .sessionExpireAt(user.getSessionExpireAt())
                .riskLevel(risk == null ? "LOW" : risk.getLevel())
                .riskExplain(risk == null ? null : risk.getExplainText())
                .build();
    }

    // ------------------------------------------------------------------ 改密 / 登出 / 当前用户

    public void changePassword(ChangePasswordRequest request, HttpServletRequest http) {
        // 自助改密按 revokeOtherSessions 自行决定是否吊销（见下方显式调用），
        // 必须抑制口令变更事件监听器在这条链路上的吊销，否则勾选「保留其他会话」仍会终止当前会话。
        SessionRevocationScope.enter(Boolean.FALSE.equals(request.getRevokeOtherSessions()));
        try {
            long tenantId = TenantContext.tenantId();
            Long userId;
            if (request.getPasswordChangeToken() != null && !request.getPasswordChangeToken().isBlank()) {
                PendingAuthentication pending = pendingAuthStore.requireStage(
                        request.getPasswordChangeToken(), STAGE_PASSWORD_CHANGE);
                userId = pending.getUserId();
                tenantId = pending.getTenantId();
            } else {
                userId = SecurityUtils.currentUserId();
            }
            if (userId == null) {
                throw new BizException(ErrorCode.UNAUTHENTICATED);
            }
            Long finalUserId = userId;
            Long finalTenantId = tenantId;
            boolean byToken = request.getPasswordChangeToken() != null
                    && !request.getPasswordChangeToken().isBlank();
                        // 自助分支须保留发起改密的这条会话，会话 ID 必须在清理 SecurityContext 之前取出
            String keepSessionId = byToken ? null
                    : SecurityUtils.currentPrincipal().map(UserPrincipal::getSessionId).orElse(null);
            TenantContext.runAs(finalTenantId, false, () -> {
                if (byToken) {
                    // 票据流程（首登强制改密 / 口令过期）走重置语义：一次性票据已由 requireStage
                    // 校验并绑定 userId，票据即身份证明，且此刻用户没有会话可保留。
                    passwordService.resetPasswordByUser(finalTenantId, finalUserId, request.getNewPassword());
                } else {
                    passwordService.changePassword(finalTenantId, finalUserId, request.getNewPassword());
                }
                return null;
            });
            if (request.getPasswordChangeToken() != null) {
                pendingAuthStore.delete(request.getPasswordChangeToken());
            }
            if (!Boolean.FALSE.equals(request.getRevokeOtherSessions())) {
                SessionPort sessionPort = sessionPortProvider.getIfAvailable();
                if (sessionPort != null) {
                    sessionPort.revokeAllOfUser(finalTenantId, finalUserId,
                            SessionPort.REASON_PASSWORD_CHANGED, keepSessionId);
                }
            }
            if (byToken) {
                // 只有票据分支清会话：它本无登录态，清掉的是可能残留的匿名上下文。
                // 自助改密保留当前会话：其他设备已全部吊销，这是不再校验旧口令的补偿控制。
                SecurityContextHolder.clearContext();
                HttpSession session = http.getSession(false);
                if (session != null) {
                    session.invalidate();
                }
            }
            // user.password.changed 由 PasswordService.store 在事务内发出，此处不补发：
            // WebhookEventListener 是普通 @EventListener，重复发布会让订阅方收到两次改密通知。
        } finally {
            SessionRevocationScope.exit();
        }
    }

    public void logout(HttpServletRequest http, HttpServletResponse response, String reason) {
        // 归一只做一次，会话模块、审计 detail 与事件负载使用同一个值。
        // 若三处各自使用调用方的原始字符串，SessionService.normalizeReason 会另行收敛，
        // 同一次登出在 nxi_session.logout_reason 与 nxi_audit_log 的 detail.reason 里会记成两个值。
        String canonical = SessionPort.canonicalReason(reason);
        if (canonical == null) {
            if (reason != null && !reason.isBlank()) {
                log.warn("未知的登出原因 {}，已按 {} 记录；调用方应改用 SessionPort.REASON_* 常量",
                        reason, SessionPort.REASON_USER);
            }
            canonical = SessionPort.REASON_USER;
        }
        UserPrincipal principal = SecurityUtils.currentPrincipal().orElse(null);
        HttpSession session = http.getSession(false);
        String sessionId = session == null ? null : session.getId();
        long tenantId = principal != null && principal.getTenantId() != null
                ? principal.getTenantId() : TenantContext.tenantId();

        SessionPort sessionPort = sessionPortProvider.getIfAvailable();
        if (sessionPort != null && sessionId != null) {
            try {
                sessionPort.singleLogout(sessionId, canonical);
            } catch (Exception e) {
                log.warn("单点登出部分失败: {}", e.getMessage());
            }
        }
        if (principal != null) {
            AuditEvent auditEvent = AuditEvent.builder()
                    .tenantId(tenantId)
                    .category(AuditCategory.SESSION)
                    .eventType(IdentityEvents.LOGOUT)
                    .action("logout")
                    .result(AuditResult.SUCCESS)
                    .actorType(principal.getPrincipalType())
                    .actorId(String.valueOf(principal.getId()))
                    .actorName(principal.getUsername())
                    .actorIp(IpUtils.clientIp(http))
                    .resource("session")
                    .build();
            auditEvent.addDetail("reason", canonical);
            auditEvent.addDetail("sessionId", sessionId);
            auditService.record(auditEvent);
            eventPublisher.publish(IdentityEvent.of(IdentityEvents.LOGOUT, tenantId)
                    .with("userId", principal.getId())
                    .with("sessionId", sessionId)
                    .with("reason", canonical));
        }
        SecurityContextHolder.clearContext();
        if (session != null) {
            session.invalidate();
        }
        trustedDeviceService.clearCookies(response);
    }

    public CurrentUserVO currentUser(HttpServletRequest http) {
        UserPrincipal principal = SecurityUtils.requirePrincipal();
        SessionPort sessionPort = sessionPortProvider.getIfAvailable();
        HttpSession session = http.getSession(false);
        SessionPort.SessionInfo info = sessionPort == null || session == null
                ? null : sessionPort.find(session.getId());
        if (sessionPort != null && session != null) {
            sessionPort.touch(session.getId(), IpUtils.clientIp(http), principal.getDeviceFingerprint());
        }
        // 必须重读用户行：主体是登录时刻的快照，而 /me 是控制台唯一能反映本人刚改资料的路径。
        // 直接沿用主体会使更换头像、绑定邮箱后刷新仍显示旧值。
        UserEntity fresh = findUserOrNull(principal.getTenantId(), principal.getId());
        return toCurrentUser(principal, fresh, info, session == null ? null : session.getId(), absoluteTimeoutMinutes);
    }

    // ------------------------------------------------------------------ 内部工具

    private void assertAccountUsable(long tenantId, UserPrincipal principal, String ip,
                                     String userAgent, String loginId) {
        String status = principal.getStatus();
        ErrorCode error = switch (status == null ? "" : status) {
            case "ACTIVE" -> null;
            /*
             * LOCKED 不在此统一拒绝。连续失败触发的锁定带时限（locked_until，策略默认 30 分钟），
             * 到期必须允许登录，否则 recordLoginSuccess() 里的到期自动解锁永远不会执行，
             * 账号变成需管理员介入的永久锁定。判定交给下面的 isLocked()：
             * 有时限的按时间判定，管理员手工锁定的（无时限）继续拦截。
             */
            case "LOCKED" -> null;
            case "SUSPENDED" -> ErrorCode.ACCOUNT_SUSPENDED;
            case "PENDING_ACTIVATION", "PENDING" -> ErrorCode.ACCOUNT_NOT_ACTIVATED;
            case "OFFBOARDED" -> ErrorCode.ACCOUNT_OFFBOARDED;
            default -> ErrorCode.ACCOUNT_SUSPENDED;
        };
        if (error != null) {
            auditLoginFailure(tenantId, principal.getId(), principal.getUsername(), ip, userAgent, error.name());
            throw new BizException(error);
        }
        UserEntity entity = findUserOrNull(tenantId, principal.getId());
        // 读不到用户行时不能因「状态是 LOCKED」而放行：那说明主体与库已不自洽，一律按锁定失败关闭
        boolean locked = entity == null ? "LOCKED".equals(status) : userService.isLocked(entity);
        if (locked) {
            auditLoginFailure(tenantId, principal.getId(), principal.getUsername(), ip, userAgent, "ACCOUNT_LOCKED");
            throw new BizException(ErrorCode.ACCOUNT_LOCKED);
        }
    }

    /**
     * UserService 只提供会抛异常的 requireUser，登录链路需要「查不到即 null」的语义。
     * 入参用装箱类型：{@code principal.getTenantId()} 本身是 Long，在此拆箱会把「主体没有租户」
     * 变成 NPE，而调用方需要的是 null。
     */
    private UserEntity findUserOrNull(Long tenantId, Long userId) {
        if (tenantId == null || userId == null) {
            return null;
        }
        try {
            return userService.requireUser(tenantId, userId);
        } catch (BizException e) {
            return null;
        }
    }

    /**
     * 投递匿名流程的通知：模板缺失、渲染失败、SMTP 不可用一律捕获后不抛出。失败细节已落在发送日志里，
     * 冒泡到调用方会使响应泄露账号是否存在。
     */
    private void deliverQuietly(NotificationPort notify, NotificationPort.SendRequest request) {
        try {
            NotificationPort.SendResult sent = notify.send(request);
            if (sent != null && !sent.isSuccess()) {
                log.warn("通知投递未成功: template={}, channel={}, errorCode={}, errorMessage={}",
                        request.getTemplateCode(), request.getChannel(), sent.getErrorCode(), sent.getErrorMessage());
            }
        } catch (Exception e) {
            log.warn("通知投递异常: template={}, channel={}, cause={}",
                    request.getTemplateCode(), request.getChannel(), e.getMessage());
        }
    }

    private void upgradePasswordHashIfNeeded(long tenantId, Long userId, String rawPassword,
                                             UserDirectoryPort.PasswordCredential credential) {
        if (credential == null || credential.secret() == null) {
            return;
        }
        if (!passwordHasher.needsUpgrade(credential.secret(), credential.algorithm(), preferredPasswordAlgorithm)) {
            return;
        }
        try {
            passwordService.rehashPassword(tenantId, userId, rawPassword);
        } catch (Exception e) {
            log.warn("口令哈希升级失败（不影响本次登录）: {}", e.getMessage());
        }
    }

    private RiskEnginePort.RiskAssessment assessRisk(long tenantId, UserPrincipal principal, String ip,
                                                     String userAgent, String fingerprint, Long appId,
                                                     String authType, boolean trustedDevice) {
        RiskEnginePort engine = riskEngineProvider.getIfAvailable();
        if (engine == null) {
            return RiskEnginePort.RiskAssessment.builder().score(0).level("LOW").build();
        }
        try {
            return engine.assess(RiskEnginePort.RiskContext.builder()
                    .tenantId(tenantId)
                    .userId(principal == null ? null : principal.getId())
                    .username(principal == null ? null : principal.getUsername())
                    .ip(ip)
                    .userAgent(userAgent)
                    .deviceFingerprint(fingerprint)
                    .appId(appId)
                    .authType(authType)
                    .trustedDeviceCookiePresent(trustedDevice)
                    .build());
        } catch (Exception e) {
            log.warn("风险评估失败，按低风险继续: {}", e.getMessage());
            return RiskEnginePort.RiskAssessment.builder().score(0).level("LOW").build();
        }
    }

    /**
     * 供协议层复用：外部 IdP 回调成功后直接完成登录。
     *
     * <p>刻意不过 {@link #passwordChangeGate}：这是重定向流程（SAML ACS / OIDC 回调 / Forward Auth），
     * 非 SUCCESS 的 {@link LoginResult} 没有页面能接。且上游 IdP 的 JIT 建号显式把
     * must_change_password 写为 false，该标记只可能来自管理员手工设置，卡在改密页会中断 SSO。
     * 只有控制台能渲染结果的四条路（口令 / MFA 二段 / 魔法链接 / Passkey）挂闸门。</p>
     */
    public LoginResult completeExternalLogin(long tenantId, Long userId, String authMethod, Long appId,
                                             String ip, String userAgent, String fingerprint,
                                             HttpServletRequest http, HttpServletResponse response) {
        RiskEnginePort.RiskAssessment risk = assessRisk(tenantId, null, ip, userAgent, fingerprint,
                appId, authMethod, false);
        return completeLogin(tenantId, userId, authMethod, null, ip, userAgent, fingerprint,
                false, false, appId, risk, http, response);
    }

    public MfaPort.MfaRequirement evaluateMfaFor(Long tenantId, Long userId, String username, Long appId,
                                                 String ip, String userAgent, String fingerprint,
                                                 int riskScore, boolean trustedDevice, boolean passwordless) {
        MfaPort mfaPort = mfaPortProvider.getIfAvailable();
        if (mfaPort == null) {
            return MfaPort.MfaRequirement.builder().required(false).availableFactors(List.of()).build();
        }
        return mfaPort.evaluate(MfaPort.MfaEvaluationContext.builder()
                .tenantId(tenantId).userId(userId).username(username).appId(appId)
                .ip(ip).userAgent(userAgent).deviceFingerprint(fingerprint)
                .riskScore(riskScore).trustedDevice(trustedDevice)
                .firstFactorPasswordless(passwordless)
                .build());
    }

    private MfaPort requireMfaPort() {
        MfaPort mfaPort = mfaPortProvider.getIfAvailable();
        if (mfaPort == null) {
            throw new BizException(ErrorCode.UNSUPPORTED, "MFA 能力未启用");
        }
        return mfaPort;
    }

    private void auditLoginFailure(long tenantId, Long userId, String username, String ip,
                                   String userAgent, String reason) {
        AuditEvent auditEvent = AuditEvent.builder()
                .tenantId(tenantId)
                .category(AuditCategory.AUTHENTICATION)
                .eventType(IdentityEvents.LOGIN_FAILURE)
                .action("login")
                .result(AuditResult.FAILURE)
                .severity(AuditSeverity.WARN)
                .actorType(UserPrincipal.TYPE_USER)
                .actorId(userId == null ? null : String.valueOf(userId))
                .actorName(username)
                .actorIp(ip)
                .actorUserAgent(userAgent)
                .errorCode(reason)
                .resource("login")
                .build();
        auditEvent.addDetail("reason", reason);
        auditService.record(auditEvent);
    }

    /**
     * 组装「当前用户」视图。
     *
     * @param fresh 用户表的当前行，查不到时为 null，整体退回主体快照。
     *              <b>头像、邮箱、手机号以它为准</b>：主体是登录时缓存进会话的，
     *              本人可随时在个人设置里换头像、绑新邮箱；verified 两列与手机国家码不在
     *              {@code UserPrincipal} 上，只有重读才取得到。
     *              权限、角色、组织、状态仍取主体：按设计需重新登录才生效，
     *              会话中途变更会让界面显示的权限与已下发令牌不一致。
     */
    private CurrentUserVO toCurrentUser(UserPrincipal principal, UserEntity fresh,
                                        SessionPort.SessionInfo info,
                                        String httpSessionId, int fallbackAbsoluteMinutes) {
        LocalDateTime expireAt = info != null && info.getAbsoluteExpireAt() != null
                ? info.getAbsoluteExpireAt()
                : LocalDateTime.now().plusMinutes(fallbackAbsoluteMinutes);
        return CurrentUserVO.builder()
                .id(principal.getId())
                .tenantId(principal.getTenantId())
                .tenantCode(principal.getTenantCode())
                .username(principal.getUsername())
                .displayName(principal.getDisplayName())
                .email(fresh != null ? fresh.getEmail() : principal.getEmail())
                // 读不到行时缺省而非 false：NON_NULL 会把它从 JSON 去掉，界面显示「未知」，
                // 优于把已验证的地址断言为「未验证」。
                .emailVerified(fresh == null ? null : verified(fresh.getEmailVerified()))
                .mobile(fresh != null ? fresh.getMobile() : principal.getMobile())
                .mobileCountryCode(fresh == null ? null : fresh.getMobileCountryCode())
                .mobileVerified(fresh == null ? null : verified(fresh.getMobileVerified()))
                .avatar(fresh != null ? fresh.getAvatar() : principal.getAvatar())
                .locale(principal.getLocale())
                .status(principal.getStatus())
                .principalType(principal.getPrincipalType())
                .primaryOrgId(principal.getPrimaryOrgId())
                .primaryOrgName(principal.getPrimaryOrgName())
                .orgIds(principal.getOrgIds())
                .roleCodes(principal.getRoleCodes())
                .permissionCodes(principal.getPermissionCodes())
                .groupCodes(principal.getGroupCodes())
                .platformAdmin(principal.getPlatformAdmin())
                .tenantAdmin(principal.getTenantAdmin())
                // 只回传 id 与编码：租户名称由控制台用自己的租户列表补齐，
                // 在 /me 里再查租户表会让每次刷新多一跳
                .actingTenantId(TenantContext.actingTenantId())
                .actingTenantCode(TenantContext.actingTenantCode())
                .mfaEnabled(principal.getMfaEnabled())
                .mfaFactors(principal.getMfaFactors())
                .mustChangePassword(principal.getMustChangePassword())
                .passwordExpired(principal.getPasswordExpired())
                .sessionId(httpSessionId)
                .loginIp(principal.getLoginIp())
                .lastLoginAt(principal.getLastLoginAt())
                .sessionExpireAt(expireAt)
                .build();
    }

    /**
     * 用「生效会话策略」算出的过期时间回写 HttpSession 的空闲超时，并返回展示 / 可信设备 Cookie 用的绝对超时分钟数。
     *
     * <p>{@code register} 内部已用 {@code SessionPolicyService.resolveEffective} 把命中策略与
     * rememberMe 倍率算进 {@code absoluteExpireAt} / {@code idleExpireAt}。登录会话的实际存活由
     * HttpSession 的 maxInactiveInterval 决定，若此处仍用 {@code @Value} 注入的
     * {@code nexusiam.session.*} 静态值，控制台修改的会话策略只影响库里的会话记录，
     * 对浏览器会话无效。</p>
     *
     * <p>{@code session} 模块缺席（sessionInfo 为 null）时才回落到配置文件默认值。</p>
     */
    private int applySessionTimeout(HttpSession session, SessionPort.SessionInfo sessionInfo, boolean rememberMe) {
        int fallbackAbsolute = rememberMe ? absoluteTimeoutMinutes * 6 : absoluteTimeoutMinutes;
        if (sessionInfo == null || sessionInfo.getIdleExpireAt() == null) {
            session.setMaxInactiveInterval(Math.min(idleTimeoutMinutes * 60, Integer.MAX_VALUE));
            return fallbackAbsolute;
        }
        LocalDateTime now = LocalDateTime.now();
        long idleSeconds = Duration.between(now, sessionInfo.getIdleExpireAt()).getSeconds();
        session.setMaxInactiveInterval((int) Math.min(Math.max(1, idleSeconds), Integer.MAX_VALUE));
        if (sessionInfo.getAbsoluteExpireAt() == null) {
            return fallbackAbsolute;
        }
        return (int) Math.max(1, Duration.between(now, sessionInfo.getAbsoluteExpireAt()).toMinutes());
    }

    /** {@code *_verified} 是 TINYINT，非零即已验证；null 按未验证处理。 */
    private static Boolean verified(Integer flag) {
        return flag != null && flag != 0;
    }

    /**
     * 设备观察 + 可信凭证校验。库里的 trusted 只说明该机器曾被信任，豁免二次验证还必须持有本机那枚
     * 加密凭证：指纹由 sha256(UA + IP 网段) 推得，只认库标志时同网段的主体可构造同一指纹冒充可信设备。
     */
    private DeviceService.DeviceSnapshot observeDevice(long tenantId, Long userId, String reportedFingerprint,
                                                       String userAgent, String ip, HttpServletRequest http) {
        DeviceService.DeviceSnapshot device = deviceService.observe(tenantId, userId, reportedFingerprint,
                userAgent, ip, null);
        if (!device.isTrusted() || userId == null) {
            return device;
        }
        String credential = cookieValue(http, trustedDeviceService.cookieName());
        String fingerprint = DeviceService.deriveFingerprint(reportedFingerprint, userAgent, ip);
        if (trustedDeviceService.isValid(tenantId, userId, credential, fingerprint)) {
            return device;
        }
        // 凭证缺失或失效时收窄为不可信：本次照常过 MFA，通过后 writeDeviceCookies 续签新凭证，
        // 库里已信任的设备不会永久失去豁免
        return device.toBuilder().trusted(false).build();
    }

    private static String cookieValue(HttpServletRequest http, String name) {
        if (http == null || http.getCookies() == null) {
            return null;
        }
        for (Cookie cookie : http.getCookies()) {
            if (name.equals(cookie.getName())) {
                return cookie.getValue();
            }
        }
        return null;
    }

    /**
     * 指纹与可信凭证分两个 Cookie：指纹是给前端复用的稳定标识（可推导，非凭据），
     * 可信凭证必须是加密签名的 td1 令牌。两者共用名字会让登录把「设为可信设备」取得的凭证
     * 覆盖成明文指纹，此后校验不再通过。
     */
    private void writeDeviceCookies(HttpServletResponse response, long tenantId, Long userId, String fingerprint,
                                    int absoluteMinutes, boolean trustedDevice, String mfaUsed) {
        String credential = null;
        Duration maxAge = Duration.ofMinutes(Math.max(1, absoluteMinutes));
        // trustedDevice 为真说明凭证刚校验过；为假而 mfaUsed 非空，则是库里已信任但凭证丢失的设备
        // 刚补完一次 MFA。两种情况都续签，凭证寿命与库里 trusted_until 对齐，而非与会话寿命对齐
        if (userId != null && (trustedDevice || mfaUsed != null)) {
            DeviceEntity device = deviceService.findByFingerprint(tenantId, fingerprint);
            if (DeviceService.isTrustedNow(device) && userId.equals(device.getUserId())) {
                int days = trustedDeviceService.remainingTrustDays(device);
                credential = trustedDeviceService.issue(tenantId, userId, device.getId(), fingerprint, days);
                maxAge = Duration.ofDays(days);
            }
        }
        trustedDeviceService.writeCookies(response, credential, maxAge, fingerprint);
    }

    /**
     * 魔法链接开关与门户渲染同源（{@code enabledMethods}）。品牌端口缺席或配置读取失败时按未禁用降级：
     * 这是可选登录方式的可用性判定而非安全边界，安全边界是后面的 MFA 策略引擎；
     * 只有确实读到「已关闭」才拒绝，与 MfaPort / RiskEnginePort 缺席时的降级一致。
     */
    private boolean magicLinkEnabled(long tenantId, HttpServletRequest http) {
        BrandPort brandPort = brandPortProvider.getIfAvailable();
        if (brandPort == null) {
            return true;
        }
        try {
            BrandPort.LoginPageView page = brandPort.resolveLoginPage(tenantId, "LOGIN", http.getServerName());
            return page == null || page.enabledMethods() == null || page.enabledMethods().contains("MAGIC_LINK");
        } catch (RuntimeException e) {
            log.warn("读取登录页配置失败，魔法链接开关按未禁用处理 tenant={}: {}", tenantId, e.getMessage());
            return true;
        }
    }
}
