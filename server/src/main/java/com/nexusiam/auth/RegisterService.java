package com.nexusiam.auth;

import com.nexusiam.audit.AuditCategory;
import com.nexusiam.audit.AuditEvent;
import com.nexusiam.audit.AuditResult;
import com.nexusiam.audit.AuditService;
import com.nexusiam.auth.dto.RegisterFieldVO;
import com.nexusiam.auth.dto.RegisterOptionsVO;
import com.nexusiam.auth.dto.RegisterRequest;
import com.nexusiam.auth.dto.RegisterResultVO;
import com.nexusiam.auth.dto.RegisterVerificationCodeRequest;
import com.nexusiam.auth.support.AuthRateLimiter;
import com.nexusiam.auth.support.ContactChannels;
import com.nexusiam.brand.spi.BrandPort;
import com.nexusiam.captcha.CaptchaService;
import com.nexusiam.common.api.BizException;
import com.nexusiam.common.api.ErrorCode;
import com.nexusiam.common.event.IdentityEvent;
import com.nexusiam.common.event.IdentityEventPublisher;
import com.nexusiam.common.event.IdentityEvents;
import com.nexusiam.common.tenant.TenantContext;
import com.nexusiam.common.util.CodecUtils;
import com.nexusiam.common.util.IpUtils;
import com.nexusiam.common.util.JsonUtils;
import com.nexusiam.common.web.TenantPortalUrls;
import com.nexusiam.identity.dto.UserCreateRequest;
import com.nexusiam.identity.entity.PasswordPolicyEntity;
import com.nexusiam.identity.entity.UserAttrSchemaEntity;
import com.nexusiam.identity.principal.UserPrincipal;
import com.nexusiam.identity.service.InvitationService;
import com.nexusiam.identity.service.OneTimeTokenService;
import com.nexusiam.identity.service.PasswordPolicyService;
import com.nexusiam.identity.service.UserAttributeService;
import com.nexusiam.identity.service.UserService;
import com.nexusiam.identity.support.UserStatusFlow;
import com.nexusiam.notify.spi.NotificationPort;
import com.nexusiam.template.TemplateSeedData;
import jakarta.servlet.http.HttpServletRequest;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.beans.factory.ObjectProvider;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.dao.DuplicateKeyException;
import org.springframework.stereotype.Service;

import java.time.LocalDateTime;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;

/**
 * 自助注册：渲染配置下发 → 联系方式核验 → 建号 → 核销验证码。
 *
 * <p>三个入口都是匿名的，所以「响应差异」本身就是信息泄露渠道。凡是拿不到所有权证明的
 * 判断（地址是否被占用、账号是否存在）一律不体现在响应里，细节见各方法上的说明。</p>
 */
@Slf4j
@Service
@RequiredArgsConstructor
public class RegisterService {

    private static final String PAGE_TYPE_REGISTER = "REGISTER";
    /** 门户上的注册页路由，也是邮件链接的路径部分（{@code BrowserRouter} 的 basename 会自动叠上租户前缀）。 */
    private static final String PAGE_PATH_REGISTER = "/register";
    /** 既是用户行 extra 里的注册来源标记，也是一次性令牌 payload 里的用途标记。 */
    private static final String SOURCE_SELF_REGISTER = "SELF_REGISTER";

    private static final String DEFAULT_TITLE = "注册账号";
    private static final String DEFAULT_SUBMIT = "注册";
    private static final String DEFAULT_LOGIN_LINK = "已有账号？返回登录";
    private static final String DEFAULT_AGREEMENT_TEXT = "我已阅读并同意相关协议";

    /** RegisterRequest 的一级字段。extras 里出现同名键一律忽略，避免影子副本绕过校验。 */
    private static final Set<String> FIRST_CLASS_FIELDS = Set.of(
            "username", "password", "email", "mobile", "mobileCountryCode",
            "displayName", "verificationCode", "agreementAccepted", "extras", "invitationCode");

    private static final int MAX_EXTRA_VALUE_LENGTH = 512;

    private final UserService userService;
    private final UserAttributeService attributeService;
    private final PasswordPolicyService passwordPolicyService;
    private final OneTimeTokenService oneTimeTokenService;
    /** 邀请码：校验在建号前、核销在建号后，中间失败由 rollbackRegistration 补偿。 */
    private final InvitationService invitationService;
    private final AuditService auditService;
    private final IdentityEventPublisher eventPublisher;
    private final AuthRateLimiter rateLimiter;
    /** 与口令登录共用同一套人机校验实现：同样的 Redis 一次性票据、同样的运维总闸。 */
    private final CaptchaService captchaService;
    private final ObjectProvider<BrandPort> brandPortProvider;
    private final ObjectProvider<NotificationPort> notificationPortProvider;
    /** 邮件链接的租户归属靠它：与魔法链接 / 找回口令共用同一套前缀判定与回落口径。 */
    private final TenantPortalUrls portalUrls;

    /** 注册页与欢迎信里的链接都指向前端门户，不是后端路由。 */
    @Value("${nexusiam.frontend.console-url:http://localhost:5173}")
    private String consoleUrl;

    @Value("${nexusiam.register.verify-code-ttl-seconds:1800}")
    private int verifyCodeTtlSeconds;

    @Value("${nexusiam.register.verify-code-digits:6}")
    private int verifyCodeDigits;

    @Value("${nexusiam.register.verify-code-max-attempts:5}")
    private int verifyCodeMaxAttempts;

    @Value("${nexusiam.register.code-resend-interval-seconds:60}")
    private int codeResendIntervalSeconds;

    @Value("${nexusiam.register.code-limit-per-target-hour:5}")
    private int codeLimitPerTargetHour;

    @Value("${nexusiam.register.code-limit-per-ip-10min:20}")
    private int codeLimitPerIp10min;

    @Value("${nexusiam.register.code-limit-per-ip-day:200}")
    private int codeLimitPerIpDay;

    @Value("${nexusiam.register.submit-limit-per-ip-hour:10}")
    private int submitLimitPerIpHour;

    @Value("${nexusiam.register.submit-limit-per-ip-day:50}")
    private int submitLimitPerIpDay;

    // ============================== 渲染配置 ==============================

    public RegisterOptionsVO registerOptions(HttpServletRequest http) {
        RegisterContext ctx = resolveContext(http);
        if (!ctx.enabled()) {
            return RegisterOptionsVO.disabled(ctx.disabledReason());
        }
        return RegisterOptionsVO.builder()
                .enabled(true)
                .fields(ctx.fields())
                .needVerify(ctx.needVerify())
                .verifyChannels(ctx.verifyChannels())
                .captcha(ctx.captcha())
                .agreementRequired(ctx.agreementRequired())
                .agreementText(ctx.agreementText())
                .agreementLinks(ctx.agreementLinks())
                .titleText(ctx.titleText())
                .submitButtonText(ctx.submitButtonText())
                .loginLinkText(ctx.loginLinkText())
                .build();
    }

    // ============================== 验证码 ==============================

    /**
     * 下发注册验证码。
     *
     * <p>整个方法不查用户目录：地址是否被占用、账号是否存在，一律走同一条路径、
     * 返回同一个 {@code R.ok()}。注册场景下验证码发给「准备使用该地址的主体」，
     * 与 magic link / 忘记密码的「发给已存在账号的持有人」不同，无需先定位账号。
     * 任何提前返回分支（例如「邮箱已注册，请直接登录」）都会使用户目录成为匿名可查的接口。</p>
     *
     * <p>代价是该端点可被用于向第三方地址发信，因此限流是强制项而非可选优化：
     * 同一地址每小时、同一 IP 每 10 分钟 / 每天各有独立配额，另有重发间隔。</p>
     */
    public void requestVerificationCode(RegisterVerificationCodeRequest request, HttpServletRequest http) {
        String ip = IpUtils.clientIp(http);
        RegisterContext ctx = resolveContext(http);
        if (!ctx.enabled()) {
            throw new BizException(ErrorCode.OPERATION_NOT_ALLOWED, ctx.disabledReason());
        }
        String channel = ContactChannels.normalizeChannel(request.getChannel());
        if (!ctx.verifyChannels().contains(channel)) {
            throw new BizException(ErrorCode.BAD_REQUEST, "当前注册页未开启该核验通道: " + channel);
        }
        String target = ContactChannels.normalizeTarget(channel, request.getTarget());

        rateLimiter.acquire("nexusiam:register:code:ip:" + ContactChannels.hash(ip) + ":10m",
                600, codeLimitPerIp10min, "注册验证码");
        rateLimiter.acquire("nexusiam:register:code:ip:" + ContactChannels.hash(ip) + ":1d",
                86400, codeLimitPerIpDay, "注册验证码");
        rateLimiter.acquire("nexusiam:register:code:target:" + ContactChannels.targetHash(channel, target) + ":1h",
                3600, codeLimitPerTargetHour, "注册验证码");
                // 重发间隔单独一个键：窗口等于间隔、阈值为 1，第二次请求即触发限流
        rateLimiter.acquire("nexusiam:register:code:sent:" + ContactChannels.targetHash(channel, target),
                codeResendIntervalSeconds, 1, "注册验证码");

        String code = CodecUtils.numericOtp(Math.max(4, Math.min(10, verifyCodeDigits)));
        oneTimeTokenService.issue(ctx.tenantId(), tokenTypeOf(channel), null, target,
                ContactChannels.notifyChannelOf(channel), Map.of("purpose", SOURCE_SELF_REGISTER),
                verifyCodeTtlSeconds, 1, code);

        NotificationPort notify = notificationPortProvider.getIfAvailable();
        if (notify != null) {
            String greeting = ContactChannels.greetingOf(channel, target);
            Map<String, Object> variables = new LinkedHashMap<>();
            variables.put("username", greeting);
            variables.put("code", code);
            variables.put("ttlMinutes", Math.max(1, verifyCodeTtlSeconds / 60));
            // 验证码只走手工输入，不拼进链接：一次性凭据进入浏览器历史 / Referer / 邮件网关日志即视为泄露
            // 链接本身必须带上租户归属：裸 /register 打开的是默认租户的注册页，
            // 用户在 B 租户页面填写并提交后，账号会落入默认租户而非该租户
            variables.put("verifyUrl", portalUrls.link(pageBase(), ctx.tenantId(), PAGE_PATH_REGISTER));
            deliverQuietly(notify, NotificationPort.SendRequest.builder()
                    .tenantId(ctx.tenantId())
                    .channel(ContactChannels.notifyChannelOf(channel))
                    .templateCode(templateCodeOf(ContactChannels.notifyChannelOf(channel)))
                    .recipients(List.of(target))
                    .recipientName(greeting)
                    .locale(request.getLocale())
                    .variables(variables)
                    .bizType(SOURCE_SELF_REGISTER)
                    .build());
        }
    }

    // ============================== 注册 ==============================

    /**
     * 提交注册。
     *
     * <p>不加 {@code @Transactional}：验证码必须在用户行提交之后才核销，
     * 否则核销成功而建号失败会使用户持有的一次性验证码失效。</p>
     *
     * <p>校验顺序刻意固定为先验验证码、再查联系方式是否被占用。needVerify 开启时，
     * 攻击者要到达「邮箱已被占用」这一步，必须先取得发往该邮箱的验证码，
     * 即必须控制该邮箱，此时返回「已被占用」不构成枚举。反之，
     * 未持有验证码的调用方无论地址是否被占用，都收到同一句「验证码不正确」。</p>
     */
    public RegisterResultVO register(RegisterRequest request, HttpServletRequest http) {
        String ip = IpUtils.clientIp(http);
        String userAgent = http.getHeader("User-Agent");
        rateLimiter.acquire("nexusiam:register:submit:ip:" + ContactChannels.hash(ip) + ":1h",
                3600, submitLimitPerIpHour, "注册");
        rateLimiter.acquire("nexusiam:register:submit:ip:" + ContactChannels.hash(ip) + ":1d",
                86400, submitLimitPerIpDay, "注册");

        RegisterContext ctx = resolveContext(http);
        if (!ctx.enabled()) {
            throw new BizException(ErrorCode.OPERATION_NOT_ALLOWED, ctx.disabledReason());
        }
        if (ctx.agreementRequired() && !Boolean.TRUE.equals(request.getAgreementAccepted())) {
            throw new BizException(ErrorCode.BAD_REQUEST, "请先阅读并同意注册协议后再提交");
        }
        // ctx.captcha() 已经是「运维总闸 + 租户开关」共同判定的结果，与 register-options
        // 下发给门户的是同一个值，因此这里用 requireVerified 而不是再解析一遍页面配置。
        // 位置在建号与口令策略校验之前：票据是一次性的，须在高开销动作之前核销。
        captchaService.requireVerified(ctx.captcha(), ctx.tenantId(),
                request.getCaptchaToken(), request.getCaptchaCode());

        String username = request.getUsername().trim();
        String email = emptyToNull(request.getEmail());
        String rawMobile = emptyToNull(request.getMobile());
        String mobile = rawMobile == null ? null : ContactChannels.normalizeTarget(ContactChannels.MOBILE, rawMobile);
        String displayName = emptyToNull(request.getDisplayName());

        Extras extras = splitExtras(ctx.tenantId(), ctx, request.getExtras());
        requireConfiguredFields(ctx, request, request.getExtras());
        // 邀请码必须在这里判完：它决定落地组织与用户类型，两者都是 UserService.create 的入参。
        // 是否必填由本页 register_fields 的必填标记决定（上面那一行），此处只校验已填写的值必须有效
        InvitationService.Invitation invitation =
                invitationService.resolveForRegister(ctx.tenantId(), request.getInvitationCode());

                // 口令策略在建号前先校验一次：UserService.create 内也会校验，但那时已经写库
        List<String> violations = passwordPolicyService.validate(ctx.tenantId(), request.getPassword(), username);
        if (!violations.isEmpty()) {
            throw new BizException(ErrorCode.PASSWORD_POLICY_VIOLATION, String.join("；", violations));
        }

        Verification verification = preverifyCode(ctx, request.getVerificationCode(), email, mobile, ip);

        // needVerify 时账号停在 PENDING_ACTIVATION：验证码只证明了联系方式归属，
        // 是否放行仍然是管理员的决定，除非本页启用了「核验通过即激活」（使用同一条状态机，
        // 只是把人工放行那一步换成以验证码作为放行凭据；关闭时回到原有行为）
        String status = ctx.needVerify() && !ctx.autoActivate()
                ? UserStatusFlow.PENDING_ACTIVATION : UserStatusFlow.ACTIVE;
        UserCreateRequest create = new UserCreateRequest();
        create.setUsername(username);
        create.setEmail(email);
        create.setMobile(mobile);
        create.setMobileCountryCode(emptyToNull(request.getMobileCountryCode()));
        create.setDisplayName(displayName);
        create.setNickname(displayName);
        create.setStatus(status);
        create.setRawPassword(request.getPassword());
        // 自助注册的口令是自己设的，不能像管理员建号那样强制首登改密
        create.setMustChangePassword(Boolean.FALSE);
        create.setAttributes(extras.attributes());
        // 放在上面这些 set 之后：注册页配置了 nickname 时需覆盖「用显示名兜底」的那一行。
        // 长度与日期格式在 RegisterBaseFields.apply 中校验，抛出时用户行尚未写入，不会留下部分写入的账号
        extras.base().forEach((name, value) -> RegisterBaseFields.apply(create, name, value));
        if (invitation != null) {
            // 这两列不在 RegisterBaseFields 的可写清单里，注册者无法自己指定，只能由邀请码带来
            if (invitation.defaultOrgId() != null) {
                create.setPrimaryOrgId(invitation.defaultOrgId());
            }
            if (invitation.userType() != null) {
                create.setUserType(invitation.userType());
            }
        }

        Long userId;
        try {
            userId = userService.create(ctx.tenantId(), create);
        } catch (DuplicateKeyException e) {
            // 并发提交同一个用户名时，唯一索引会比业务查重先命中；create 自带事务，此时没有残留行
            log.warn("注册撞上唯一索引: {}", e.getMessage());
            throw new BizException(ErrorCode.USER_EXISTS, "用户名已存在，请换一个再试");
        }
        // 用户行已经提交。下面几步只要有一步失败就必须补偿删除，
        // 否则会留下一个占用用户名、却永远无法激活的账号
        boolean invitationConsumed = false;
        try {
            userService.markSelfRegistered(ctx.tenantId(), userId,
                    registrationSnapshot(ctx, verification, extras, invitation),
                    verification.emailVerified(), verification.mobileVerified());
            if (verification.tokenType() != null) {
                oneTimeTokenService.consume(request.getVerificationCode().trim(), verification.tokenType(), null);
            }
            if (invitation != null) {
                // 核销放在建号之后：并发竞争配额时未取得配额的一方在此拿到 0，由下面的补偿删除账号，
                // 而不是「先扣配额再建号失败」而占用一个名额
                invitationService.consume(ctx.tenantId(), invitation);
                invitationConsumed = true;
                invitationService.grantDefaultRoles(ctx.tenantId(), userId, invitation);
            }
        } catch (RuntimeException e) {
            if (invitationConsumed) {
                invitationService.release(ctx.tenantId(), invitation);
            }
            rollbackRegistration(ctx.tenantId(), userId, username, e);
            throw e;
        }

        if (verification.emailVerified()) {
            eventPublisher.publish(IdentityEvent.of(IdentityEvents.USER_EMAIL_VERIFIED, ctx.tenantId())
                    .with("userId", userId)
                    .with("username", username)
                    .with("source", SOURCE_SELF_REGISTER));
        }
        if (verification.mobileVerified()) {
            eventPublisher.publish(IdentityEvent.of(IdentityEvents.USER_MOBILE_VERIFIED, ctx.tenantId())
                    .with("userId", userId)
                    .with("username", username)
                    .with("source", SOURCE_SELF_REGISTER));
        }
        sendWelcomeQuietly(ctx.tenantId(), userId, username, displayName, email, status);
        auditRegistered(ctx, userId, username, status, verification, email, mobile, ip, userAgent, invitation);

        boolean pending = UserStatusFlow.PENDING_ACTIVATION.equals(status);
        return RegisterResultVO.builder()
                .userId(userId)
                .username(username)
                .status(status)
                .needVerify(pending)
                .message(pending
                        ? "注册成功，账号需管理员激活后即可登录"
                        : "注册成功，请使用新账号登录")
                .build();
    }

    // ============================== 配置解析 ==============================

    private RegisterContext resolveContext(HttpServletRequest http) {
        Long tenantId = TenantContext.tenantId();
        BrandPort brandPort = brandPortProvider.getIfAvailable();
        if (brandPort == null) {
            return RegisterContext.unavailable(tenantId, "注册功能暂不可用，请联系管理员");
        }
        BrandPort.LoginPageView page;
        try {
            page = brandPort.resolveLoginPage(tenantId, PAGE_TYPE_REGISTER, http.getServerName());
        } catch (RuntimeException e) {
            // 匿名接口不能把品牌模块的内部错误直接抛给公网，降级成「不可用」并留下日志
            log.warn("读取注册页配置失败 tenant={}: {}", tenantId, e.getMessage());
            return RegisterContext.unavailable(tenantId, "注册配置读取失败，请稍后重试");
        }
        if (page == null) {
            return RegisterContext.unavailable(tenantId, "注册功能暂不可用，请联系管理员");
        }

        Map<String, Object> config = page.config() == null ? Map.of() : page.config();
        Map<String, String> overrides = page.i18n() == null ? Map.of() : page.i18n();
        Locale locale = http.getLocale();
        List<RegisterFieldVO> fields = mergeFields(tenantId, page.registerFields());
        List<String> verifyChannels = verifyChannelsOf(fields);
        // 配置了「注册后需验证」但没有邮箱/手机号字段时不存在核验目标，
        // 此时强制要求验证码会使注册永久不可用，因此 needVerify 必须与可用通道取交集
        boolean needVerify = flag(config.get("registerNeedVerify")) && !verifyChannels.isEmpty();
        /*
         * 只在需要核验时才有意义：不核验时账号建出来就是 ACTIVE，自动激活无从生效；
         * 需要核验时它把「管理员放行」换成「验证码放行」。这里不加「且 needVerify」的限定，
         * 是为了让下发给门户的结果与库里那一列同值：加上限定后，读取 config 的一方无法判断该档是否生效。
         */
        boolean autoActivate = flag(config.get("registerAutoActivate"));
        boolean enabled = page.allowSelfRegister();

        // 是否需要人机校验统一由 CaptchaService 判定，不在这里自己读 config：
        // 只读租户开关时，运维用 nexusiam.captcha.enabled=false 关闭全局开关后
        // register-options 仍返回 captcha=true，门户渲染输入框、用户填写提交，后端却不校验。
        // 下发值与强制值必须同源，否则两处会产生不一致。
        boolean captchaRequired = captchaService.requiredForPage(tenantId, PAGE_TYPE_REGISTER, http.getServerName());

        return new RegisterContext(tenantId, enabled,
                enabled ? null : "当前租户未开放自助注册，请联系管理员开通账号",
                fields, needVerify, autoActivate, verifyChannels,
                captchaRequired,
                flag(config.get("agreementRequired")),
                i18n(overrides, locale, "register.agreement",
                        text(config.get("agreementText"), DEFAULT_AGREEMENT_TEXT)),
                agreementLinks(config.get("agreementLinks")),
                i18n(overrides, locale, "register.title", text(config.get("titleText"), DEFAULT_TITLE)),
                i18n(overrides, locale, "register.submit", text(config.get("submitButtonText"), DEFAULT_SUBMIT)),
                // 页面配置里没有专门的「返回登录」文案列，REGISTER 页的次要链接列就是它
                i18n(overrides, locale, "register.loginLink",
                        text(config.get("registerLinkText"), DEFAULT_LOGIN_LINK)),
                page.configVersion());
    }

    private List<RegisterFieldVO> mergeFields(Long tenantId, List<Map<String, Object>> configured) {
        Map<String, RegisterFieldVO> byName = new LinkedHashMap<>();
        // username / password 恒定存在且恒定必填：管理员在 registerFields 里漏配、
        // 或者把 required 关掉，都不该让「没有口令的账号」被创建出来
        byName.put("username", RegisterFieldVO.builder()
                .name("username")
                .label("用户名")
                .type("text")
                .required(true)
                .placeholder("2-64 位字母、数字与 . _ @ -")
                .build());
        byName.put("password", RegisterFieldVO.builder()
                .name("password")
                .label("口令")
                .type("password")
                .required(true)
                .placeholder(passwordHint(tenantId))
                .build());

        if (configured != null) {
            for (Map<String, Object> raw : configured) {
                if (raw == null) {
                    continue;
                }
                String name = text(raw.get("name"), null);
                if (name == null) {
                    continue;
                }
                RegisterFieldVO incoming = RegisterFieldVO.builder()
                        .name(name)
                        .label(text(raw.get("label"), name))
                        .type(normalizeType(text(raw.get("type"), null)))
                        .required(flag(raw.get("required")))
                        .placeholder(text(raw.get("placeholder"), null))
                        .options(optionsOf(raw.get("options")))
                        .build();
                RegisterFieldVO pinned = byName.get(name);
                if (pinned == null) {
                    byName.put(name, incoming);
                    continue;
                }
                                // 与 username / password 同名时只接受文案改动，类型和必填由服务端固定
                byName.put(name, RegisterFieldVO.builder()
                        .name(name)
                        .label(incoming.getLabel())
                        .type(pinned.getType())
                        .required(true)
                        .placeholder(incoming.getPlaceholder() == null
                                ? pinned.getPlaceholder() : incoming.getPlaceholder())
                        .options(incoming.getOptions())
                        .build());
            }
        }

        // 扩展属性 Schema 也要能上表单：UserService.create 会调 UserAttributeService.validate，
        // 必填属性缺失一律抛 ATTR_SCHEMA_INVALID，而表单未采集的字段用户无法填写。
        for (RegisterFieldVO field : attributeFields(tenantId)) {
            RegisterFieldVO existing = byName.get(field.getName());
            if (existing == null) {
                byName.put(field.getName(), field);
                continue;
            }
            // 与 registerFields 里已有的字段同名时，文案取自页面配置，类型/必填/候选项取自 Schema：
            // 后者才是服务端实际校验的契约，ENUM 配成 text 输入框会使用户在提交后才收到「值不在可选范围内」
            byName.put(field.getName(), RegisterFieldVO.builder()
                    .name(field.getName())
                    .label(existing.getLabel())
                    .type(field.getType())
                    .required(existing.isRequired() || field.isRequired())
                    .placeholder(existing.getPlaceholder())
                    .options(field.getOptions() == null ? existing.getOptions() : field.getOptions())
                    .build());
        }
        return List.copyOf(byName.values());
    }

    /**
     * 扩展属性 Schema 中应当出现在注册表单上的字段，按 {@code sortNo} 顺序。
     *
     * <p>{@code showOnRegister=1} 是管理员的显式选择；{@code required=1} 则不看展示开关一律加入：
     * 「必填但不展示」这个组合会使自助注册无法完成：表单不采集该字段，建号必然失败，
     * 而报错返回给终端用户，用户无法理解也无法修正。此处让必填优先于展示开关，
     * 并对这种配置记一条 warn 供管理员查询。</p>
     */
    private List<RegisterFieldVO> attributeFields(Long tenantId) {
        List<RegisterFieldVO> fields = new ArrayList<>();
        for (UserAttrSchemaEntity schema : attributeService.activeSchemas(tenantId)) {
            boolean required = Integer.valueOf(1).equals(schema.getRequired());
            boolean shown = Integer.valueOf(1).equals(schema.getShowOnRegister());
            if (!required && !shown) {
                continue;
            }
            if (required && !shown) {
                log.warn("扩展属性 {} 标记为必填但未勾选「注册页展示」，已强制加入注册表单；"
                        + "请在「身份管理 → 扩展属性」里补勾，或取消该字段的必填", schema.getFieldKey());
            }
            String label = schema.getFieldLabel() == null || schema.getFieldLabel().isBlank()
                    ? schema.getFieldKey() : schema.getFieldLabel();
            fields.add(RegisterFieldVO.builder()
                    .name(schema.getFieldKey())
                    .label(label)
                    .type(attributeType(schema.getFieldType()))
                    .required(required)
                    .options(attributeOptions(schema))
                    .build());
        }
        return fields;
    }

    /** Schema 的大写类型 → 前端契约的小写类型，口径与 {@link #normalizeType} 一致。 */
    static String attributeType(String fieldType) {
        String type = fieldType == null ? "STRING" : fieldType.trim().toUpperCase(Locale.ROOT);
        return switch (type) {
            case "DATE" -> "date";
            case "ENUM", "BOOLEAN" -> "select";
            // NUMBER / JSON / STRING 都按单行文本收：契约里没有数字控件，
            // 而 normalizeValue 会把文本解析成 BigDecimal、或原样收下 JSON 字符串。
            // 多行控件（textarea）刻意不用于 JSON：门户对它有 512 字上限，
            // 长 JSON 会被静默截断，写入后成为无效数据
            default -> "text";
        };
    }

    /** ENUM 的候选项取自 Schema 的 enumOptions；BOOLEAN 没有候选项列，但校验只认 true / false 两个字面量。 */
    private static List<RegisterFieldVO.Option> attributeOptions(UserAttrSchemaEntity schema) {
        String type = schema.getFieldType() == null ? "STRING" : schema.getFieldType().trim().toUpperCase(Locale.ROOT);
        if ("BOOLEAN".equals(type)) {
            return List.of(
                    RegisterFieldVO.Option.builder().value("true").label("是").build(),
                    RegisterFieldVO.Option.builder().value("false").label("否").build());
        }
        if (!"ENUM".equals(type)) {
            return null;
        }
        List<RegisterFieldVO.Option> options = new ArrayList<>();
        for (String value : JsonUtils.toStringList(schema.getEnumOptions())) {
            if (value != null && !value.isBlank()) {
                options.add(RegisterFieldVO.Option.builder()
                        .value(value.trim())
                        .label(value.trim())
                        .build());
            }
        }
        return options;
    }

    /** 把当前生效的口令策略渲染成可读文本，直接作为 password 字段的占位提示。 */
    private String passwordHint(Long tenantId) {
        PasswordPolicyEntity policy = passwordPolicyService.getEffectivePolicy(tenantId);
        List<String> parts = new ArrayList<>();
        if (flag(policy.getRequireUppercase())) {
            parts.add("大写字母");
        }
        if (flag(policy.getRequireLowercase())) {
            parts.add("小写字母");
        }
        if (flag(policy.getRequireDigit())) {
            parts.add("数字");
        }
        if (flag(policy.getRequireSpecial())) {
            parts.add("特殊符号");
        }
        String length = "至少 " + (policy.getMinLength() == null ? 8 : policy.getMinLength()) + " 位";
        return parts.isEmpty() ? length : length + "，含" + String.join("、", parts);
    }

    private static List<String> verifyChannelsOf(List<RegisterFieldVO> fields) {
        List<String> channels = new ArrayList<>();
        for (RegisterFieldVO field : fields) {
            if (("email".equals(field.getName()) || "email".equals(field.getType()))
                    && !channels.contains(ContactChannels.EMAIL)) {
                channels.add(ContactChannels.EMAIL);
            }
            boolean mobileNamed = "mobile".equals(field.getName()) || "phone".equals(field.getName());
            if ((mobileNamed || "mobile".equals(field.getType())) && !channels.contains(ContactChannels.MOBILE)) {
                channels.add(ContactChannels.MOBILE);
            }
        }
        return channels;
    }

    // ============================== 验证码校验 ==============================

    /**
     * 建号之前先校验验证码，但<b>不核销</b>：核销必须等用户行提交之后，
     * 见 {@link #register}。
     */
    private Verification preverifyCode(RegisterContext ctx, String code, String email, String mobile, String ip) {
        if (!ctx.needVerify()) {
            return new Verification(null, null, false, false);
        }
        if (code == null || code.isBlank()) {
            throw new BizException(ErrorCode.BAD_REQUEST, "请输入验证码");
        }
        String failKey = "nexusiam:register:code:fail:" + ContactChannels.hash(ip);
        // 6 位数字在 30 分钟有效期内有被穷举的可能，试错次数必须封顶
        rateLimiter.rejectIfExhausted(failKey, verifyCodeMaxAttempts, "验证码校验");

        OneTimeTokenService.ConsumedToken peeked;
        try {
            // 通道由令牌自己带出来，不在请求里再问一次：少一个可被试探的差异点
            peeked = oneTimeTokenService.peek(code.trim(), null);
        } catch (BizException e) {
            boolean expired = ErrorCode.TOKEN_EXPIRED.equals(e.getErrorCode());
            throw reject(failKey, expired ? ErrorCode.TOKEN_EXPIRED : ErrorCode.TOKEN_INVALID,
                    expired ? "验证码已过期，请重新获取" : "验证码不正确");
        }

        String channel = channelOfTokenType(peeked.getTokenType());
                // 用途标记阻止 MAGIC_LINK / PASSWORD_RESET 令牌在注册端点复用
        boolean foreignToken = !SOURCE_SELF_REGISTER.equals(peeked.getPayload().get("purpose"))
                || !ctx.tenantId().equals(peeked.getTenantId());
        if (foreignToken || channel == null) {
            throw reject(failKey, ErrorCode.TOKEN_INVALID, "验证码不正确");
        }
                // peek 只检查过期与类型，不检查使用次数，已用判定需在此补充
        if (peeked.getUsedCount() != null && peeked.getUsedCount() >= 1) {
            throw reject(failKey, ErrorCode.TOKEN_INVALID, "验证码已被使用，请重新获取");
        }
        if (!ctx.verifyChannels().contains(channel)) {
            throw reject(failKey, ErrorCode.BAD_REQUEST, "当前注册页未开启该核验通道");
        }
        String submitted = ContactChannels.EMAIL.equals(channel) ? email : mobile;
        if (submitted == null || !ContactChannels.targetMatches(channel, submitted, peeked.getTarget())) {
            throw reject(failKey, ErrorCode.BAD_REQUEST, ContactChannels.EMAIL.equals(channel)
                    ? "验证码与提交的邮箱不一致" : "验证码与提交的手机号不一致");
        }
        return new Verification(channel, peeked.getTokenType(),
                ContactChannels.EMAIL.equals(channel), ContactChannels.MOBILE.equals(channel));
    }

    /** 记一次试错再抛出。对外文案只描述验证码本身，与地址是否被占用无关。 */
    private BizException reject(String failKey, ErrorCode code, String message) {
        rateLimiter.countFailure(failKey, verifyCodeTtlSeconds);
        return new BizException(code, message);
    }

    // ============================== extras ==============================

    /**
     * 拆分 extras：只接受注册页真正配出来的字段名，再按名字决定值落到哪里。
     *
     * <p>三条去向见 {@link Extras}。判定顺序是「先判断是否资料列，再判断是否有扩展属性定义」，
     * 两者都命中时<b>两边都写</b>：只写资料列时，同名的扩展属性若为必填，
     * {@code UserAttributeService.validate} 会在建号时报 ATTR_SCHEMA_INVALID，
     * 表单已采集且值已提交，自助注册仍无法完成。</p>
     *
     * <p>不按名字直接写入 attributes，是因为 {@code UserAttributeService.validate}
     * 对未定义的键一律报错。</p>
     */
    private Extras splitExtras(Long tenantId, RegisterContext ctx, Map<String, Object> extras) {
        Map<String, Object> attributes = new LinkedHashMap<>();
        Map<String, String> base = new LinkedHashMap<>();
        Map<String, Object> fields = new LinkedHashMap<>();
        if (extras == null || extras.isEmpty()) {
            return new Extras(attributes, base, fields);
        }
        Set<String> configured = new LinkedHashSet<>();
        ctx.fields().forEach(field -> configured.add(field.getName()));
        configured.removeAll(FIRST_CLASS_FIELDS);
        List<String> knownAttributes = attributeService.knownFieldKeys(tenantId);

        extras.forEach((key, value) -> {
            String name = key == null ? "" : key.trim();
            if (name.isEmpty() || FIRST_CLASS_FIELDS.contains(name)) {
                return;
            }
            if (!configured.contains(name)) {
                throw new BizException(ErrorCode.BAD_REQUEST, "不支持的注册字段: " + name);
            }
            if (value == null) {
                return;
            }
            if (value instanceof Map<?, ?> || value instanceof Iterable<?> || value.getClass().isArray()) {
                throw new BizException(ErrorCode.BAD_REQUEST, "注册字段只接受单值: " + name);
            }
            String scalar = String.valueOf(value).trim();
            if (scalar.length() > MAX_EXTRA_VALUE_LENGTH) {
                throw new BizException(ErrorCode.BAD_REQUEST, "注册字段内容过长: " + name);
            }
            boolean handled = false;
            if (RegisterBaseFields.handles(name)) {
                base.put(name, scalar);
                handled = true;
            }
            if (knownAttributes.contains(name)) {
                attributes.put(name, scalar);
                handled = true;
            }
            if (!handled) {
                fields.put(name, scalar);
            }
        });
        return new Extras(attributes, base, fields);
    }

        /** 管理员把某个字段标成必填时，服务端必须实际拦截，不能只依赖前端。 */
    private void requireConfiguredFields(RegisterContext ctx, RegisterRequest request, Map<String, Object> extras) {
        for (RegisterFieldVO field : ctx.fields()) {
            if (!field.isRequired()) {
                continue;
            }
            String name = field.getName();
            String label = field.getLabel() == null || field.getLabel().isBlank() ? name : field.getLabel();
            boolean filled = switch (name) {
                case "username", "password" -> true;
                case "email" -> notBlank(request.getEmail());
                case "mobile" -> notBlank(request.getMobile());
                case "mobileCountryCode" -> notBlank(request.getMobileCountryCode());
                case "displayName" -> notBlank(request.getDisplayName());
                case "invitationCode" -> notBlank(request.getInvitationCode());
                default -> extras != null && notBlank(extras.get(name) == null
                        ? null : String.valueOf(extras.get(name)));
            };
            if (!filled) {
                throw new BizException(ErrorCode.BAD_REQUEST, "请填写" + label);
            }
        }
    }

    // ============================== 注册后置 ==============================

    /** 溯源用的 IP / UA 已经在 user.registered 审计事件里，用户行只留管理员真正要看的来源标记。 */
    private Map<String, Object> registrationSnapshot(RegisterContext ctx, Verification verification, Extras extras,
                                                     InvitationService.Invitation invitation) {
        Map<String, Object> snapshot = new LinkedHashMap<>();
        snapshot.put("source", SOURCE_SELF_REGISTER);
        snapshot.put("registeredAt", LocalDateTime.now().toString());
        snapshot.put("pageConfigVersion", ctx.configVersion() == null ? 0 : ctx.configVersion());
        snapshot.put("verifyChannel", verification.channel() == null ? "" : verification.channel());
        snapshot.put("fields", extras.fields());
        if (invitation != null) {
                        // 批次溯源：管理员在用户详情里须能看出该账号使用的邀请码
            snapshot.put("invitationCode", invitation.code());
            snapshot.put("invitationName", invitation.name());
        }
        return snapshot;
    }

    private void rollbackRegistration(Long tenantId, Long userId, String username, RuntimeException cause) {
        log.error("注册后置步骤失败，撤销用户 {}: {}", userId, cause.getMessage());
        try {
            userService.delete(tenantId, userId, true, "注册后置步骤失败，撤销本次注册");
        } catch (RuntimeException e) {
                        // 撤销也失败时必须留下痕迹，否则会出现占用用户名却永远无法登录的账号，只能人工清理
            log.error("撤销注册用户 {} 失败，需要人工清理: {}", userId, e.getMessage());
        }
        auditService.record(AuditEvent.builder()
                .tenantId(tenantId)
                .category(AuditCategory.AUTHENTICATION)
                .eventType("user.register_rollback")
                .result(AuditResult.FAILURE)
                .actorType(UserPrincipal.TYPE_USER)
                .actorId(String.valueOf(userId))
                .actorName(username)
                .targetType("USER")
                .targetId(String.valueOf(userId))
                .targetName(username)
                .resource("register")
                .errorMessage(cause.getMessage())
                .build());
    }

    private void sendWelcomeQuietly(Long tenantId, Long userId, String username, String displayName,
                                    String email, String status) {
                // PENDING_ACTIVATION 的账号尚不能登录，此时发送「欢迎使用」会误导用户
        if (!UserStatusFlow.ACTIVE.equals(status) || email == null) {
            return;
        }
        NotificationPort notify = notificationPortProvider.getIfAvailable();
        if (notify == null) {
            return;
        }
        Map<String, Object> variables = new LinkedHashMap<>();
        variables.put("username", displayName == null ? username : displayName);
        // 欢迎信里的入口同样要落在本租户的门户上：裸地址指向默认租户，
        // 在租户 B 注册的用户打开链接后落到默认租户登录页，无法命中自己的账号
        variables.put("consoleUrl", portalUrls.link(pageBase(), tenantId, "/"));
        deliverQuietly(notify, NotificationPort.SendRequest.builder()
                .tenantId(tenantId)
                .channel(ContactChannels.EMAIL)
                .templateCode(TemplateSeedData.builtinCode(ContactChannels.EMAIL, "WELCOME"))
                .recipients(List.of(email))
                .recipientUserId(userId)
                .recipientName(username)
                .variables(variables)
                .bizType(SOURCE_SELF_REGISTER)
                .bizId(String.valueOf(userId))
                .recordInbox(true)
                .build());
    }

    /** detail 里只记有没有邮箱/手机号，不记值：联系方式在用户行和一次性令牌审计里都已经有了。 */
    private void auditRegistered(RegisterContext ctx, Long userId, String username, String status,
                                 Verification verification, String email, String mobile,
                                 String ip, String userAgent, InvitationService.Invitation invitation) {
        Map<String, Object> detail = new LinkedHashMap<>();
        detail.put("source", SOURCE_SELF_REGISTER);
        detail.put("status", status);
        detail.put("verifyChannel", verification.channel() == null ? "" : verification.channel());
        detail.put("hasEmail", email != null);
        detail.put("hasMobile", mobile != null);
        detail.put("pageConfigVersion", ctx.configVersion() == null ? 0 : ctx.configVersion());
        detail.put("invitationCode", invitation == null ? "" : invitation.code());
        auditService.record(AuditEvent.builder()
                .tenantId(ctx.tenantId())
                .category(AuditCategory.AUTHENTICATION)
                .eventType("user.registered")
                .result(AuditResult.SUCCESS)
                .actorType(UserPrincipal.TYPE_USER)
                .actorId(String.valueOf(userId))
                .actorName(username)
                .actorIp(ip)
                .actorUserAgent(userAgent)
                .targetType("USER")
                .targetId(String.valueOf(userId))
                .targetName(username)
                .resource("register")
                .detail(detail)
                .build());
    }

    /**
     * 投递注册流程里的通知：模板缺失、渲染失败、SMTP 不可用一律捕获后不抛出。
     * 失败细节已经落在通知发送日志里，冒泡到调用方会使匿名响应泄露内部状态。
     */
    private void deliverQuietly(NotificationPort notify, NotificationPort.SendRequest request) {
        try {
            NotificationPort.SendResult sent = notify.send(request);
            if (sent != null && !sent.isSuccess()) {
                log.warn("注册通知投递未成功: template={}, channel={}, errorCode={}, errorMessage={}",
                        request.getTemplateCode(), request.getChannel(),
                        sent.getErrorCode(), sent.getErrorMessage());
            }
        } catch (Exception e) {
            log.warn("注册通知投递异常: template={}, channel={}, cause={}",
                    request.getTemplateCode(), request.getChannel(), e.getMessage());
        }
    }

    // ============================== 归一化 ==============================
    //
    // 通道与联系方式的归一化、比对、限流键哈希都在 ContactChannels 里，与验证码登录共用一份：
    // targetMatches 决定「提交的联系方式算不算这个人的」，两份实现漂移的方向就是绕过。
    // 留在本类的只有注册专属的页址基址、模板编码与令牌类型。

    /**
     * 页址基址：注册页与门户入口都在前端那一个源上（{@code nexusiam.frontend.console-url}），
     * 不是 {@code nexusiam.base-url}；尾斜杠在这里剔一次，拼法与 {@link TenantPortalUrls} 同源。
     */
    private String pageBase() {
        return consoleUrl == null ? "" : consoleUrl.trim().replaceAll("/+$", "");
    }

    /**
     * 注册验证码模板编码。
     *
     * <p>取自 {@link TemplateSeedData#builtinCode} 而不是写死字符串：编码规则由种子清单单独持有，
     * 写死的字面量一旦与清单漂移，{@code dispatch} 抛 TEMPLATE_NOT_FOUND，
     * 又被 {@link #deliverQuietly} 捕获为一条 warn：用户只看到「验证码已发送」，却永远收不到。</p>
     */
    private static String templateCodeOf(String notifyChannel) {
        return TemplateSeedData.builtinCode(notifyChannel, "REGISTER_VERIFY");
    }

    /** 注册核验令牌按通道分两种类型；登录验证码是另一种（LOGIN_OTP），两者不可互换。 */
    private static String tokenTypeOf(String channel) {
        return ContactChannels.MOBILE.equals(channel)
                ? OneTimeTokenService.TYPE_MOBILE_VERIFY : OneTimeTokenService.TYPE_EMAIL_VERIFY;
    }

    private static String channelOfTokenType(String tokenType) {
        if (OneTimeTokenService.TYPE_EMAIL_VERIFY.equals(tokenType)) {
            return ContactChannels.EMAIL;
        }
        return OneTimeTokenService.TYPE_MOBILE_VERIFY.equals(tokenType) ? ContactChannels.MOBILE : null;
    }

    private static String i18n(Map<String, String> overrides, Locale locale, String key, String fallback) {
        if (overrides.isEmpty() || locale == null) {
            return fallback;
        }
        String value = overrides.get(locale.toLanguageTag() + "." + key);
        if (value == null || value.isBlank()) {
            value = overrides.get(locale.getLanguage() + "." + key);
        }
        return value == null || value.isBlank() ? fallback : value;
    }

    private static boolean flag(Object value) {
        if (value == null) {
            return false;
        }
        if (value instanceof Boolean bool) {
            return bool;
        }
        if (value instanceof Number number) {
            return number.intValue() == 1;
        }
        String text = String.valueOf(value).trim();
        return "1".equals(text) || "true".equalsIgnoreCase(text)
                || "on".equalsIgnoreCase(text) || "yes".equalsIgnoreCase(text);
    }

    private static String text(Object value, String fallback) {
        if (value == null) {
            return fallback;
        }
        String text = String.valueOf(value).trim();
        return text.isEmpty() ? fallback : text;
    }

    private static String emptyToNull(String value) {
        return value == null || value.isBlank() ? null : value.trim();
    }

    private static boolean notBlank(String value) {
        return value != null && !value.isBlank();
    }

    /**
     * 下发给门户的字段类型全集，顺序即控制台「注册字段」类型下拉的顺序。
     *
     * <p>{@link #normalizeType} 与 {@link #attributeType} 的每个分支都必须落在这七个值里，
     * 门户 {@code RegisterPage.controlOf} 也只对这七个值画控件。这里是唯一定义，
     * 三处必须一致：取值集合不一致会出现管理员选择多行框、门户渲染单行框这类静默错配。
     * 改动时三处一起改。</p>
     */
    static final List<String> FIELD_TYPES = List.of(
            "text", "email", "mobile", "password", "select", "date", "textarea");

    /**
     * 字段类型 → 前端契约，七种小写取值，与门户 {@code RegisterPage.controlOf} 一一对应。
     *
     * <p>入参大小写均接受：控制台的类型下拉给出小写值，而历史配置里存有 TEXT / TEL 这类大写枚举，
     * 升级后不得因大小写差异把管理员已配置的字段变成另一种控件。</p>
     */
    static String normalizeType(String raw) {
        String type = raw == null ? "" : raw.trim().toUpperCase(Locale.ROOT);
        return switch (type) {
            case "EMAIL", "MAIL" -> "email";
            case "MOBILE", "TEL", "PHONE", "SMS" -> "mobile";
            case "PASSWORD" -> "password";
            case "SELECT", "DROPDOWN", "CHOICE", "RADIO", "COMBOBOX" -> "select";
            case "DATE", "DATETIME", "BIRTHDAY", "BIRTH_DATE" -> "date";
            // 门户对 textarea 渲染多行输入框；此处若落到 default，
            // 管理员选择多行而门户给出单行框，长文本被限制在一行内且无法从界面判断原因
            case "TEXTAREA", "MULTILINE" -> "textarea";
            default -> "text";
        };
    }

    private static List<RegisterFieldVO.Option> optionsOf(Object raw) {
        if (!(raw instanceof List<?> list)) {
            return null;
        }
        List<RegisterFieldVO.Option> options = new ArrayList<>();
        for (Object item : list) {
            if (item instanceof Map<?, ?> map) {
                String value = text(map.get("value"), null);
                if (value != null) {
                    options.add(RegisterFieldVO.Option.builder()
                            .value(value)
                            .label(text(map.get("label"), value))
                            .build());
                }
            } else if (item != null && !String.valueOf(item).isBlank()) {
                String value = String.valueOf(item).trim();
                options.add(RegisterFieldVO.Option.builder().value(value).label(value).build());
            }
        }
        return options;
    }

    private static List<RegisterOptionsVO.AgreementLink> agreementLinks(Object raw) {
        if (!(raw instanceof List<?> list) || list.isEmpty()) {
            return List.of();
        }
        List<RegisterOptionsVO.AgreementLink> links = new ArrayList<>();
        for (Object item : list) {
            if (item instanceof Map<?, ?> map) {
                String url = text(map.get("url"), null);
                if (url != null) {
                    links.add(RegisterOptionsVO.AgreementLink.builder()
                            .url(url)
                            .text(text(map.get("text"), url))
                            // target 必须跟着走：登录页读的是 loginPage.config 原始 JSON，target 原样透传；
                            // 注册页优先读本接口，在此丢弃该键会使注册页与登录页行为不一致：
                            // 管理员已配置 _blank，注册页仍在弹窗内打开。
                            .target(text(map.get("target"), null))
                            .build());
                }
            }
        }
        return links;
    }

    // ============================== 内部结构 ==============================

    private record RegisterContext(Long tenantId, boolean enabled, String disabledReason,
                                   List<RegisterFieldVO> fields, boolean needVerify,
                                   boolean autoActivate,
                                   List<String> verifyChannels, boolean captcha,
                                   boolean agreementRequired, String agreementText,
                                   List<RegisterOptionsVO.AgreementLink> agreementLinks,
                                   String titleText, String submitButtonText, String loginLinkText,
                                   Integer configVersion) {

        static RegisterContext unavailable(Long tenantId, String reason) {
            return new RegisterContext(tenantId, false, reason, List.of(), false, false, List.of(), false,
                    false, DEFAULT_AGREEMENT_TEXT, List.of(), DEFAULT_TITLE, DEFAULT_SUBMIT,
                    DEFAULT_LOGIN_LINK, 0);
        }
    }

    /** 校验通过的验证码：channel 为 null 表示本次注册不需要核验。 */
    private record Verification(String channel, String tokenType,
                                boolean emailVerified, boolean mobileVerified) {
    }

    /**
     * extras 的三条去向。
     *
     * <ul>
     *   <li>{@code base} 写进 {@link UserCreateRequest} 的资料列，判据是
     *       {@link RegisterBaseFields}；</li>
     *   <li>{@code attributes} 走扩展属性 schema；</li>
     *   <li>{@code fields} 落 {@code extra.registration.fields} 快照 —— 既不是资料列也没有属性定义的
     *       遗留配置只有这一条路，值收得到、但不会出现在用户列表的任何一列上。</li>
     * </ul>
     */
    private record Extras(Map<String, Object> attributes, Map<String, String> base, Map<String, Object> fields) {
    }
}
