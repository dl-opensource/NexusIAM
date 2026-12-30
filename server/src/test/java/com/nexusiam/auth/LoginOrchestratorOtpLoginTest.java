package com.nexusiam.auth;

import com.nexusiam.audit.AuditEvent;
import com.nexusiam.audit.AuditResult;
import com.nexusiam.audit.AuditService;
import com.nexusiam.auth.dto.LoginResult;
import com.nexusiam.auth.dto.OtpLoginRequest;
import com.nexusiam.auth.dto.OtpLoginVerifyRequest;
import com.nexusiam.auth.support.AuthRateLimiter;
import com.nexusiam.captcha.CaptchaService;
import com.nexusiam.common.api.BizException;
import com.nexusiam.common.api.ErrorCode;
import com.nexusiam.common.event.IdentityEventPublisher;
import com.nexusiam.common.event.IdentityEvents;
import com.nexusiam.common.tenant.TenantContext;
import com.nexusiam.common.web.TenantPortalUrls;
import com.nexusiam.crypto.PasswordHasher;
import com.nexusiam.device.DeviceService;
import com.nexusiam.device.TrustedDeviceService;
import com.nexusiam.identity.entity.UserEntity;
import com.nexusiam.identity.principal.UserPrincipal;
import com.nexusiam.identity.service.OneTimeTokenService;
import com.nexusiam.identity.service.PasswordService;
import com.nexusiam.identity.service.UserService;
import com.nexusiam.identity.spi.UserDirectoryPort;
import com.nexusiam.mfa.spi.MfaPort;
import com.nexusiam.notify.spi.NotificationPort;
import com.nexusiam.template.TemplateSeedData;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.function.Executable;
import org.mockito.ArgumentCaptor;
import org.mockito.InOrder;
import org.springframework.beans.factory.ObjectProvider;

import java.lang.reflect.Field;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyInt;
import static org.mockito.ArgumentMatchers.anyLong;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.inOrder;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.times;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.verifyNoInteractions;
import static org.mockito.Mockito.when;

/**
 * 验证码首因子登录的两条契约（纯 Mockito，无 Spring 上下文/DB）。
 *
 * <p><b>签发侧</b>：{@code POST /api/v1/auth/otp-login} 是匿名接口，且短信按条计费。它必须同时满足
 * 两个相互拉扯的要求：响应与「账号是否存在 / 状态是否可用 / 是否绑该通道 / 联系方式格式是否非法」
 * 逐字段相同（反枚举），而限流与人机校验<b>在查库之前已生效</b>（否则「连发两次是否被限」
 * 本身就是账号存在性探针，破坏反枚举）。魔法链接只需按地址限流，因为它不计费；验证码不行。</p>
 *
 * <p><b>核销侧</b>：登录验证码必须是 {@code LOGIN_OTP} <b>且</b> payload 带 {@code purpose=OTP_LOGIN}。
 * 类型与用途是两道独立校验：注册核验码（{@code EMAIL_VERIFY}/{@code MOBILE_VERIFY} +
 * {@code purpose=SELF_REGISTER}）当前由类型挡住，若类型判定被放宽，用途标记仍需拦一次，
 * 否则注册验证码即成为登录凭据。租户不匹配同样拒绝：6 位数字码可猜测，
 * 不能像 128 位的魔法链接令牌那样以令牌里的租户为准。</p>
 */
class LoginOrchestratorOtpLoginTest {

    private static final long TENANT = 1L;
    private static final Long USER_ID = 42L;
    private static final String USERNAME = "otp.user";
    private static final String EMAIL = "otp.user@example.com";
    private static final String MOBILE = "+8613800000000";
    private static final String GHOST = "ghost";
    private static final String CLIENT_IP = "203.0.113.9";
    private static final String CODE = "481920";
    private static final int OTP_TTL = 300;
    private static final int MAX_ATTEMPTS = 5;
    private static final int RESEND_INTERVAL = 60;

    private UserDirectoryPort userDirectory;
    private UserService userService;
    private PasswordService passwordService;
    private DeviceService deviceService;
    private PendingAuthStore pendingAuthStore;
    private AuditService auditService;
    private OneTimeTokenService oneTimeTokenService;
    private NotificationPort notificationPort;
    private MfaPort mfaPort;
    private ObjectProvider<MfaPort> mfaPortProvider;
    private CaptchaService captchaService;
    private AuthRateLimiter rateLimiter;
    private HttpServletRequest http;
    private HttpServletResponse response;
    private LoginOrchestrator orchestrator;

    @BeforeEach
    void setUp() {
        userDirectory = mock(UserDirectoryPort.class);
        userService = mock(UserService.class);
        passwordService = mock(PasswordService.class);
        deviceService = mock(DeviceService.class);
        pendingAuthStore = mock(PendingAuthStore.class);
        auditService = mock(AuditService.class);
        oneTimeTokenService = mock(OneTimeTokenService.class);
        notificationPort = mock(NotificationPort.class);
        mfaPort = mock(MfaPort.class);
        // 默认让 MfaPort 缺席，走「不需要二段」那条分支；需要二段的用例自己 stub 上
        mfaPortProvider = absentProvider();
        captchaService = mock(CaptchaService.class);
        rateLimiter = mock(AuthRateLimiter.class);
        http = mock(HttpServletRequest.class);
        response = mock(HttpServletResponse.class);
        when(http.getRemoteAddr()).thenReturn(CLIENT_IP);
        when(http.getServerName()).thenReturn("idp.example.com");

        orchestrator = newOrchestrator();
        inject(orchestrator, "otpTtlSeconds", OTP_TTL);
        inject(orchestrator, "otpDigits", 6);
        inject(orchestrator, "otpMaxAttempts", MAX_ATTEMPTS);
        inject(orchestrator, "otpResendIntervalSeconds", RESEND_INTERVAL);
        inject(orchestrator, "otpLimitPerLoginIdHour", 5);
        inject(orchestrator, "otpLimitPerIp10min", 20);
        inject(orchestrator, "otpLimitPerIpDay", 200);

        when(deviceService.observe(anyLong(), any(), any(), any(), any(), any()))
                .thenReturn(DeviceService.DeviceSnapshot.builder().trusted(false).blocked(false).build());
        TenantContext.set(TenantContext.Ctx.builder().tenantId(TENANT).build());
    }

    @AfterEach
    void tearDown() {
        TenantContext.clear();
    }

    // ------------------------------------------------------------------ 签发：反枚举

    @Test
    @DisplayName("账号不存在 / 没绑手机 / 手机号是脏数据 / 已停用：四种情况响应逐字段相同，一个令牌都不签发")
    void undeliverableBranchesAreIndistinguishable() {
        when(userDirectory.findByLoginId(TENANT, GHOST)).thenReturn(Optional.empty());
        when(userDirectory.findByLoginId(TENANT, "no-mobile"))
                .thenReturn(Optional.of(principal(EMAIL, null, "ACTIVE")));
        when(userDirectory.findByLoginId(TENANT, "dirty-mobile"))
                .thenReturn(Optional.of(principal(EMAIL, "not-a-number", "ACTIVE")));
        when(userDirectory.findByLoginId(TENANT, "suspended"))
                .thenReturn(Optional.of(principal(EMAIL, MOBILE, "SUSPENDED")));

        Map<String, Object> missing = orchestrator.requestOtpLogin(request(GHOST, "SMS"), http);
        Map<String, Object> noMobile = orchestrator.requestOtpLogin(request("no-mobile", "SMS"), http);
        // 归一化库里存的值必须走不抛异常的那一个：一旦抛出「手机号格式不正确」，
        // 一条脏数据就把「这个账号存在、只是手机号是坏的」说了出去
        Map<String, Object> dirty = orchestrator.requestOtpLogin(request("dirty-mobile", "SMS"), http);
        Map<String, Object> suspended = orchestrator.requestOtpLogin(request("suspended", "SMS"), http);

        Map<String, Object> expected = fixedResponse("SMS");
        assertEquals(expected, missing);
        assertEquals(missing, noMobile);
        assertEquals(missing, dirty);
        assertEquals(missing, suspended);
        assertFalse(missing.containsKey("reason"), "响应里不该出现任何解释性字段");
        assertFalse(missing.containsKey("maskedTarget"), "投递目标一旦只对存在的账号出现，就是账号存在性探针");
        assertNothingIssued();
    }

    @Test
    @DisplayName("账号不存在时限流仍走满四把：限流键取自提交的登录名而不是解析出来的联系方式")
    void rateLimitsFireBeforeTheAccountLookup() {
        when(userDirectory.findByLoginId(TENANT, GHOST)).thenReturn(Optional.empty());

        orchestrator.requestOtpLogin(request(GHOST, "SMS"), http);

        // 把四把限流挪到 findByLoginId 的早退之后，这一行立刻变红：
        // 那时「同一个请求连发两次会不会被限」只有真实账号才答得出来
        verify(rateLimiter, times(4)).acquire(anyString(), anyInt(), anyInt(), anyString());
        assertNothingIssued();
    }

    @Test
    @DisplayName("限流键里只允许出现哈希：登录名、邮箱、手机号、IP 一个都不许是明文")
    void rateLimitKeysCarryHashesOnly() {
        when(userDirectory.findByLoginId(TENANT, USERNAME))
                .thenReturn(Optional.of(principal(EMAIL, MOBILE, "ACTIVE")));

        orchestrator.requestOtpLogin(request(USERNAME, "SMS"), http);

        ArgumentCaptor<String> keys = ArgumentCaptor.forClass(String.class);
        verify(rateLimiter, times(4)).acquire(keys.capture(), anyInt(), anyInt(), anyString());
        for (String key : keys.getAllValues()) {
            assertFalse(key.contains(USERNAME), "限流键里出现了登录名明文: " + key);
            assertFalse(key.contains(EMAIL), "限流键里出现了邮箱明文: " + key);
            assertFalse(key.contains(MOBILE), "限流键里出现了手机号明文: " + key);
            assertFalse(key.contains(CLIENT_IP), "限流键里出现了 IP 明文: " + key);
        }
    }

    @Test
    @DisplayName("人机校验先于限流：验证码拦脚本，限流拦人，顺序反了就是让脚本先吃光正常用户的配额")
    void captchaIsCheckedBeforeRateLimiting() {
        when(userDirectory.findByLoginId(TENANT, GHOST)).thenReturn(Optional.empty());

        orchestrator.requestOtpLogin(request(GHOST, "SMS"), http);

        InOrder order = inOrder(captchaService, rateLimiter);
        order.verify(captchaService).requireVerifiedForPage(eq(TENANT), eq("LOGIN"), any(), any(), any());
        order.verify(rateLimiter, times(4)).acquire(anyString(), anyInt(), anyInt(), anyString());
    }

    // ------------------------------------------------------------------ 签发：正常路径

    @Test
    @DisplayName("正常账号拿到 LOGIN_OTP + purpose=OTP_LOGIN，验证码只进投递变量，绝不进响应体")
    void activeAccountReceivesLoginOtpToken() {
        when(userDirectory.findByLoginId(TENANT, USERNAME))
                .thenReturn(Optional.of(principal(EMAIL, MOBILE, "ACTIVE")));

        Map<String, Object> result = orchestrator.requestOtpLogin(request(USERNAME, "SMS"), http);

        ArgumentCaptor<String> raw = ArgumentCaptor.forClass(String.class);
        @SuppressWarnings("unchecked")
        ArgumentCaptor<Map<String, Object>> payload = ArgumentCaptor.forClass(Map.class);
        verify(oneTimeTokenService).issue(eq(TENANT), eq(OneTimeTokenService.TYPE_LOGIN_OTP), eq(USER_ID),
                eq(MOBILE), eq("SMS"), payload.capture(), eq(OTP_TTL), eq(1), raw.capture());
        String code = raw.getValue();
        assertTrue(code.matches("[0-9]{6}"), "验证码必须是 6 位数字，实际: " + code);
        assertEquals("OTP_LOGIN", payload.getValue().get("purpose"),
                "缺了用途标记，注册核验码与登录验证码就只剩类型一把锁");

        // 响应体是任何人可见的，一次性登录凭据落进去就等于公开
        assertEquals(fixedResponse("SMS"), result);
        assertFalse(result.containsValue(code), "验证码出现在了响应体里");

        ArgumentCaptor<NotificationPort.SendRequest> sent =
                ArgumentCaptor.forClass(NotificationPort.SendRequest.class);
        verify(notificationPort).send(sent.capture());
        NotificationPort.SendRequest delivered = sent.getValue();
        assertEquals(TemplateSeedData.builtinCode("SMS", "MFA_CODE"), delivered.getTemplateCode(),
                "模板编码必须来自内置清单，自造编码一律 TEMPLATE_NOT_FOUND 静默失败");
        assertEquals(List.of(MOBILE), delivered.getRecipients());
        // 与魔法链接相反：MFA_CODE 两张模板都渲染 {{code}}，所以这里必须进 variables
        assertEquals(code, delivered.getVariables().get("code"));
        assertFalse(delivered.isRecordInbox(), "一次性登录凭据不该在站内信里再存一份");
    }

    @Test
    @DisplayName("签发侧绝不使用注册核验码的令牌类型：那两种类型拿到登录口必须核销不掉")
    void neverIssuesRegistrationTokenTypes() {
        when(userDirectory.findByLoginId(TENANT, USERNAME))
                .thenReturn(Optional.of(principal(EMAIL, MOBILE, "ACTIVE")));

        Map<String, Object> result = orchestrator.requestOtpLogin(request(USERNAME, "EMAIL"), http);

        verify(oneTimeTokenService, never()).issue(anyLong(), eq(OneTimeTokenService.TYPE_EMAIL_VERIFY),
                any(), any(), any(), any(), any(), any(), any());
        verify(oneTimeTokenService, never()).issue(anyLong(), eq(OneTimeTokenService.TYPE_MOBILE_VERIFY),
                any(), any(), any(), any(), any(), any(), any());
        // EMAIL 通道走的是邮箱，投递渠道名与令牌 channel 列都该是 EMAIL
        verify(oneTimeTokenService).issue(eq(TENANT), eq(OneTimeTokenService.TYPE_LOGIN_OTP), eq(USER_ID),
                eq(EMAIL), eq("EMAIL"), any(), eq(OTP_TTL), eq(1), anyString());
        // 门户靠响应里的 channel 决定说「已发送到邮箱」还是「已发送短信」，这一项同样不能串
        assertEquals(fixedResponse("EMAIL"), result);
    }

    // ------------------------------------------------------------------ 核销

    @Test
    @DisplayName("注册核验码即使被当成 LOGIN_OTP 读出来，用途标记也把它挡在登录口之外")
    void registrationCodeCannotLogAnyoneIn() {
        when(oneTimeTokenService.peek(CODE, OneTimeTokenService.TYPE_LOGIN_OTP))
                .thenReturn(peeked("SELF_REGISTER", TENANT, USER_ID, 0));

        // 先抓住抛出的东西，再断言「绝不能发生的那次核销」没有发生。
        // 顺序反过来（直接 assertThrows）时，用途标记一旦被移除，流程会走到未打桩的 consume 上
        // 抛 NullPointerException，报告里就只剩一个 NPE，看不出被打破的是哪条承诺。
        Throwable thrown = catchThrown(
                () -> orchestrator.verifyOtpLogin(verifyRequest(CODE), http, response));

        verify(oneTimeTokenService, never()).consume(anyString(), any(), any());
        assertInstanceOf(BizException.class, thrown, "注册核验码不该登录成功");
        assertEquals(ErrorCode.OTP_INVALID, ((BizException) thrown).getErrorCode());
        assertFailureCountedAndAudited();
    }

    @Test
    @DisplayName("别的租户签发的验证码不能用：6 位数字猜得出来，不能像魔法链接那样让令牌自己定租户")
    void foreignTenantCodeIsRejected() {
        when(oneTimeTokenService.peek(CODE, OneTimeTokenService.TYPE_LOGIN_OTP))
                .thenReturn(peeked("OTP_LOGIN", TENANT + 1, USER_ID, 0));

        BizException e = assertThrows(BizException.class,
                () -> orchestrator.verifyOtpLogin(verifyRequest(CODE), http, response));

        assertEquals(ErrorCode.OTP_INVALID, e.getErrorCode());
        assertFailureCountedAndAudited();
        verify(oneTimeTokenService, never()).consume(anyString(), any(), any());
    }

    @Test
    @DisplayName("拒绝已用过的验证码：peek 不看使用次数，这道判断必须自己补上")
    void usedCodeIsRejected() {
        when(oneTimeTokenService.peek(CODE, OneTimeTokenService.TYPE_LOGIN_OTP))
                .thenReturn(peeked("OTP_LOGIN", TENANT, USER_ID, 1));

        BizException e = assertThrows(BizException.class,
                () -> orchestrator.verifyOtpLogin(verifyRequest(CODE), http, response));

        assertEquals(ErrorCode.OTP_INVALID, e.getErrorCode());
        assertFailureCountedAndAudited();
    }

    @Test
    @DisplayName("试错次数封顶：核销阶段还证明不了是谁，只能按 IP 计数，且计数键不含明文")
    void attemptCounterIsKeyedByIp() {
        when(oneTimeTokenService.peek(anyString(), any()))
                .thenThrow(new BizException(ErrorCode.TOKEN_INVALID, "令牌无效"));

        assertThrows(BizException.class, () -> orchestrator.verifyOtpLogin(verifyRequest(CODE), http, response));

        verify(rateLimiter).rejectIfExhausted(anyString(), eq(MAX_ATTEMPTS), anyString());
        ArgumentCaptor<String> keys = ArgumentCaptor.forClass(String.class);
        verify(rateLimiter).countFailure(keys.capture(), eq(OTP_TTL));
        assertFalse(keys.getValue().contains(CLIENT_IP), "失败计数键里不该出现 IP 明文");
        assertFalse(keys.getValue().contains(CODE), "失败计数键里不该出现验证码");
    }

    @Test
    @DisplayName("过期与不正确分别报：过期是有用信息，且不泄露任何账号身份")
    void expiredCodeSaysSo() {
        when(oneTimeTokenService.peek(CODE, OneTimeTokenService.TYPE_LOGIN_OTP))
                .thenThrow(new BizException(ErrorCode.TOKEN_EXPIRED, "令牌已过期"));

        BizException e = assertThrows(BizException.class,
                () -> orchestrator.verifyOtpLogin(verifyRequest(CODE), http, response));

        assertEquals(ErrorCode.TOKEN_EXPIRED, e.getErrorCode());
    }

    @Test
    @DisplayName("验证码一旦证明正确就立刻核销，且核销发生在所有账号级检查之前")
    void codeIsConsumedAsSoonAsItIsProvenCorrect() {
        stubVerifiableCode();
        // 让流程在核销之后立刻停下：用户已被删，loadFullPrincipal 回 null
        when(userDirectory.loadFullPrincipal(TENANT, USER_ID)).thenReturn(null);

        assertThrows(BizException.class, () -> orchestrator.verifyOtpLogin(verifyRequest(CODE), http, response));

        // 一次性凭据被验过还活着，就不是一次性凭据了。把 consume 挪到闸门之后，这条 InOrder 变红
        InOrder order = inOrder(oneTimeTokenService, userDirectory);
        order.verify(oneTimeTokenService).consume(CODE, OneTimeTokenService.TYPE_LOGIN_OTP, USER_ID);
        order.verify(userDirectory).loadFullPrincipal(TENANT, USER_ID);
    }

    @Test
    @DisplayName("签发与核销之间被停用的账号：核销阶段给精确报错，因为调用方已交出有效凭据")
    void suspendedAccountIsRefusedPreciselyAtVerifyTime() {
        stubVerifiableCode();
        when(userDirectory.loadFullPrincipal(TENANT, USER_ID))
                .thenReturn(principal(EMAIL, MOBILE, "SUSPENDED"));

        BizException e = assertThrows(BizException.class,
                () -> orchestrator.verifyOtpLogin(verifyRequest(CODE), http, response));

        assertEquals(ErrorCode.ACCOUNT_SUSPENDED, e.getErrorCode());
        verify(oneTimeTokenService).consume(CODE, OneTimeTokenService.TYPE_LOGIN_OTP, USER_ID);
    }

    @Test
    @DisplayName("MFA 策略要求二段时走同一张二段票据，firstFactor 记 SMS_OTP 而不是 PASSWORD")
    void mfaRequirementProducesASecondStageTicket() {
        stubVerifiableCode();
        withMfaPort();
        when(userDirectory.loadFullPrincipal(TENANT, USER_ID)).thenReturn(principal(EMAIL, MOBILE, "ACTIVE"));
        when(mfaPort.evaluate(any())).thenReturn(MfaPort.MfaRequirement.builder()
                .required(true).availableFactors(List.of("TOTP")).preferredFactor("TOTP")
                .reason("租户策略要求").build());
        when(pendingAuthStore.ttlSeconds()).thenReturn(600);

        LoginResult result = orchestrator.verifyOtpLogin(verifyRequest(CODE), http, response);

        assertEquals(LoginResult.STATUS_MFA_REQUIRED, result.getStatus());
        ArgumentCaptor<PendingAuthentication> pending = ArgumentCaptor.forClass(PendingAuthentication.class);
        verify(pendingAuthStore).create(pending.capture());
        assertEquals("SMS_OTP", pending.getValue().getFirstFactor(),
                "firstFactor 写成 PASSWORD 时，会话里的 authMethod 会变成 PASSWORD+TOTP，与实际认证方式不符");
        assertEquals(USER_ID, pending.getValue().getUserId());
    }

    @Test
    @DisplayName("邮箱通道的 firstFactor 是 EMAIL_OTP")
    void emailChannelProducesEmailOtpFirstFactor() {
        OneTimeTokenService.ConsumedToken token = peeked("OTP_LOGIN", TENANT, USER_ID, 0);
        token.setChannel("EMAIL");
        token.setTarget(EMAIL);
        when(oneTimeTokenService.peek(CODE, OneTimeTokenService.TYPE_LOGIN_OTP)).thenReturn(token);
        when(oneTimeTokenService.consume(CODE, OneTimeTokenService.TYPE_LOGIN_OTP, USER_ID)).thenReturn(token);
        withMfaPort();
        when(userDirectory.loadFullPrincipal(TENANT, USER_ID)).thenReturn(principal(EMAIL, MOBILE, "ACTIVE"));
        when(mfaPort.evaluate(any())).thenReturn(MfaPort.MfaRequirement.builder()
                .required(true).availableFactors(List.of("TOTP")).preferredFactor("TOTP").build());
        when(pendingAuthStore.ttlSeconds()).thenReturn(600);

        orchestrator.verifyOtpLogin(verifyRequest(CODE), http, response);

        ArgumentCaptor<PendingAuthentication> pending = ArgumentCaptor.forClass(PendingAuthentication.class);
        verify(pendingAuthStore).create(pending.capture());
        assertEquals("EMAIL_OTP", pending.getValue().getFirstFactor());
    }

    @Test
    @DisplayName("验证码登录同样过强制改密闸门：同步进来、从没设过口令的人不能靠验证码绕过它")
    void mustChangePasswordGateApplies() {
        stubVerifiableCode();
        when(userDirectory.loadFullPrincipal(TENANT, USER_ID)).thenReturn(principal(EMAIL, MOBILE, "ACTIVE"));
        UserEntity entity = new UserEntity();
        entity.setId(USER_ID);
        entity.setTenantId(TENANT);
        entity.setUsername(USERNAME);
        entity.setMustChangePassword(1);
        when(userService.requireUser(TENANT, USER_ID)).thenReturn(entity);
        when(passwordService.isExpired(entity)).thenReturn(false);
        when(pendingAuthStore.ttlSeconds()).thenReturn(600);

        LoginResult result = orchestrator.verifyOtpLogin(verifyRequest(CODE), http, response);

        assertEquals(LoginResult.STATUS_MUST_CHANGE_PASSWORD, result.getStatus());
        ArgumentCaptor<PendingAuthentication> pending = ArgumentCaptor.forClass(PendingAuthentication.class);
        verify(pendingAuthStore).create(pending.capture());
        assertEquals("SMS_OTP", pending.getValue().getFirstFactor());
    }

    // ------------------------------------------------------------------ 断言与夹具

    /**
     * 签发接口的恒定响应契约，只此一份。
     *
     * <p>四项全部来自配置，没有一项来自查出来的账号——这正是「账号不存在 / 没绑该通道 /
     * 状态不可用 / 联系方式是脏数据」四种情况能逐字段相同的原因。门户的重发倒计时读
     * {@code resendAfterSeconds}，不自己写死一个 60，否则运维调大间隔后前端会提前放行并撞限流。</p>
     */
    private static Map<String, Object> fixedResponse(String channel) {
        return Map.of("sent", true, "channel", channel, "ttlSeconds", OTP_TTL,
                "resendAfterSeconds", RESEND_INTERVAL);
    }

    /** 签发侧的静默分支必须与「账号不存在」一样安静：不签发令牌，也不惊动通知端口。 */
    private void assertNothingIssued() {
        verify(oneTimeTokenService, never())
                .issue(anyLong(), any(), any(), any(), any(), any(), any(), any(), any());
        verify(oneTimeTokenService, never())
                .issue(anyLong(), any(), any(), any(), any(), any(), any(), any());
        verifyNoInteractions(notificationPort);
    }

    /** 登录端点的失败必须留下审计：UEBA 的暴力破解判定读的就是这些行，少了它就是检测盲区。 */
    private void assertFailureCountedAndAudited() {
        verify(rateLimiter).countFailure(anyString(), eq(OTP_TTL));
        ArgumentCaptor<AuditEvent> audit = ArgumentCaptor.forClass(AuditEvent.class);
        verify(auditService).record(audit.capture());
        assertEquals(IdentityEvents.LOGIN_FAILURE, audit.getValue().getEventType());
        assertEquals(AuditResult.FAILURE, audit.getValue().getResult());
    }

    /**
     * 跑一次调用，把它抛出的东西原样交回来（正常返回则为 {@code null}）。
     *
     * <p>存在的理由是断言顺序：{@code assertThrows} 一旦不满足就中断整个用例，
     * 排在它后面的「某次调用绝不能发生」永远轮不到被检查。</p>
     */
    private static Throwable catchThrown(Executable call) {
        try {
            call.execute();
            return null;
        } catch (Throwable t) {
            return t;
        }
    }

    private void stubVerifiableCode() {
        when(oneTimeTokenService.peek(CODE, OneTimeTokenService.TYPE_LOGIN_OTP))
                .thenReturn(peeked("OTP_LOGIN", TENANT, USER_ID, 0));
        when(oneTimeTokenService.consume(CODE, OneTimeTokenService.TYPE_LOGIN_OTP, USER_ID))
                .thenReturn(peeked("OTP_LOGIN", TENANT, USER_ID, 1));
    }

    /** 需要二段的用例才把 MfaPort 装上去；其余用例刻意让它缺席，走「不需要 MFA」那条默认分支。 */
    private void withMfaPort() {
        when(mfaPortProvider.getIfAvailable()).thenReturn(mfaPort);
    }

    private LoginOrchestrator newOrchestrator() {
        return new LoginOrchestrator(userDirectory, userService, passwordService,
                mock(PasswordHasher.class), deviceService, pendingAuthStore, auditService,
                mock(IdentityEventPublisher.class),
                mfaPortProvider, absentProvider(), absentProvider(), providerOf(notificationPort),
                absentProvider(), oneTimeTokenService, captchaService, rateLimiter,
                new TenantPortalUrls(Optional.empty(), "http://localhost:8080"),
                mock(TrustedDeviceService.class), absentProvider(), absentProvider());
    }

    private static OneTimeTokenService.ConsumedToken peeked(String purpose, long tenantId, Long userId, int used) {
        OneTimeTokenService.ConsumedToken token = new OneTimeTokenService.ConsumedToken();
        token.setId(7L);
        token.setTenantId(tenantId);
        token.setTokenType(OneTimeTokenService.TYPE_LOGIN_OTP);
        token.setUserId(userId);
        token.setTarget(MOBILE);
        token.setChannel("SMS");
        Map<String, Object> payload = new LinkedHashMap<>();
        payload.put("purpose", purpose);
        token.setPayload(payload);
        token.setUsedCount(used);
        return token;
    }

    private static OtpLoginRequest request(String loginId, String channel) {
        OtpLoginRequest request = new OtpLoginRequest();
        request.setLoginId(loginId);
        request.setChannel(channel);
        return request;
    }

    /** 不叫 {@code verify}：同名实例方法会盖掉静态导入的 Mockito {@code verify}，整份文件的验证调用就全废了。 */
    private static OtpLoginVerifyRequest verifyRequest(String code) {
        OtpLoginVerifyRequest request = new OtpLoginVerifyRequest();
        request.setCode(code);
        return request;
    }

    private static UserPrincipal principal(String email, String mobile, String status) {
        return UserPrincipal.builder()
                .id(USER_ID)
                .tenantId(TENANT)
                .username(USERNAME)
                .displayName("验证码用户")
                .email(email)
                .mobile(mobile)
                .status(status)
                .principalType(UserPrincipal.TYPE_USER)
                .build();
    }

    @SuppressWarnings("unchecked")
    private static <T> ObjectProvider<T> providerOf(T value) {
        ObjectProvider<T> provider = mock(ObjectProvider.class);
        when(provider.getIfAvailable()).thenReturn(value);
        return provider;
    }

    @SuppressWarnings("unchecked")
    private static <T> ObjectProvider<T> absentProvider() {
        return mock(ObjectProvider.class);
    }

    /** {@code @Value} 字段在纯 Mockito 测试里不会被注入，手工设置真实默认值。 */
    private static void inject(Object target, String name, Object value) {
        try {
            Field field = target.getClass().getDeclaredField(name);
            field.setAccessible(true);
            field.set(target, value);
        } catch (ReflectiveOperationException e) {
            throw new IllegalStateException("注入字段失败: " + name, e);
        }
    }
}
