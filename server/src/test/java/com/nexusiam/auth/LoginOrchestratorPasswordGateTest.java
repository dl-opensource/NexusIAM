package com.nexusiam.auth;

import com.nexusiam.audit.AuditService;
import com.nexusiam.auth.dto.LoginRequest;
import com.nexusiam.auth.dto.LoginResult;
import com.nexusiam.auth.dto.MagicLinkVerifyRequest;
import com.nexusiam.auth.dto.MfaVerifyWebRequest;
import com.nexusiam.auth.dto.PasskeyLoginRequest;
import com.nexusiam.auth.support.AuthRateLimiter;
import com.nexusiam.captcha.CaptchaService;
import com.nexusiam.common.api.BizException;
import com.nexusiam.common.api.ErrorCode;
import com.nexusiam.common.event.IdentityEventPublisher;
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
import com.nexusiam.session.spi.SessionPort;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.ObjectProvider;

import java.util.List;
import java.util.Optional;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyLong;
import static org.mockito.ArgumentMatchers.argThat;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

/**
 * 强制改密闸门在四条登录路径上的接线（纯 Mockito，无 Spring 上下文/DB）。
 *
 * <p>从外部身份源同步的账号没有 {@code nxi_credential} 行，口令登录只回 BAD_CREDENTIALS，
 * 与口令输错无法区分；{@code UserService#createFromSource} 因此给这批人打上
 * {@code must_change_password=1}，让他们从无口令入口进来后先设一个口令。</p>
 *
 * <p>该标记不能只在口令登录路径读取，另外三条都是绕过：开启 MFA 的用户在一段即被引去二段票据，
 * MFA 通过后直接建会话；魔法链接与 Passkey 不经过口令。本测试逐条覆盖四个 {@code completeLogin}
 * 调用点：标记为 1 时必须返回改密票据且不建会话，标记为 0 时照常放行；
 * 联邦/SSO 路径必须保持不拦（重定向流程没有页面能接非 SUCCESS 状态）。</p>
 */
class LoginOrchestratorPasswordGateTest {

    private static final long TENANT = 1L;
    private static final Long USER_ID = 42L;
    private static final String USERNAME = "synced.user";
    private static final String GATE_TOKEN = "gate-token";
    private static final String MFA_TOKEN = "mfa-token";
    private static final String MAGIC_TOKEN = "magic-token";
    private static final String PASSWORD = "S3cret-pass";
    private static final String STORED_HASH = "$2a$10$stored";

    private UserDirectoryPort userDirectory;
    private UserService userService;
    private PasswordService passwordService;
    private PasswordHasher passwordHasher;
    private PendingAuthStore pendingAuthStore;
    private MfaPort mfaPort;
    private SessionPort sessionPort;
    private OneTimeTokenService oneTimeTokenService;
    private HttpServletRequest http;
    private HttpServletResponse response;
    private LoginOrchestrator orchestrator;

    @BeforeEach
    void setUp() {
        userDirectory = mock(UserDirectoryPort.class);
        userService = mock(UserService.class);
        passwordService = mock(PasswordService.class);
        passwordHasher = mock(PasswordHasher.class);
        DeviceService deviceService = mock(DeviceService.class);
        pendingAuthStore = mock(PendingAuthStore.class);
        mfaPort = mock(MfaPort.class);
        sessionPort = mock(SessionPort.class);
        oneTimeTokenService = mock(OneTimeTokenService.class);
        http = mock(HttpServletRequest.class);
        response = mock(HttpServletResponse.class);

        orchestrator = new LoginOrchestrator(userDirectory, userService, passwordService, passwordHasher,
                deviceService, pendingAuthStore, mock(AuditService.class), mock(IdentityEventPublisher.class),
                providerOf(mfaPort), absentProvider(), providerOf(sessionPort), absentProvider(),
                absentProvider(), oneTimeTokenService, mock(CaptchaService.class),
                mock(AuthRateLimiter.class), new TenantPortalUrls(Optional.empty(), "http://localhost:8080"),
                mock(TrustedDeviceService.class), absentProvider(), absentProvider());

        TenantContext.set(TenantContext.Ctx.builder().tenantId(TENANT).build());
        when(pendingAuthStore.create(any())).thenReturn(GATE_TOKEN);
        when(pendingAuthStore.ttlSeconds()).thenReturn(600);
        // 口令登录路径要用到：默认设备不受信、未封禁，哈希不需要升级
        when(deviceService.observe(anyLong(), any(), any(), any(), any(), any()))
                .thenReturn(DeviceService.DeviceSnapshot.builder().trusted(false).blocked(false).build());
        when(passwordHasher.needsUpgrade(any(), any(), any())).thenReturn(false);
    }

    @AfterEach
    void tearDown() {
        TenantContext.clear();
    }

    // ------------------------------------------------------------------ 口令登录

    @Test
    @DisplayName("口令登录：标记为 1 时只发改密票据，不建会话")
    void passwordLoginIsGated() {
        givenUser(true, false);
        assertGated(passwordLogin(), "PASSWORD");
    }

    @Test
    @DisplayName("口令登录：标记为 0 且口令未过期时照常放行到建会话")
    void passwordLoginIsNotGatedWhenFlagIsZero() {
        givenUser(false, false);
        assertReachedCompleteLogin(this::passwordLogin);
    }

    // ------------------------------------------------------------------ 锁定

    @Test
    @DisplayName("状态是 LOCKED 但锁定时窗已过：必须放行，否则「到期自动解锁」永远跑不到")
    void expiredLockIsLetThrough() {
        givenLockedUser(false);

        assertReachedCompleteLogin(() -> passwordLogin("LOCKED"));
    }

    @Test
    @DisplayName("锁定时窗未过（或管理员手工锁）：仍然 ACCOUNT_LOCKED，不建会话")
    void activeLockIsStillBlocked() {
        givenLockedUser(true);

        BizException error = assertThrows(BizException.class, () -> passwordLogin("LOCKED"));

        assertEquals(ErrorCode.ACCOUNT_LOCKED, error.getErrorCode());
        verify(userDirectory, never()).loadFullPrincipal(anyLong(), any());
        verify(sessionPort, never()).register(any());
    }

    // ------------------------------------------------------------------ MFA 二段

    @Test
    @DisplayName("MFA 二段：通过后仍须经过闸门，该路径不得绕过强制改密")
    void secondFactorIsGated() {
        givenUser(true, false);
        assertGated(secondFactor(), "PASSWORD+TOTP");
    }

    @Test
    @DisplayName("MFA 二段：标记为 0 时照常放行到建会话")
    void secondFactorIsNotGatedWhenFlagIsZero() {
        givenUser(false, false);
        assertReachedCompleteLogin(this::secondFactor);
    }

    // ------------------------------------------------------------------ 魔法链接

    @Test
    @DisplayName("魔法链接：同步进来没有口令的用户被引去设置口令，而不是直接拿到会话")
    void magicLinkIsGated() {
        givenUser(true, false);
        assertGated(magicLink(), "MAGIC_LINK");
    }

    @Test
    @DisplayName("魔法链接：标记为 0 时照常放行到建会话")
    void magicLinkIsNotGatedWhenFlagIsZero() {
        givenUser(false, false);
        assertReachedCompleteLogin(this::magicLink);
    }

    @Test
    @DisplayName("魔法链接：只有口令过期没有首登标记时返回 PASSWORD_EXPIRED")
    void magicLinkIsGatedOnExpiryAlone() {
        givenUser(false, true);

        LoginResult result = magicLink();

        assertEquals(LoginResult.STATUS_PASSWORD_EXPIRED, result.getStatus());
        assertEquals(GATE_TOKEN, result.getPasswordChangeToken());
        verify(userDirectory, never()).loadFullPrincipal(anyLong(), any());
    }

    @Test
    @DisplayName("魔法链接：用户读不到时闸门不抢结论，交给 completeLogin 报 USER_NOT_FOUND")
    void magicLinkLeavesMissingUserToCompleteLogin() {
        when(userService.requireUser(TENANT, USER_ID)).thenThrow(new BizException(ErrorCode.USER_NOT_FOUND));

        assertReachedCompleteLogin(this::magicLink);
    }

    // ------------------------------------------------------------------ Passkey

    @Test
    @DisplayName("Passkey：全程不碰口令，标记为 1 时同样必须被拦下")
    void passkeyIsGated() {
        givenUser(true, false);
        assertGated(passkey(), "PASSKEY");
    }

    @Test
    @DisplayName("Passkey：标记为 0 时照常放行到建会话")
    void passkeyIsNotGatedWhenFlagIsZero() {
        givenUser(false, false);
        assertReachedCompleteLogin(this::passkey);
    }

    // ------------------------------------------------------------------ 联邦/SSO

    @Test
    @DisplayName("联邦登录刻意不拦：重定向流程没有页面能接非 SUCCESS 状态")
    void federatedLoginIsDeliberatelyNotGated() {
        givenUser(true, false);

        assertReachedCompleteLogin(() -> orchestrator.completeExternalLogin(TENANT, USER_ID, "OIDC_UPSTREAM",
                null, "10.0.0.9", "junit", "fingerprint", http, response));
    }

    // ------------------------------------------------------------------ 各条路径的驱动

    private LoginResult passwordLogin() {
        return passwordLogin("ACTIVE");
    }

    private LoginResult passwordLogin(String principalStatus) {
        when(userDirectory.findByLoginId(TENANT, USERNAME)).thenReturn(Optional.of(principal(principalStatus)));
        when(userDirectory.findPasswordCredential(TENANT, USER_ID)).thenReturn(
                Optional.of(new UserDirectoryPort.PasswordCredential(STORED_HASH, "bcrypt", null)));
        when(passwordHasher.matches(PASSWORD, STORED_HASH, "bcrypt", null)).thenReturn(true);
        LoginRequest request = new LoginRequest();
        request.setLoginId(USERNAME);
        request.setPassword(PASSWORD);
        return orchestrator.login(request, http, response);
    }

    private LoginResult secondFactor() {
        when(pendingAuthStore.requireStage(MFA_TOKEN, PendingAuthentication.STAGE_MFA)).thenReturn(
                PendingAuthentication.builder()
                        .token(MFA_TOKEN)
                        .tenantId(TENANT)
                        .userId(USER_ID)
                        .username(USERNAME)
                        .stage(PendingAuthentication.STAGE_MFA)
                        .firstFactor("PASSWORD")
                        // 真实票据一定带着名单：beginSecondFactor 存的就是 evaluate 算出来的
                        // availableFactors。空名单在二段会被判成「策略不允许该因子」，走不到闸门。
                        .availableFactors(List.of("TOTP"))
                        .ip("10.0.0.9")
                        .userAgent("junit")
                        .build());
        when(mfaPort.verify(any())).thenReturn(MfaPort.MfaVerifyResult.builder()
                .success(true)
                .factor("TOTP")
                .userId(USER_ID)
                .tenantId(TENANT)
                .build());
        MfaVerifyWebRequest request = new MfaVerifyWebRequest();
        request.setMfaToken(MFA_TOKEN);
        request.setFactor("TOTP");
        request.setCode("123456");
        return orchestrator.verifyMfa(request, http, response);
    }

    private LoginResult magicLink() {
        OneTimeTokenService.ConsumedToken consumed = new OneTimeTokenService.ConsumedToken();
        consumed.setTenantId(TENANT);
        consumed.setUserId(USER_ID);
        when(oneTimeTokenService.consume(MAGIC_TOKEN, OneTimeTokenService.TYPE_MAGIC_LINK, null))
                .thenReturn(consumed);
        MagicLinkVerifyRequest request = new MagicLinkVerifyRequest();
        request.setToken(MAGIC_TOKEN);
        return orchestrator.verifyMagicLink(request, http, response);
    }

    private LoginResult passkey() {
        when(mfaPort.verify(any())).thenReturn(MfaPort.MfaVerifyResult.builder()
                .success(true)
                .factor("PASSKEY")
                .userId(USER_ID)
                .tenantId(TENANT)
                .build());
        PasskeyLoginRequest request = new PasskeyLoginRequest();
        request.setChallengeId("challenge");
        request.setCredentialId("credential");
        request.setAuthenticatorResponseJson("{}");
        return orchestrator.verifyPasskeyLogin(request, http, response);
    }

    // ------------------------------------------------------------------ 断言与夹具

    /**
     * 闸门命中时的可观测结果。
     *
     * <p>{@code loadFullPrincipal} 是 {@code completeLogin} 的第一行，它未被调用即表示会话未建立；
     * {@code sessionPort.register} 再补一道断言，防止后续把该校验移到建会话之后。</p>
     */
    private void assertGated(LoginResult result, String expectedFirstFactor) {
        assertEquals(LoginResult.STATUS_MUST_CHANGE_PASSWORD, result.getStatus());
        assertEquals(GATE_TOKEN, result.getPasswordChangeToken());
        assertNotNull(result.getMfaTokenExpiresIn());
        verify(userDirectory, never()).loadFullPrincipal(anyLong(), any());
        verify(sessionPort, never()).register(any());
        verify(pendingAuthStore).create(argThat(pending ->
                PendingAuthentication.STAGE_PASSWORD_CHANGE.equals(pending.getStage())
                        && expectedFirstFactor.equals(pending.getFirstFactor())
                        && USER_ID.equals(pending.getUserId())
                        && Long.valueOf(TENANT).equals(pending.getTenantId())));
    }

    /**
     * 闸门放行时的可观测结果：已经走进 {@code completeLogin}。
     *
     * <p>这里不 mock 整条会话装配（HttpSession / SecurityContextRepository / 会话登记），而是让
     * {@code loadFullPrincipal} 返回 null，于是 {@code completeLogin} 第一行就抛 USER_NOT_FOUND。
     * 抛出这个异常本身就是"闸门没拦、已经交给建会话流程"的证据，而本测试要守的正是这一点。</p>
     */
    private void assertReachedCompleteLogin(LoginCall call) {
        BizException exception = assertThrows(BizException.class, call::run);

        assertEquals(ErrorCode.USER_NOT_FOUND, exception.getErrorCode());
        verify(userDirectory).loadFullPrincipal(TENANT, USER_ID);
        verify(pendingAuthStore, never()).create(any());
        verify(sessionPort, never()).register(any());
    }

    private void givenUser(boolean mustChangePassword, boolean expired) {
        UserEntity entity = new UserEntity();
        entity.setId(USER_ID);
        entity.setTenantId(TENANT);
        entity.setUsername(USERNAME);
        entity.setStatus("ACTIVE");
        entity.setMustChangePassword(mustChangePassword ? 1 : 0);
        when(userService.requireUser(TENANT, USER_ID)).thenReturn(entity);
        when(userService.isLocked(entity)).thenReturn(false);
        when(passwordService.isExpired(entity)).thenReturn(expired);
        // 魔法链接 / Passkey 的账号可用性闸读基础主体；loadFullPrincipal 仍然只属于 completeLogin，
        // 它是「闸门没拦、已经交给建会话流程」的可观测证据，不能被提前调掉。
        when(userDirectory.findById(TENANT, USER_ID)).thenReturn(Optional.of(principal()));
    }

    private static UserPrincipal principal() {
        return principal("ACTIVE");
    }

    private static UserPrincipal principal(String status) {
        return UserPrincipal.builder()
                .id(USER_ID)
                .tenantId(TENANT)
                .username(USERNAME)
                .status(status)
                .principalType(UserPrincipal.TYPE_USER)
                .build();
    }

    /**
     * 状态停在 LOCKED 的用户。{@code locked} 就是 {@code isLocked()} 的结论：
     * 真实实现里它看 {@code locked_until} 是否已过（管理员手工锁没有时限，永远算锁）。
     * 把「状态位」与「时窗」拆开，正是因为原缺陷把两者当成了一件事。
     */
    private void givenLockedUser(boolean locked) {
        UserEntity entity = new UserEntity();
        entity.setId(USER_ID);
        entity.setTenantId(TENANT);
        entity.setUsername(USERNAME);
        entity.setStatus("LOCKED");
        entity.setMustChangePassword(0);
        when(userService.requireUser(TENANT, USER_ID)).thenReturn(entity);
        when(userService.isLocked(entity)).thenReturn(locked);
        when(passwordService.isExpired(entity)).thenReturn(false);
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

    /** 各条登录路径的调用形状不同，统一成一个可抛异常的零参调用便于共用断言。 */
    private interface LoginCall {
        LoginResult run();
    }
}
