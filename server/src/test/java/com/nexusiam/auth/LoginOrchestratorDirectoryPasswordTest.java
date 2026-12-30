package com.nexusiam.auth;

import com.nexusiam.audit.AuditCategory;
import com.nexusiam.audit.AuditEvent;
import com.nexusiam.audit.AuditResult;
import com.nexusiam.audit.AuditService;
import com.nexusiam.auth.dto.LoginRequest;
import com.nexusiam.auth.dto.LoginResult;
import com.nexusiam.auth.support.AuthRateLimiter;
import com.nexusiam.captcha.CaptchaService;
import com.nexusiam.common.api.BizException;
import com.nexusiam.common.api.ErrorCode;
import com.nexusiam.common.event.IdentityEvent;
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
import com.nexusiam.session.spi.SessionPort;
import com.nexusiam.sync.spi.DirectoryPasswordPort;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import jakarta.servlet.http.HttpSession;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.mockito.ArgumentCaptor;
import org.springframework.beans.factory.ObjectProvider;
import org.springframework.security.core.context.SecurityContextHolder;

import java.util.List;
import java.util.Optional;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyLong;
import static org.mockito.ArgumentMatchers.argThat;
import static org.mockito.Mockito.lenient;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

/**
 * 域口令作为第一因子口令校验的另一个后端时，登录编排的接线不变量（纯 Mockito，无 Spring / 无 DB / 不出网）。
 *
 * <p>同步进来的账号没有 {@code nxi_credential} 行，本地哈希那一档永远不匹配。加入目录 bind 之后
 * 必须仍然满足三条不变量：<b>本地哈希匹配时绝不查询目录</b>（否则每次登录都多一次出站）；
 * <b>目录校验通过时绝不把域口令写进本地哈希</b>（那等于本平台隐式保存了一份承诺不保存的口令，
 * 且 AD 侧改密后这份副本仍可登录）；<b>下游闸门一步都不绕过</b>：设备封禁、MFA、
 * 强制改密仍然执行，失败仍然落入既有的失败计数 / 审计 / 锁定分支，不另开路径。</p>
 */
class LoginOrchestratorDirectoryPasswordTest {

    private static final long TENANT = 1L;
    private static final Long USER_ID = 42L;
    private static final Long SOURCE_ID = 9L;
    private static final String USERNAME = "synced.user";
    private static final String EMAIL = "synced.user@example.com";
    private static final String PASSWORD = "AD-pass-1";
    private static final String STORED_HASH = "$2a$10$stored";
    private static final String SESSION_ID = "http-session-1";

    private UserDirectoryPort userDirectory;
    private UserService userService;
    private PasswordService passwordService;
    private PasswordHasher passwordHasher;
    private DeviceService deviceService;
    private PendingAuthStore pendingAuthStore;
    private AuditService auditService;
    private IdentityEventPublisher eventPublisher;
    private MfaPort mfaPort;
    private SessionPort sessionPort;
    private DirectoryPasswordPort directoryPassword;
    private ObjectProvider<DirectoryPasswordPort> directoryProvider;
    private HttpServletRequest http;
    private HttpServletResponse response;
    private LoginOrchestrator orchestrator;
    private UserEntity user;

    @BeforeEach
    void setUp() {
        userDirectory = mock(UserDirectoryPort.class);
        userService = mock(UserService.class);
        passwordService = mock(PasswordService.class);
        passwordHasher = mock(PasswordHasher.class);
        deviceService = mock(DeviceService.class);
        pendingAuthStore = mock(PendingAuthStore.class);
        auditService = mock(AuditService.class);
        eventPublisher = mock(IdentityEventPublisher.class);
        mfaPort = mock(MfaPort.class);
        sessionPort = mock(SessionPort.class);
        directoryPassword = mock(DirectoryPasswordPort.class);
        directoryProvider = providerOf(directoryPassword);
        http = mock(HttpServletRequest.class);
        response = mock(HttpServletResponse.class);

        orchestrator = new LoginOrchestrator(userDirectory, userService, passwordService, passwordHasher,
                deviceService, pendingAuthStore, auditService, eventPublisher,
                providerOf(mfaPort), absentProvider(), providerOf(sessionPort), absentProvider(),
                absentProvider(), mock(OneTimeTokenService.class), mock(CaptchaService.class),
                mock(AuthRateLimiter.class), new TenantPortalUrls(Optional.empty(), "http://localhost:8080"),
                mock(TrustedDeviceService.class), absentProvider(), directoryProvider);

        TenantContext.set(TenantContext.Ctx.builder().tenantId(TENANT).build());
        user = new UserEntity();
        user.setId(USER_ID);
        user.setTenantId(TENANT);
        user.setUsername(USERNAME);
        user.setStatus("ACTIVE");
        user.setMustChangePassword(0);
        lenient().when(userService.requireUser(TENANT, USER_ID)).thenReturn(user);
        lenient().when(userService.isLocked(user)).thenReturn(false);
        lenient().when(passwordService.isExpired(user)).thenReturn(false);
        lenient().when(userDirectory.findByLoginId(TENANT, USERNAME)).thenReturn(Optional.of(principal()));
        lenient().when(deviceService.observe(anyLong(), any(), any(), any(), any(), any()))
                .thenReturn(DeviceService.DeviceSnapshot.builder().trusted(false).blocked(false).build());
        lenient().when(passwordHasher.needsUpgrade(any(), any(), any())).thenReturn(false);
        lenient().when(pendingAuthStore.create(any())).thenReturn("pending-token");
        lenient().when(pendingAuthStore.ttlSeconds()).thenReturn(600);
        HttpSession session = mock(HttpSession.class);
        lenient().when(session.getId()).thenReturn(SESSION_ID);
        lenient().when(http.getSession(false)).thenReturn(null);
        lenient().when(http.getSession(true)).thenReturn(session);
    }

    @AfterEach
    void tearDown() {
        SecurityContextHolder.clearContext();
        TenantContext.clear();
    }

    // ============================== 本地哈希优先 ==============================

    @Test
    @DisplayName("本地哈希匹配：绝不问目录，登录照常成功")
    void localHashMatchNeverAsksDirectory() {
        givenLocalCredential(true);
        givenFullPrincipal();

        LoginResult result = login(PASSWORD);

        assertEquals(LoginResult.STATUS_SUCCESS, result.getStatus());
        verify(directoryPassword, never()).verify(anyLong(), any(), any(), any(), any());
    }

    // ============================== 目录校验通过 ==============================

    @Test
    @DisplayName("没有本地哈希 + 目录 bind 通过：建会话，审计记下口令由哪个后端校验")
    void directorySuccessEstablishesSessionAndRecordsBackend() {
        when(userDirectory.findPasswordCredential(TENANT, USER_ID)).thenReturn(Optional.empty());
        givenDirectorySuccess();
        givenFullPrincipal();

        LoginResult result = login(PASSWORD);

        assertEquals(LoginResult.STATUS_SUCCESS, result.getStatus());
        verify(sessionPort).register(argThat(request -> "PASSWORD".equals(request.getAuthMethod())
                && USER_ID.equals(request.getUserId())));
        verify(passwordService, never()).rehashPassword(anyLong(), any(), any());
        ArgumentCaptor<AuditEvent> captor = ArgumentCaptor.forClass(AuditEvent.class);
        verify(auditService).record(captor.capture());
        assertEquals(AuditResult.SUCCESS, captor.getValue().getResult());
        assertEquals("AD", captor.getValue().getDetail().get("passwordBackend"));
        assertEquals(AuditCategory.AUTHENTICATION, captor.getValue().getCategory());
    }

    @Test
    @DisplayName("存量旧哈希不匹配而目录通过：绝不把域口令重算进本地哈希列")
    void staleLocalHashIsNeverUpgradedWithDirectoryPassword() {
        givenLocalCredential(false);
        // 旧算法本来会触发透明重算：这正是必须显式跳过的那条路
        when(passwordHasher.needsUpgrade(STORED_HASH, "md5-user-salt", null)).thenReturn(true);
        givenDirectorySuccess();
        givenFullPrincipal();

        assertEquals(LoginResult.STATUS_SUCCESS, login(PASSWORD).getStatus());

        verify(passwordService, never()).rehashPassword(anyLong(), any(), any());
    }

    @Test
    @DisplayName("递给目录的是用户原样输入的口令，不做任何裁剪，空口令判定才落在连接器上")
    void rawPasswordIsForwardedUnchanged() {
        when(userDirectory.findPasswordCredential(TENANT, USER_ID)).thenReturn(Optional.empty());
        when(directoryPassword.verify(TENANT, USER_ID, USERNAME, EMAIL, "   ")).thenReturn(Optional.empty());

        assertThrows(BizException.class, () -> login("   "));

        verify(directoryPassword).verify(TENANT, USER_ID, USERNAME, EMAIL, "   ");
    }

    // ============================== 下游闸门一步不绕 ==============================

    @Test
    @DisplayName("目录通过后设备封禁仍然生效")
    void deviceBlockStillAppliesAfterDirectorySuccess() {
        when(userDirectory.findPasswordCredential(TENANT, USER_ID)).thenReturn(Optional.empty());
        givenDirectorySuccess();
        when(deviceService.observe(anyLong(), any(), any(), any(), any(), any()))
                .thenReturn(DeviceService.DeviceSnapshot.builder().trusted(false).blocked(true).build());

        BizException error = assertThrows(BizException.class, () -> login(PASSWORD));

        assertEquals(ErrorCode.FORBIDDEN, error.getErrorCode());
        verify(sessionPort, never()).register(any());
    }

    @Test
    @DisplayName("目录通过后 MFA 仍然照判：只发二段票据，不建会话")
    void mfaGateStillAppliesAfterDirectorySuccess() {
        when(userDirectory.findPasswordCredential(TENANT, USER_ID)).thenReturn(Optional.empty());
        givenDirectorySuccess();
        when(mfaPort.evaluate(any())).thenReturn(MfaPort.MfaRequirement.builder()
                .required(true)
                .availableFactors(List.of("TOTP"))
                .preferredFactor("TOTP")
                .reason("策略要求二次验证")
                .build());

        LoginResult result = login(PASSWORD);

        assertEquals(LoginResult.STATUS_MFA_REQUIRED, result.getStatus());
        verify(sessionPort, never()).register(any());
        verify(userDirectory, never()).loadFullPrincipal(anyLong(), any());
    }

    @Test
    @DisplayName("目录通过后不再过强制改密闸门：那些账号的口令由域管，本平台没有可改的东西")
    void directorySuccessSkipsThePasswordChangeGate() {
        // 同步建号一律置 must_change_password=1。不跳过就等于「用域口令登录」永远停在改密页，
        // 而真改出一个本地口令之后，它在下次登录会抢先匹配，域侧改密与禁用从此不再生效。
        user.setMustChangePassword(1);
        when(userDirectory.findPasswordCredential(TENANT, USER_ID)).thenReturn(Optional.empty());
        givenDirectorySuccess();
        givenFullPrincipal();

        LoginResult result = login(PASSWORD);

        assertEquals(LoginResult.STATUS_SUCCESS, result.getStatus());
        verify(sessionPort).register(any());
    }

    @Test
    @DisplayName("本地哈希通过时强制改密闸门仍：跳过只针对目录校验，不是把闸门整体关掉")
    void localHashSuccessStillHitsThePasswordChangeGate() {
        user.setMustChangePassword(1);
        givenLocalCredential(true);

        LoginResult result = login(PASSWORD);

        assertEquals(LoginResult.STATUS_MUST_CHANGE_PASSWORD, result.getStatus());
        verify(sessionPort, never()).register(any());
        verify(directoryPassword, never()).verify(anyLong(), any(), any(), any(), any());
    }

    // ============================== 失败仍走既有分支 ==============================

    @Test
    @DisplayName("目录 bind 未通过：落进既有失败计数 / 审计 / 事件，抛 BAD_CREDENTIALS")
    void directoryFailureFallsIntoExistingFailurePath() {
        when(userDirectory.findPasswordCredential(TENANT, USER_ID)).thenReturn(Optional.empty());
        when(directoryPassword.verify(TENANT, USER_ID, USERNAME, EMAIL, PASSWORD)).thenReturn(Optional.empty());

        BizException error = assertThrows(BizException.class, () -> login(PASSWORD));

        assertEquals(ErrorCode.BAD_CREDENTIALS, error.getErrorCode());
        verify(userService).recordLoginFailure(TENANT, USER_ID);
        ArgumentCaptor<AuditEvent> captor = ArgumentCaptor.forClass(AuditEvent.class);
        verify(auditService).record(captor.capture());
        assertEquals(AuditResult.FAILURE, captor.getValue().getResult());
        assertEquals("BAD_CREDENTIALS", captor.getValue().getErrorCode());
        ArgumentCaptor<IdentityEvent> eventCaptor = ArgumentCaptor.forClass(IdentityEvent.class);
        verify(eventPublisher).publish(eventCaptor.capture());
        assertEquals(IdentityEvents.LOGIN_FAILURE, eventCaptor.getValue().getEventType());
        verify(sessionPort, never()).register(any());
    }

    @Test
    @DisplayName("目录失败后锁定判定仍：失败计数把账号推进锁定态时抛 ACCOUNT_LOCKED")
    void directoryFailureStillTriggersLockout() {
        when(userDirectory.findPasswordCredential(TENANT, USER_ID)).thenReturn(Optional.empty());
        when(directoryPassword.verify(TENANT, USER_ID, USERNAME, EMAIL, PASSWORD)).thenReturn(Optional.empty());
        // 进登录时还没锁，recordLoginFailure 累加之后才锁：第一次 false 让流程走到口令判定，
        // 第二次 true 才是失败分支里那次锁定复查，否则 ACCOUNT_LOCKED 会来自前置的账号可用性闸门。
        when(userService.isLocked(user)).thenReturn(false, true);

        BizException error = assertThrows(BizException.class, () -> login(PASSWORD));

        assertEquals(ErrorCode.ACCOUNT_LOCKED, error.getErrorCode());
        verify(directoryPassword).verify(TENANT, USER_ID, USERNAME, EMAIL, PASSWORD);
        verify(userService).recordLoginFailure(TENANT, USER_ID);
    }

    @Test
    @DisplayName("目录抛异常：判认证失败而不是 500，也不是放行")
    void directoryExceptionIsBadCredentialsNotServerError() {
        when(userDirectory.findPasswordCredential(TENANT, USER_ID)).thenReturn(Optional.empty());
        when(directoryPassword.verify(TENANT, USER_ID, USERNAME, EMAIL, PASSWORD))
                .thenThrow(new IllegalStateException("目录不可用"));

        BizException error = assertThrows(BizException.class, () -> login(PASSWORD));

        assertEquals(ErrorCode.BAD_CREDENTIALS, error.getErrorCode());
        verify(userService).recordLoginFailure(TENANT, USER_ID);
        verify(sessionPort, never()).register(any());
    }

    @Test
    @DisplayName("端口缺席（能力未装配）：与开关关闭同义，行为与改动前一致")
    void absentPortKeepsLegacyBehaviour() {
        when(directoryProvider.getIfAvailable()).thenReturn(null);
        when(userDirectory.findPasswordCredential(TENANT, USER_ID)).thenReturn(Optional.empty());

        BizException error = assertThrows(BizException.class, () -> login(PASSWORD));

        assertEquals(ErrorCode.BAD_CREDENTIALS, error.getErrorCode());
        verify(userService).recordLoginFailure(TENANT, USER_ID);
    }

    @Test
    @DisplayName("本地哈希不匹配且目录未开启：仍是 BAD_CREDENTIALS，不建会话")
    void mismatchedLocalHashWithoutDirectoryStillFails() {
        givenLocalCredential(false);
        when(directoryPassword.verify(TENANT, USER_ID, USERNAME, EMAIL, PASSWORD)).thenReturn(Optional.empty());

        BizException error = assertThrows(BizException.class, () -> login(PASSWORD));

        assertEquals(ErrorCode.BAD_CREDENTIALS, error.getErrorCode());
        verify(passwordService, never()).rehashPassword(anyLong(), any(), any());
    }

    // ============================== 夹具 ==============================

    private LoginResult login(String password) {
        LoginRequest request = new LoginRequest();
        request.setLoginId(USERNAME);
        request.setPassword(password);
        return orchestrator.login(request, http, response);
    }

    private void givenLocalCredential(boolean matches) {
        when(userDirectory.findPasswordCredential(TENANT, USER_ID)).thenReturn(
                Optional.of(new UserDirectoryPort.PasswordCredential(STORED_HASH, "md5-user-salt", null)));
        when(passwordHasher.matches(PASSWORD, STORED_HASH, "md5-user-salt", null)).thenReturn(matches);
    }

    private void givenDirectorySuccess() {
        when(directoryPassword.verify(TENANT, USER_ID, USERNAME, EMAIL, PASSWORD))
                .thenReturn(Optional.of(new DirectoryPasswordPort.VerifiedSource(SOURCE_ID, "AD")));
    }

    /** completeLogin 的第一行；返回完整主体才走得到会话登记与成功审计。 */
    private void givenFullPrincipal() {
        when(userDirectory.loadFullPrincipal(TENANT, USER_ID)).thenReturn(principal());
    }

    private static UserPrincipal principal() {
        return UserPrincipal.builder()
                .id(USER_ID)
                .tenantId(TENANT)
                .username(USERNAME)
                .email(EMAIL)
                .status("ACTIVE")
                .principalType(UserPrincipal.TYPE_USER)
                .build();
    }

    @SuppressWarnings("unchecked")
    private static <T> ObjectProvider<T> providerOf(T value) {
        ObjectProvider<T> provider = mock(ObjectProvider.class);
        lenient().when(provider.getIfAvailable()).thenReturn(value);
        return provider;
    }

    @SuppressWarnings("unchecked")
    private static <T> ObjectProvider<T> absentProvider() {
        return mock(ObjectProvider.class);
    }
}