package com.nexusiam.auth;

import com.nexusiam.audit.AuditService;
import com.nexusiam.auth.dto.MagicLinkRequest;
import com.nexusiam.auth.support.AuthRateLimiter;
import com.nexusiam.captcha.CaptchaService;
import com.nexusiam.common.event.IdentityEventPublisher;
import com.nexusiam.common.tenant.TenantContext;
import com.nexusiam.common.tenant.TenantResolver;
import com.nexusiam.common.web.TenantPortalUrls;
import com.nexusiam.crypto.PasswordHasher;
import com.nexusiam.device.DeviceService;
import com.nexusiam.device.TrustedDeviceService;
import com.nexusiam.identity.principal.UserPrincipal;
import com.nexusiam.identity.service.OneTimeTokenService;
import com.nexusiam.identity.service.PasswordService;
import com.nexusiam.identity.service.UserService;
import com.nexusiam.identity.spi.UserDirectoryPort;
import com.nexusiam.notify.spi.NotificationPort;
import jakarta.servlet.http.HttpServletRequest;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.mockito.ArgumentCaptor;
import org.springframework.beans.factory.ObjectProvider;

import java.lang.reflect.Field;
import java.util.List;
import java.util.Map;
import java.util.Optional;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyLong;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.verifyNoInteractions;
import static org.mockito.Mockito.when;

/**
 * 魔法链接申请接口的反枚举契约（纯 Mockito，无 Spring 上下文/DB）。
 *
 * <p>{@code POST /api/v1/auth/magic-link} 是匿名接口，响应必须与账号是否存在、状态是否可用、
 * 是否绑定邮箱均无关。若只对「账号不存在」守住该约束，而账号存在但未绑邮箱时返回
 * {@code sent=false} 并附「该账号未绑定邮箱」，攻击者用用户名字典遍历即可按
 * {@code sent=false} 识别真实账号，反枚举设计失效。同文件的「忘记密码」分支是正确形态：
 * 把「没有可用投递目标」与「状态不是 ACTIVE」一起并入静默返回。本测试逐条断言该口径。</p>
 *
 * <p>断言只有一条：<b>账号不存在与账号存在但发不出链接，两种情况的响应必须逐字段相同</b>，
 * 并且都不签发令牌、不投递邮件。反之，正常账号必须照常取得链接，反枚举不得关闭功能本身。</p>
 */
class LoginOrchestratorMagicLinkEnumerationTest {

    private static final long TENANT = 1L;
    /** 邮件链接里的租户前缀就用它：{@code /t/acme/login/magic}。 */
    private static final String TENANT_CODE = "acme";
    private static final Long USER_ID = 42L;
    private static final String USERNAME = "synced.user";
    private static final String EMAIL = "synced.user@example.com";
    private static final String GHOST = "ghost@example.com";
    private static final String NO_EMAIL = "no-email";
    private static final String BLANK_EMAIL = "blank-email";
    private static final String SUSPENDED = "suspended.user";
    private static final String TOKEN = "magic-token-8f3c1d7a";
    /** 与 @Value 默认值一致；反射注入见 {@link #inject(Object, String, Object)}。 */
    private static final int TTL_SECONDS = 600;

    private UserDirectoryPort userDirectory;
    private OneTimeTokenService oneTimeTokenService;
    private NotificationPort notificationPort;
    private HttpServletRequest http;
    private LoginOrchestrator orchestrator;

    @BeforeEach
    @SuppressWarnings("unchecked")
    void setUp() {
        userDirectory = mock(UserDirectoryPort.class);
        oneTimeTokenService = mock(OneTimeTokenService.class);
        notificationPort = mock(NotificationPort.class);
        http = mock(HttpServletRequest.class);

        TenantResolver tenantResolver = mock(TenantResolver.class);
        when(tenantResolver.resolveById(TENANT)).thenReturn(Optional.of(
                new TenantResolver.TenantInfo(TENANT, TENANT_CODE, "Acme 客户", "ACTIVE", false)));

        orchestrator = new LoginOrchestrator(userDirectory, mock(UserService.class),
                mock(PasswordService.class), mock(PasswordHasher.class), mock(DeviceService.class),
                mock(PendingAuthStore.class), mock(AuditService.class), mock(IdentityEventPublisher.class),
                absentProvider(), absentProvider(), absentProvider(), providerOf(notificationPort),
                absentProvider(), oneTimeTokenService, mock(CaptchaService.class),
                mock(AuthRateLimiter.class),
                new TenantPortalUrls(Optional.of(tenantResolver), "https://idp.example.com/"),
                mock(TrustedDeviceService.class), absentProvider(), absentProvider());
        inject(orchestrator, "magicLinkTtlSeconds", TTL_SECONDS);

        TenantContext.set(TenantContext.Ctx.builder().tenantId(TENANT).build());
    }

    @AfterEach
    void tearDown() {
        TenantContext.clear();
    }

    @Test
    @DisplayName("账号不存在与账号存在但没绑邮箱：响应逐字段相同，令牌与邮件都不动")
    void missingAccountAndAccountWithoutEmailAreIndistinguishable() {
        when(userDirectory.findByLoginId(TENANT, GHOST)).thenReturn(Optional.empty());
        when(userDirectory.findByLoginId(TENANT, NO_EMAIL)).thenReturn(Optional.of(principal(null, "ACTIVE")));

        Map<String, Object> missing = orchestrator.requestMagicLink(request(GHOST), http);
        Map<String, Object> withoutEmail = orchestrator.requestMagicLink(request(NO_EMAIL), http);

        // 本测试的主张：把 sent=false + reason 那处漏改还原回去，这一行立刻变红
        assertEquals(missing, withoutEmail);
        assertEquals(Map.of("sent", true, "ttlSeconds", TTL_SECONDS), withoutEmail);
        assertFalse(withoutEmail.containsKey("reason"), "响应里不该出现任何解释性字段");
        assertNothingIssued();
    }

    @Test
    @DisplayName("邮箱是空白串时按没绑邮箱处理：既不投递，也不给出可区分的响应")
    void blankEmailIsTreatedAsNoEmail() {
        when(userDirectory.findByLoginId(TENANT, GHOST)).thenReturn(Optional.empty());
        when(userDirectory.findByLoginId(TENANT, BLANK_EMAIL)).thenReturn(Optional.of(principal("   ", "ACTIVE")));

        Map<String, Object> missing = orchestrator.requestMagicLink(request(GHOST), http);
        Map<String, Object> blank = orchestrator.requestMagicLink(request(BLANK_EMAIL), http);

        assertEquals(missing, blank);
        assertNothingIssued();
    }

    @Test
    @DisplayName("停用账号：不签发令牌也不投递（fail closed），但响应与账号不存在完全相同")
    void suspendedAccountIsRefusedSilently() {
        when(userDirectory.findByLoginId(TENANT, GHOST)).thenReturn(Optional.empty());
        when(userDirectory.findByLoginId(TENANT, SUSPENDED))
                .thenReturn(Optional.of(principal(EMAIL, "SUSPENDED")));

        Map<String, Object> missing = orchestrator.requestMagicLink(request(GHOST), http);
        Map<String, Object> suspended = orchestrator.requestMagicLink(request(SUSPENDED), http);

        // 状态不可用不得走 assertAccountUsable 抛 ACCOUNT_SUSPENDED，那同样是一次账号状态探测；
        // 接上它这条用例就会以异常的形式失败
        assertEquals(missing, suspended);
        assertNothingIssued();
    }

    @Test
    @DisplayName("正常账号照常签发并投递：反枚举不等于把功能一起关掉，且令牌不进响应体")
    void activeAccountWithEmailStillReceivesLink() {
        when(userDirectory.findByLoginId(TENANT, USERNAME))
                .thenReturn(Optional.of(principal(EMAIL, "ACTIVE")));
        when(oneTimeTokenService.issue(anyLong(), eq(OneTimeTokenService.TYPE_MAGIC_LINK), eq(USER_ID),
                eq(EMAIL), eq("EMAIL"), any(), eq(TTL_SECONDS), eq(1))).thenReturn(issued());

        Map<String, Object> result = orchestrator.requestMagicLink(request(USERNAME), http);

        assertEquals(Map.of("sent", true, "ttlSeconds", TTL_SECONDS), result);
        // 一次性登录凭据只允许出现在邮件正文里；响应体是任何人可见的，落进去就等于公开令牌
        assertFalse(result.containsValue(TOKEN));
        ArgumentCaptor<NotificationPort.SendRequest> captor =
                ArgumentCaptor.forClass(NotificationPort.SendRequest.class);
        verify(notificationPort).send(captor.capture());
        assertEquals(List.of(EMAIL), captor.getValue().getRecipients());
        assertEquals(USER_ID, captor.getValue().getRecipientUserId());
        /*
         * 链接必须带 /t/{租户编码}：裸链接会在默认租户里查这个用户名，
         * B 租户的用户点开得到「用户不存在」，而手输用户名却能登录。
         * 邮件链接必须自带租户归属。
         */
        assertEquals("https://idp.example.com/t/acme/login/magic?token=" + TOKEN,
                captor.getValue().getVariables().get("loginUrl"));
    }

    // ------------------------------------------------------------------ 断言与夹具

    /** 发不出链接的分支必须与"账号不存在"一样安静：不签发令牌，也不惊动通知端口。 */
    private void assertNothingIssued() {
        verify(oneTimeTokenService, never())
                .issue(anyLong(), any(), any(), any(), any(), any(), any(), any());
        verifyNoInteractions(notificationPort);
    }

    private static OneTimeTokenService.IssuedToken issued() {
        OneTimeTokenService.IssuedToken token = new OneTimeTokenService.IssuedToken();
        token.setToken(TOKEN);
        token.setTokenType(OneTimeTokenService.TYPE_MAGIC_LINK);
        token.setUserId(USER_ID);
        token.setTarget(EMAIL);
        return token;
    }

    private static MagicLinkRequest request(String loginId) {
        MagicLinkRequest request = new MagicLinkRequest();
        request.setLoginId(loginId);
        return request;
    }

    private static UserPrincipal principal(String email, String status) {
        return UserPrincipal.builder()
                .id(USER_ID)
                .tenantId(TENANT)
                .username(USERNAME)
                .displayName("同步用户")
                .email(email)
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

    /**
     * {@code @Value} 字段在纯 Mockito 测试里不会被注入：{@code baseUrl} 为 null 会使签发路径
     * 在拼链接时抛 NPE，用例即变成验证异常而不是验证响应，因此手工设置真实默认值。
     */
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
