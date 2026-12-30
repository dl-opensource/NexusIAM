package com.nexusiam.auth;

import com.nexusiam.audit.AuditService;
import com.nexusiam.auth.dto.CurrentUserVO;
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
import jakarta.servlet.http.HttpServletRequest;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.ObjectProvider;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.core.context.SecurityContextHolder;

import java.util.List;
import java.util.Optional;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.mockito.ArgumentMatchers.anyLong;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

/**
 * {@code GET /api/v1/auth/me} 的字段来源（纯 Mockito，不起 Spring、不连库）。
 *
 * <p>{@code UserPrincipal} 是登录时缓存进会话的快照。个人设置里换头像、绑新邮箱后，
 * 控制台唯一重新拉取用户信息的路径是 {@code /me}；直接采用主体值会让刷新后仍显示旧值
 * （上传头像返回 200 但界面不更新）。因此头像、邮箱、手机号三项必须重读 {@code nxi_user}。</p>
 *
 * <p>反过来，权限、角色、组织、状态<b>必须</b>继续取主体：按设计需重新登录才生效，
 * 会话中途变更会让界面显示的权限与已下发令牌不一致。这条分界被「统一」掉则两边都错，
 * 所以两个方向都要覆盖。</p>
 *
 * <p>同一个端点还负着一个职责：回答「我现在是不是在以别的租户操作」。刷新页面之后横幅与
 * 请求头都只靠这一次响应重建，所以 {@code actingTenantId} 必须回传；而回传它的同时
 * {@code tenantId} 必须保持成归属租户 —— 两者一旦被合并，界面以为身份变了，
 * 实际是会话 Cookie 名跟着变、本人被自己踢下线。</p>
 */
class LoginOrchestratorCurrentUserOverlayTest {

    private static final Long TENANT = 7L;
    private static final Long USER_ID = 31L;
    private static final Long TARGET = 42L;

    private UserService userService;
    private HttpServletRequest http;
    private LoginOrchestrator orchestrator;

    @BeforeEach
    void setUp() {
        userService = mock(UserService.class);
        http = mock(HttpServletRequest.class);
        orchestrator = new LoginOrchestrator(mock(UserDirectoryPort.class), userService,
                mock(PasswordService.class), mock(PasswordHasher.class), mock(DeviceService.class),
                mock(PendingAuthStore.class), mock(AuditService.class), mock(IdentityEventPublisher.class),
                absentProvider(), absentProvider(), absentProvider(), absentProvider(),
                absentProvider(), mock(OneTimeTokenService.class), mock(CaptchaService.class),
                mock(AuthRateLimiter.class), new TenantPortalUrls(Optional.empty(), "http://localhost:8080"),
                mock(TrustedDeviceService.class), absentProvider(), absentProvider());
        when(http.getSession(false)).thenReturn(null);
    }

    @AfterEach
    void tearDown() {
        SecurityContextHolder.clearContext();
        TenantContext.clear();
    }

    @Test
    @DisplayName("头像、邮箱、手机号取自重读的用户行，不是会话里的登录快照")
    void selfServiceFieldsComeFromTheLiveRow() {
        signIn(principal("stale@example.com", "13800000000", "/api/v1/assets/raw/old.png"));
        when(userService.requireUser(TENANT, USER_ID)).thenReturn(fresh(
                "new@example.com", 1, "13900000000", 0, "+852", "/api/v1/assets/raw/new.png"));

        CurrentUserVO vo = orchestrator.currentUser(http);

        verify(userService).requireUser(TENANT, USER_ID);
        assertEquals("new@example.com", vo.getEmail());
        assertEquals("13900000000", vo.getMobile());
        assertEquals("+852", vo.getMobileCountryCode(), "区号不在 UserPrincipal 上，只有重读才拿得到");
        assertEquals("/api/v1/assets/raw/new.png", vo.getAvatar());
        assertEquals(Boolean.TRUE, vo.getEmailVerified());
        assertEquals(Boolean.FALSE, vo.getMobileVerified());
    }

    @Test
    @DisplayName("权限、角色、组织与状态仍然取主体：那些按设计要重新登录才生效")
    void authorizationFieldsStillComeFromThePrincipal() {
        UserPrincipal principal = principal("stale@example.com", "13800000000", "/api/v1/assets/raw/old.png");
        principal.setStatus("ACTIVE");
        principal.setRoleCodes(List.of("TENANT_ADMIN"));
        principal.setPermissionCodes(List.of("user:read"));
        principal.setOrgIds(List.of(9L));
        principal.setPlatformAdmin(Boolean.TRUE);
        signIn(principal);
        // 库里这一行已经被管理员改过：角色清空、状态改成 DISABLED
        UserEntity row = fresh("new@example.com", 1, "13900000000", 1, "+86", "/api/v1/assets/raw/new.png");
        row.setStatus("DISABLED");
        when(userService.requireUser(TENANT, USER_ID)).thenReturn(row);

        CurrentUserVO vo = orchestrator.currentUser(http);

        assertEquals("ACTIVE", vo.getStatus(),
                "会话中途把状态改成库里的值，界面就会与已经下发出去的令牌所说的身份对不上");
        assertEquals(List.of("TENANT_ADMIN"), vo.getRoleCodes());
        assertEquals(List.of("user:read"), vo.getPermissionCodes());
        assertEquals(List.of(9L), vo.getOrgIds());
        assertEquals(Boolean.TRUE, vo.getPlatformAdmin());
        assertEquals("new@example.com", vo.getEmail(), "自助维护的那几项仍以库为准");
    }

    @Test
    @DisplayName("读不到用户行时整体退回主体快照，且 verified 两列缺省而不是 false")
    void unreadableRowFallsBackToThePrincipalAndOmitsTheVerifiedFlags() {
        signIn(principal("stale@example.com", "13800000000", "/api/v1/assets/raw/old.png"));
        when(userService.requireUser(TENANT, USER_ID))
                .thenThrow(new BizException(ErrorCode.USER_NOT_FOUND, "用户不存在"));

        CurrentUserVO vo = orchestrator.currentUser(http);

        assertEquals("stale@example.com", vo.getEmail());
        assertEquals("13800000000", vo.getMobile());
        assertEquals("/api/v1/assets/raw/old.png", vo.getAvatar());
        assertNull(vo.getEmailVerified(),
                "缺省（NON_NULL 会把它从 JSON 里去掉）时界面显示「未知」；写成 false 会把一个已验证的地址断言为未验证");
        assertNull(vo.getMobileVerified());
        assertNull(vo.getMobileCountryCode());
    }

    @Test
    @DisplayName("读得到行时 verified=0 就是 false，与读不到行时的 null 是两回事")
    void zeroFlagReadsAsFalseNotNull() {
        signIn(principal("stale@example.com", "13800000000", null));
        when(userService.requireUser(TENANT, USER_ID))
                .thenReturn(fresh("new@example.com", 0, "13900000000", null, "+86", null));

        CurrentUserVO vo = orchestrator.currentUser(http);

        assertEquals(Boolean.FALSE, vo.getEmailVerified());
        assertEquals(Boolean.FALSE, vo.getMobileVerified(), "TINYINT 为 null 按未验证处理");
        assertNull(vo.getAvatar(), "库里没有头像就是没有，不该回落成主体的旧值");
    }

    @Test
    @DisplayName("主体上没有租户时返回快照而不是 NPE——这是控制台调用最频繁的一个端点")
    void missingTenantOnThePrincipalDoesNotBlowUp() {
        UserPrincipal principal = principal("stale@example.com", "13800000000", "/api/v1/assets/raw/old.png");
        principal.setTenantId(null);
        signIn(principal);

        CurrentUserVO vo = orchestrator.currentUser(http);

        assertEquals("stale@example.com", vo.getEmail());
        verify(userService, never()).requireUser(anyLong(), anyLong());
    }

    @Test
    @DisplayName("未切换：两个 acting 字段整体缺省，控制台据此不显示横幅")
    void actingFieldsAreAbsentWhenNotSwitching() {
        signIn(principal("stale@example.com", "13800000000", null));
        when(userService.requireUser(TENANT, USER_ID)).thenReturn(fresh(
                "new@example.com", 1, "13900000000", 1, "+86", null));

        CurrentUserVO vo = orchestrator.currentUser(http);

        assertNull(vo.getActingTenantId());
        assertNull(vo.getActingTenantCode());
        assertEquals(TENANT, vo.getTenantId());
    }

    @Test
    @DisplayName("切换中：回传目标租户，而 tenantId / tenantCode 仍是归属租户")
    void actingTenantIsReportedWithoutTouchingTheHomeTenant() {
        signIn(principal("stale@example.com", "13800000000", null));
        when(userService.requireUser(TENANT, USER_ID)).thenReturn(fresh(
                "new@example.com", 1, "13900000000", 1, "+86", null));
        TenantContext.set(TenantContext.Ctx.builder()
                .tenantId(TENANT)
                .tenantCode("acme")
                .actingTenantId(TARGET)
                .actingTenantCode("beta")
                .platformAdmin(true)
                .build());

        CurrentUserVO vo = orchestrator.currentUser(http);

        assertEquals(TARGET, vo.getActingTenantId(),
                "刷新后横幅只能靠它重建：不回传就是「刷新一下横幅消失、写操作仍然落在目标租户」");
        assertEquals("beta", vo.getActingTenantCode());
        assertEquals(TENANT, vo.getTenantId(),
                "归属租户是会话 Cookie 名与登出的依据，跟着切换走就是平台管理员把自己踢下线");
        assertEquals("acme", vo.getTenantCode());
    }

    // ============================== 桩与断言辅助 ==============================

    private void signIn(UserPrincipal principal) {
        SecurityContextHolder.getContext().setAuthentication(
                new UsernamePasswordAuthenticationToken(principal, null, List.of()));
    }

    /** 登录那一刻的快照：联系方式与头像都是旧值，且不带 verified 两列（主体上没有这两个字段）。 */
    private static UserPrincipal principal(String email, String mobile, String avatar) {
        return UserPrincipal.builder()
                .id(USER_ID)
                .tenantId(TENANT)
                .tenantCode("acme")
                .username("zhangsan")
                .displayName("张三")
                .email(email)
                .mobile(mobile)
                .avatar(avatar)
                .locale("zh-CN")
                .status("ACTIVE")
                .principalType(UserPrincipal.TYPE_USER)
                .build();
    }

    private static UserEntity fresh(String email, Integer emailVerified, String mobile,
                                    Integer mobileVerified, String countryCode, String avatar) {
        UserEntity user = new UserEntity();
        user.setId(USER_ID);
        user.setTenantId(TENANT);
        user.setUsername("zhangsan");
        user.setEmail(email);
        user.setEmailVerified(emailVerified);
        user.setMobile(mobile);
        user.setMobileVerified(mobileVerified);
        user.setMobileCountryCode(countryCode);
        user.setAvatar(avatar);
        user.setStatus("ACTIVE");
        return user;
    }

    @SuppressWarnings("unchecked")
    private static <T> ObjectProvider<T> absentProvider() {
        ObjectProvider<T> provider = mock(ObjectProvider.class);
        when(provider.getIfAvailable()).thenReturn(null);
        return provider;
    }
}
