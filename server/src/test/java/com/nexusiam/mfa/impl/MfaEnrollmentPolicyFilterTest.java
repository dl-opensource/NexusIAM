package com.nexusiam.mfa.impl;

import com.nexusiam.mfa.impl.factor.PushAuthService;
import com.nexusiam.mfa.impl.factor.RecoveryCodeService;
import com.nexusiam.mfa.impl.factor.TotpService;
import com.nexusiam.mfa.impl.factor.UserContactResolver;
import com.nexusiam.mfa.impl.factor.WebAuthnService;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.util.List;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.when;

/**
 * 因子名单必须按策略收窄（纯 Mockito，无 Spring 容器/DB）。
 *
 * <p>固定的是一条链路的口径：带策略的名单原样成为登录二段的可选因子
 * （{@code MfaPortImpl#evaluate} 的 availableFactors），{@code LoginOrchestrator#requireAllowedFactor}
 * 又以它为白名单复核客户端提交的因子——<b>名单内的因子即用户可通过二段的因子</b>。</p>
 *
 * <p>若 {@code MfaEnrollmentService#enrolledFactors} 在策略顺序之后追加「所有已注册因子」，
 * 策略只放行 TOTP 时名单仍会出现 EMAIL_OTP / SMS_OTP（这两者无需注册因子，
 * 有联系方式即可下发），策略的 {@code enabled_factors} 开关失去作用。</p>
 */
class MfaEnrollmentPolicyFilterTest {

    private static final long TENANT = 7L;
    private static final long USER = 42L;

    private MfaEnrollmentService service;

    @BeforeEach
    void setUp() {
        TotpService totpService = mock(TotpService.class);
        WebAuthnService webAuthnService = mock(WebAuthnService.class);
        RecoveryCodeService recoveryCodeService = mock(RecoveryCodeService.class);
        PushAuthService pushAuthService = mock(PushAuthService.class);
        UserContactResolver contactResolver = mock(UserContactResolver.class);

        // 该账号具备全部因子类型：认证器、Passkey、推送设备、邮箱、手机号、恢复码
        when(totpService.countVerified(TENANT, USER)).thenReturn(1);
        when(webAuthnService.countCredentials(TENANT, USER)).thenReturn(1);
        when(webAuthnService.countPasskeys(TENANT, USER)).thenReturn(0);
        when(pushAuthService.countDevices(TENANT, USER)).thenReturn(1);
        when(recoveryCodeService.hasRemaining(TENANT, USER)).thenReturn(true);
        when(recoveryCodeService.remaining(TENANT, USER)).thenReturn(2);
        when(contactResolver.hasEmail(TENANT, USER)).thenReturn(true);
        when(contactResolver.hasMobile(TENANT, USER)).thenReturn(true);

        service = new MfaEnrollmentService(totpService, webAuthnService, recoveryCodeService,
                pushAuthService, contactResolver, mock(MfaPolicyService.class));
    }

    @Test
    @DisplayName("策略只放行 TOTP：名单里就只有 TOTP，注册过的邮箱/短信/推送一律不许出现")
    void policyLimitsTheOfferedFactors() {
        List<String> factors = service.enrolledFactors(TENANT, USER, List.of("TOTP"));

        assertEquals(List.of("TOTP"), factors,
                "名单里有什么，用户就能用这个因子过二段。策略只放行 TOTP 却还把 EMAIL_OTP 报出去，"
                        + "等于 enabled_factors 这个开关只写在表单上");
    }

    @Test
    @DisplayName("策略放行 TOTP+邮箱：只列放行的，且顺序照策略的优先级")
    void policyOrderIsKept() {
        List<String> factors = service.enrolledFactors(TENANT, USER, List.of("EMAIL_OTP", "TOTP"));

        assertEquals(List.of("EMAIL_OTP", "TOTP"), factors,
                "enabled_factors 的顺序就是推荐优先级，名单不能自己重排");
    }

    @Test
    @DisplayName("策略放行的因子用户没注册过：不出现在名单里")
    void unregisteredFactorIsNotOffered() {
        UserContactResolver contactResolver = mock(UserContactResolver.class);
        when(contactResolver.hasEmail(TENANT, USER)).thenReturn(false);
        when(contactResolver.hasMobile(TENANT, USER)).thenReturn(false);
        TotpService totpService = mock(TotpService.class);
        when(totpService.countVerified(TENANT, USER)).thenReturn(1);
        MfaEnrollmentService only = new MfaEnrollmentService(totpService, mock(WebAuthnService.class),
                mock(RecoveryCodeService.class), mock(PushAuthService.class), contactResolver,
                mock(MfaPolicyService.class));

        List<String> factors = only.enrolledFactors(TENANT, USER, List.of("TOTP", "EMAIL_OTP", "SMS_OTP"));

        assertEquals(List.of("TOTP"), factors,
                "策略放行不等于用户有：邮箱/短信验证码不需要注册过因子，有联系方式就能发，"
                        + "但那也得是账号自己的联系方式");
    }

    @Test
    @DisplayName("策略只放行魔法链接：名单里只有魔法链接，邮箱验证码不跟着进来")
    void magicLinkOnlyPolicyDoesNotLeakEmailOtp() {
        List<String> factors = service.enrolledFactors(TENANT, USER, List.of("MAGIC_LINK"));

        assertEquals(List.of("MAGIC_LINK"), factors,
                "这两件事过去混在一起：魔法链接与邮箱验证码共用「有没有邮箱」这一个判据，"
                        + "策略只放行魔法链接时邮箱验证码不该跟着出现在二段名单里");
    }

    @Test
    @DisplayName("不带策略的那份：列全部注册态（含恢复码），供自助中心展示")
    void withoutPolicyEverythingRegisteredIsListed() {
        List<String> factors = service.enrolledFactors(TENANT, USER);

        assertTrue(factors.contains(MfaFactors.RECOVERY_CODE),
                "恢复码由 allow_recovery_code 单独管、根本不在因子白名单里，"
                        + "自助中心那份「已注册因子」清单必须带上它");
        assertTrue(factors.contains(MfaFactors.TOTP));
        assertTrue(factors.contains(MfaFactors.PUSH));
        assertTrue(factors.contains(MfaFactors.MAGIC_LINK));
    }

    @Test
    @DisplayName("hasAnyEnrolled 不看策略：用来把「没注册」和「注册了但策略不放行」分开说")
    void hasAnyEnrolledIgnoresThePolicy() {
        assertTrue(service.hasAnyEnrolled(TENANT, USER));
        assertFalse(service.hasAnyEnrolled(TENANT, 999L),
                "没注册的账号要说「尚未注册因子」，不能被说成「策略没放行」");
    }
}
