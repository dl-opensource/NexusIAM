package com.nexusiam.sso.federation.service;

import com.nexusiam.audit.AuditService;
import com.nexusiam.auth.LoginOrchestrator;
import com.nexusiam.authz.spi.AuthorizationQueryPort;
import com.nexusiam.common.event.IdentityEventPublisher;
import com.nexusiam.common.tenant.TenantResolver;
import com.nexusiam.device.DeviceService;
import com.nexusiam.identity.principal.UserPrincipal;
import com.nexusiam.identity.service.OrgService;
import com.nexusiam.identity.service.PasswordService;
import com.nexusiam.identity.service.UserService;
import com.nexusiam.identity.spi.UserDirectoryPort;
import com.nexusiam.sso.federation.provider.ProviderRegistry;
import com.nexusiam.sso.federation.provider.ProviderUserInfo;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.util.LinkedHashMap;
import java.util.Map;
import java.util.Optional;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.ArgumentMatchers.anyLong;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

/**
 * 上游身份合并到本地账号的两条新判定（纯 Mockito，无 Spring / 无 DB）。
 *
 * <p><b>手机号匹配的信任边界</b>：只认上游自己断言的 {@code phone_number_verified}。
 * 没有断言就一次库都不查 —— 不是「查了再拒」，因为查本身会把「这个手机号有没有账号」
 * 变成一次可观测的时序差异。这与邮箱侧对 {@code emailVerified} 的口径完全一致。</p>
 *
 * <p><b>联系方式归属预检</b>：邮箱与手机号都要查。只查邮箱的话，一个「邮箱是新的、
 * 手机号是别人的」的上游身份仍然会在自动建号那一步撞出一句「手机号已被占用」，
 * 用户仍没有出路 —— 而口令认领这条路本来就存在，只是过去没被接上。</p>
 */
class FederationLoginServiceContactMergeTest {

    private static final long TENANT = 7L;
    private static final long USER_ID = 42L;
    private static final String MOBILE = "13800138000";

    private UserDirectoryPort userDirectory;
    private FederationLoginService service;

    @BeforeEach
    void setUp() {
        userDirectory = mock(UserDirectoryPort.class);
        service = new FederationLoginService(mock(UpstreamIdpService.class), mock(UserLinkService.class),
                mock(FederationStateService.class), mock(FederationRedirectGuard.class),
                mock(ProviderRegistry.class), mock(TenantResolver.class), userDirectory,
                mock(UserService.class), mock(OrgService.class), mock(PasswordService.class),
                mock(DeviceService.class), mock(LoginOrchestrator.class),
                mock(AuthorizationQueryPort.class), mock(AuditService.class),
                mock(IdentityEventPublisher.class), mock(FederationAnonymousRateLimiter.class));
    }

    // ============================== 手机号匹配 ==============================

    @Test
    @DisplayName("上游断言 phone_number_verified=true：按归一化后的手机号查到本地账号")
    void anAssertedVerifiedPhoneMatchesTheLocalAccount() {
        when(userDirectory.findByMobile(TENANT, MOBILE)).thenReturn(Optional.of(principal()));

        Long userId = service.matchByVerifiedMobile(TENANT, info(MOBILE, true));

        assertEquals(USER_ID, userId);
        verify(userDirectory).findByMobile(TENANT, MOBILE);
    }

    @Test
    @DisplayName("没有验证断言时一次库都不查：未验证手机号做自动关联就是账号接管路径")
    void anUnassertedPhoneIsNeverLookedUp() {
        assertNull(service.matchByVerifiedMobile(TENANT, info(MOBILE, null)));
        assertNull(service.matchByVerifiedMobile(TENANT, info(MOBILE, false)));
        assertNull(service.matchByVerifiedMobile(TENANT, info(MOBILE, "false")));
        // 只接受明确的真：1 / "1" / "yes" 都不是 OIDC 定义的值，认它们等于自己放宽信任判据
        assertNull(service.matchByVerifiedMobile(TENANT, info(MOBILE, 1)));
        assertNull(service.matchByVerifiedMobile(TENANT, info(MOBILE, "1")));
        assertNull(service.matchByVerifiedMobile(TENANT, info(MOBILE, "yes")));

        verify(userDirectory, never()).findByMobile(anyLong(), anyString());
    }

    @Test
    @DisplayName("字符串 \"true\"（不分大小写、带空白）也认：JSON 里这个声明常被写成字符串")
    void aStringTrueIsAccepted() {
        when(userDirectory.findByMobile(TENANT, MOBILE)).thenReturn(Optional.of(principal()));

        assertEquals(USER_ID, service.matchByVerifiedMobile(TENANT, info(MOBILE, "true")));
        assertEquals(USER_ID, service.matchByVerifiedMobile(TENANT, info(MOBILE, " TRUE ")));
    }

    @Test
    @DisplayName("分隔符被移除后再比：+86 (138) 0013-8000 与 13800138000 不是同一个串，但要先归一")
    void separatorsAreStrippedBeforeLookup() {
        when(userDirectory.findByMobile(TENANT, "13800138000")).thenReturn(Optional.of(principal()));

        assertEquals(USER_ID, service.matchByVerifiedMobile(TENANT, info("(138) 0013-8000", true)));
        verify(userDirectory).findByMobile(TENANT, "13800138000");
    }

    @Test
    @DisplayName("带国家码的 E.164 原样查：查不到就是漏配，绝不猜着去掉国家码")
    void aCountryCodeIsNotGuessedAway() {
        when(userDirectory.findByMobile(TENANT, "+8613800138000")).thenReturn(Optional.empty());

        assertNull(service.matchByVerifiedMobile(TENANT, info("+8613800138000", true)));
        // 去掉 +86 再查一次就会把「另一个国家、恰好尾号相同」的账号连起来，方向是误配
        verify(userDirectory, never()).findByMobile(TENANT, MOBILE);
    }

    @Test
    @DisplayName("畸形手机号与空手机号都不查库：归一化失败即放弃，不把脏值投进查询")
    void aMalformedPhoneIsNotLookedUp() {
        assertNull(service.matchByVerifiedMobile(TENANT, info("not-a-phone", true)));
        assertNull(service.matchByVerifiedMobile(TENANT, info("123", true)));
        assertNull(service.matchByVerifiedMobile(TENANT, info("   ", true)));
        assertNull(service.matchByVerifiedMobile(TENANT, info(null, true)));

        verify(userDirectory, never()).findByMobile(anyLong(), anyString());
    }

    @Test
    @DisplayName("rawClaims 整个缺失时不匹配：适配器没给返回体就没有任何验证证据")
    void missingRawClaimsMeansNoEvidence() {
        ProviderUserInfo info = ProviderUserInfo.builder()
                .externalId("ext-1")
                .phone(MOBILE)
                .rawClaims(null)
                .build();

        assertNull(service.matchByVerifiedMobile(TENANT, info));
        verify(userDirectory, never()).findByMobile(anyLong(), anyString());
    }

    // ============================== 联系方式归属预检 ==============================

    @Test
    @DisplayName("邮箱已属于本地账号：判为真，于是改走口令认领而不是抛「请联系管理员」")
    void anOwnedEmailIsDetected() {
        when(userDirectory.findByEmail(TENANT, "alice@corp.com")).thenReturn(Optional.of(principal()));

        assertTrue(service.contactOwnedByAnotherAccount(TENANT,
                ProviderUserInfo.builder().externalId("ext-1").email("alice@corp.com").build()));
    }

    @Test
    @DisplayName("邮箱是新的但手机号已属于他人：同样判为真，只查邮箱会在建号那步冲突")
    void anOwnedMobileIsDetectedEvenWhenTheEmailIsNew() {
        when(userDirectory.findByEmail(TENANT, "new@corp.com")).thenReturn(Optional.empty());
        when(userDirectory.findByMobile(TENANT, MOBILE)).thenReturn(Optional.of(principal()));

        assertTrue(service.contactOwnedByAnotherAccount(TENANT,
                ProviderUserInfo.builder().externalId("ext-1").email("new@corp.com").phone(MOBILE).build()));
    }

    @Test
    @DisplayName("两样都没被占用：判为假，自动建号照常进行")
    void freeContactsAllowProvisioning() {
        when(userDirectory.findByEmail(anyLong(), anyString())).thenReturn(Optional.empty());
        when(userDirectory.findByMobile(anyLong(), anyString())).thenReturn(Optional.empty());

        assertFalse(service.contactOwnedByAnotherAccount(TENANT,
                ProviderUserInfo.builder().externalId("ext-1").email("new@corp.com").phone(MOBILE).build()));
    }

    @Test
    @DisplayName("预检不看验证断言：它问的是「有没有人占着」，不是「能不能信」")
    void theOwnershipCheckIgnoresVerification() {
        when(userDirectory.findByMobile(TENANT, MOBILE)).thenReturn(Optional.of(principal()));

        // 未验证的手机号仍要判为真：正因为不可信才不能自动关联，也正因为被占用才不能建号
        assertTrue(service.contactOwnedByAnotherAccount(TENANT, info(MOBILE, false)));
    }

    @Test
    @DisplayName("两样都为空时一次库都不查：没有联系方式就不可能冲突")
    void blankContactsSkipBothLookups() {
        assertFalse(service.contactOwnedByAnotherAccount(TENANT,
                ProviderUserInfo.builder().externalId("ext-1").build()));

        verify(userDirectory, never()).findByEmail(anyLong(), anyString());
        verify(userDirectory, never()).findByMobile(anyLong(), anyString());
    }

    // ============================== 夹具 ==============================

    private static ProviderUserInfo info(String phone, Object verified) {
        Map<String, Object> claims = new LinkedHashMap<>();
        if (verified != null) {
            claims.put("phone_number_verified", verified);
        }
        return ProviderUserInfo.builder()
                .externalId("ext-1")
                .phone(phone)
                .rawClaims(claims)
                .build();
    }

    private static UserPrincipal principal() {
        UserPrincipal principal = new UserPrincipal();
        principal.setId(USER_ID);
        principal.setTenantId(TENANT);
        principal.setUsername("alice");
        return principal;
    }
}