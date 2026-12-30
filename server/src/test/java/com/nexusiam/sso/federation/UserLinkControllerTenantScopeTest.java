package com.nexusiam.sso.federation;

import com.nexusiam.common.tenant.TenantContext;
import com.nexusiam.identity.principal.UserPrincipal;
import com.nexusiam.sso.federation.controller.UserLinkController;
import com.nexusiam.sso.federation.service.UserLinkService;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.core.context.SecurityContextHolder;

import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;

/**
 * 「我的账号关联」的租户口径。
 *
 * <p>账号关联的键是 {@code (tenantId, userId)}，而 userId 恒为登录本人。租户一旦跟着平台管理员的
 * 切换走，就会出现「租户 B 的 id + 租户 A 的用户」这种组合：列表恒为空，解绑则永远 404。</p>
 */
class UserLinkControllerTenantScopeTest {

    private static final long HOME = 7L;
    private static final long TARGET = 42L;
    private static final long OPERATOR = 9L;
    private static final long LINK_ID = 600L;

    private final UserLinkService userLinkService = mock(UserLinkService.class);
    private final UserLinkController controller = new UserLinkController(userLinkService);

    @AfterEach
    void tearDown() {
        TenantContext.clear();
        SecurityContextHolder.clearContext();
    }

    @Test
    @DisplayName("切换租户期间：「我的账号关联」按归属租户取，不跟着切换走")
    void mineStaysOnHomeTenant() {
        actingAsPlatformAdmin();

        controller.mine();

        verify(userLinkService).listMine(HOME, OPERATOR);
        verify(userLinkService, never()).listMine(TARGET, OPERATOR);
    }

    @Test
    @DisplayName("切换租户期间：解绑自己的关联同样按归属租户定位，跨租户 id 仍是不存在")
    void unlinkMineStaysOnHomeTenant() {
        actingAsPlatformAdmin();

        controller.unlinkMine(LINK_ID);

        verify(userLinkService).unlinkMine(HOME, OPERATOR, LINK_ID);
        verify(userLinkService, never()).unlinkMine(TARGET, OPERATOR, LINK_ID);
    }

    private void actingAsPlatformAdmin() {
        UserPrincipal principal = UserPrincipal.builder()
                .id(OPERATOR)
                .tenantId(HOME)
                .tenantCode("default")
                .username("root")
                .status("ACTIVE")
                .principalType(UserPrincipal.TYPE_USER)
                .platformAdmin(true)
                .tenantAdmin(true)
                .build();
        SecurityContextHolder.getContext().setAuthentication(
                UsernamePasswordAuthenticationToken.authenticated(principal, null, principal.getAuthorities()));
        TenantContext.set(TenantContext.Ctx.builder()
                .tenantId(HOME)
                .actingTenantId(TARGET)
                .actingTenantCode("acme")
                .userId(OPERATOR)
                .build());
    }
}
