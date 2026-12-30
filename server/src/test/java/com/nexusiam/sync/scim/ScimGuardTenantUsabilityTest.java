package com.nexusiam.sync.scim;

import com.nexusiam.common.api.BizException;
import com.nexusiam.common.api.ErrorCode;
import com.nexusiam.common.tenant.TenantContext;
import com.nexusiam.common.tenant.TenantResolver;
import com.nexusiam.common.tenant.TenantResolver.TenantInfo;
import com.nexusiam.identity.principal.UserPrincipal;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.core.context.SecurityContextHolder;

import java.time.LocalDateTime;
import java.util.Optional;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.verifyNoInteractions;
import static org.mockito.Mockito.when;

/**
 * SCIM 的租户可用性闸门。
 *
 * <p>机器凭据链若只看凭据自身与属主是否启用、不看租户，则 {@code /scim/v2/**} 不在
 * {@code TenantResolveFilter.isInternalPath} 里，而机器调用方用的是平台域名、也不带
 * {@code X-Tenant-Code}，过滤器解出来的是默认租户，于是「租户已停用 / 已到期」这一判定
 * 对 SCIM 链路不成立——被停用或被判定到期的租户仍然能用自己的 SCIM Key
 * 增删改该租户的账号与组。这里固定三种拒绝与一种放行。</p>
 *
 * <p>只测 {@code requireTenantId()}：它是 {@code ScimRestController} 全部 20 个端点
 * （含 {@code Bulk}）唯一的租户入口，判定收在这里，就不需要每个端点各写一遍。</p>
 */
class ScimGuardTenantUsabilityTest {

    private static final long TENANT_ID = 7L;

    private TenantResolver tenantResolver;
    private ScimGuard guard;

    @BeforeEach
    void setUp() {
        tenantResolver = mock(TenantResolver.class);
        guard = new ScimGuard(tenantResolver, Optional.empty());
        authenticate(TENANT_ID);
    }

    @AfterEach
    void tearDown() {
        SecurityContextHolder.clearContext();
    }

    @Test
    @DisplayName("已到期：403，并且文案指向续期")
    void expiredTenantIsRefused() {
        when(tenantResolver.resolveById(TENANT_ID)).thenReturn(Optional.of(
                new TenantInfo(TENANT_ID, "acme", "Acme", "ACTIVE", false, LocalDateTime.now().minusDays(1))));

        ScimException ex = assertThrows(ScimException.class, () -> guard.requireTenantId());

        assertEquals(403, ex.getStatus());
        assertTrue(ex.getMessage().contains("expired"));
    }

    @Test
    @DisplayName("已停用：403")
    void suspendedTenantIsRefused() {
        when(tenantResolver.resolveById(TENANT_ID)).thenReturn(Optional.of(
                new TenantInfo(TENANT_ID, "acme", "Acme", "SUSPENDED", false, null)));

        ScimException ex = assertThrows(ScimException.class, () -> guard.requireTenantId());

        assertEquals(403, ex.getStatus());
        assertTrue(ex.getMessage().contains("not available"));
    }

    @Test
    @DisplayName("到期与停用同时成立时报到期：续期就能开，与解除封禁属不同处置")
    void expiryWinsOverSuspension() {
        when(tenantResolver.resolveById(TENANT_ID)).thenReturn(Optional.of(
                new TenantInfo(TENANT_ID, "acme", "Acme", "SUSPENDED", false, LocalDateTime.now().minusHours(1))));

        ScimException ex = assertThrows(ScimException.class, () -> guard.requireTenantId());

        assertTrue(ex.getMessage().contains("expired"), "不能让运维对着「not available」去找解封流程");
    }

    @Test
    @DisplayName("租户行已经不存在（被删掉了）：拒绝，而不是让凭据继续写一片没有主人的目录")
    void missingTenantRowIsRefused() {
        when(tenantResolver.resolveById(TENANT_ID)).thenReturn(Optional.empty());

        ScimException ex = assertThrows(ScimException.class, () -> guard.requireTenantId());

        assertEquals(403, ex.getStatus());
    }

    @Test
    @DisplayName("ACTIVE 且未到期：放行，并且不限期的租户也放行")
    void activeTenantPasses() {
        when(tenantResolver.resolveById(TENANT_ID)).thenReturn(Optional.of(
                new TenantInfo(TENANT_ID, "acme", "Acme", "ACTIVE", false, LocalDateTime.now().plusDays(30))));
        assertEquals(TENANT_ID, guard.requireTenantId());

        when(tenantResolver.resolveById(TENANT_ID)).thenReturn(Optional.of(
                new TenantInfo(TENANT_ID, "acme", "Acme", "ACTIVE", false, null)));
        assertEquals(TENANT_ID, guard.requireTenantId());
    }

    @Test
    @DisplayName("凭据绑在平台租户上仍然先拒，并且一次解析器都不碰")
    void platformScopedCredentialIsRefusedWithoutLookup() {
        authenticate(TenantContext.PLATFORM_TENANT_ID);

        ScimException ex = assertThrows(ScimException.class, () -> guard.requireTenantId());

        assertEquals(403, ex.getStatus());
        verifyNoInteractions(tenantResolver);
    }

    /**
     * 租户级的准入拒绝都要翻译成 403，包括身份层里抛上来的 {@code TENANT_EXPIRED}。
     *
     * <p>掉进 {@code ScimGuard.translate} 的 {@code default} 会回 400：对预配客户端来说
     * 400 是「报文写错了」，它会拿着同一份载荷一直重试，而真实原因是该租户过了有效期。</p>
     */
    @Test
    @DisplayName("身份层抛上来的租户到期与租户无权都是 403，不是 400")
    void tenantLevelBizErrorsTranslateToForbidden() {
        assertEquals(403, ScimGuard.translate(new BizException(ErrorCode.TENANT_EXPIRED, "租户已到期")).getStatus());
        assertEquals(403, ScimGuard.translate(new BizException(ErrorCode.TENANT_FORBIDDEN, "无权")).getStatus());
    }

    private static void authenticate(long tenantId) {
        UserPrincipal principal = UserPrincipal.builder()
                .id(9L)
                .tenantId(tenantId)
                .tenantCode("acme")
                .username("scim-sync")
                .status("ACTIVE")
                .build();
        SecurityContextHolder.getContext().setAuthentication(
                UsernamePasswordAuthenticationToken.authenticated(principal, null, principal.getAuthorities()));
    }
}
