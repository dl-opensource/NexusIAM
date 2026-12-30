package com.nexusiam.governance.service;

import com.nexusiam.authz.entity.PermissionEntity;
import com.nexusiam.authz.entity.RoleEntity;
import com.nexusiam.authz.service.PermissionService;
import com.nexusiam.authz.service.RoleService;
import com.nexusiam.authz.service.SubjectRoleService;
import com.nexusiam.authz.support.AppScopes;
import com.nexusiam.common.api.BizException;
import com.nexusiam.common.api.ErrorCode;
import com.nexusiam.common.tenant.TenantContext;
import com.nexusiam.governance.entity.TempPermissionEntity;
import com.nexusiam.governance.support.GovConstants;
import com.nexusiam.policy.mapper.PolicyMapper;
import com.nexusiam.policy.service.PolicyService;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.time.LocalDateTime;
import java.util.List;
import java.util.Optional;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyBoolean;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.ArgumentMatchers.isNull;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

/**
 * 时限授权的目标不得落在平台目录里，且这条判定与调用方身份无关（纯 Mockito，无 Spring 上下文/DB）。
 *
 * <p>落地重试跑在 {@code TenantContext.runAs(tenant, true, true)} 下，{@code SecurityUtils.isPlatformAdmin()}
 * 恒为真。任何「平台管理员放行」的豁免在这里都等于没有守卫：一张指向 PLATFORM_ADMIN 的工单会在重试
 * 那一轮把平台全部权限点发给租户主体。所以本类刻意在平台身份上下文里断言拒绝。</p>
 */
class GovActivationPlatformTargetTest {

    private static final Long TENANT = 7L;
    private static final Long PLATFORM = TenantContext.PLATFORM_TENANT_ID;
    private static final Long SUBJECT_ID = 9L;
    private static final Long PLATFORM_ROLE_ID = 1L;
    private static final Long TENANT_ROLE_ID = 41L;
    private static final Long PERMISSION_ID = 900L;
    private static final Long CARRIER_ROLE_ID = 42L;
    private static final Long TICKET_ID = 55L;
    private static final String OPERATOR = "system:scheduler";

    private SubjectRoleService subjectRoleService;
    private RoleService roleService;
    private PermissionService permissionService;
    private GovActivationService service;

    @BeforeEach
    void setUp() {
        subjectRoleService = mock(SubjectRoleService.class);
        roleService = mock(RoleService.class);
        permissionService = mock(PermissionService.class);
        service = new GovActivationService(subjectRoleService, roleService, permissionService,
                mock(PolicyService.class), mock(PolicyMapper.class));
        when(subjectRoleService.listEffective(any(), anyString(), any())).thenReturn(List.of());
        when(subjectRoleService.grant(any(), any(), any(), any(), any(), any(), any(), any(), any(), any(),
                any(), anyBoolean())).thenReturn(101L);
    }

    @AfterEach
    void tearDown() {
        TenantContext.clear();
    }

    @Test
    @DisplayName("平台身份上下文里落地指向 PLATFORM_ADMIN 的工单：仍拒绝，一行绑定都不写")
    void platformRoleTargetIsRejectedEvenUnderSchedulerIdentity() {
        when(roleService.requireGrantableRole(TENANT, PLATFORM_ROLE_ID))
                .thenReturn(role(PLATFORM_ROLE_ID, "PLATFORM_ADMIN", PLATFORM, 1));

        BizException exception = TenantContext.runAs(TENANT, true, true,
                () -> assertThrows(BizException.class, () -> service.activate(TENANT, roleTicket(PLATFORM_ROLE_ID), OPERATOR)));

        assertEquals(ErrorCode.OPERATION_NOT_ALLOWED, exception.getErrorCode());
        assertTrue(exception.getMessage().contains("PLATFORM_ADMIN"), exception.getMessage());
        verify(subjectRoleService, never()).grant(any(), any(), any(), any(), any(), any(), any(), any(), any(),
                any(), any(), anyBoolean());
    }

    @Test
    @DisplayName("平台身份上下文里落地指向平台权限点的工单：拒绝，连载体角色都不建")
    void platformPermissionTargetIsRejectedEvenUnderSchedulerIdentity() {
        when(permissionService.requireVisible(TENANT, PERMISSION_ID))
                .thenReturn(permission(PERMISSION_ID, "oidc-token:reveal", PLATFORM));

        BizException exception = TenantContext.runAs(TENANT, true, true,
                () -> assertThrows(BizException.class,
                        () -> service.activate(TENANT, permissionTicket(PERMISSION_ID), OPERATOR)));

        assertEquals(ErrorCode.OPERATION_NOT_ALLOWED, exception.getErrorCode());
        assertTrue(exception.getMessage().contains("oidc-token:reveal"), exception.getMessage());
        verify(roleService, never()).create(any(), any());
        verify(subjectRoleService, never()).grant(any(), any(), any(), any(), any(), any(), any(), any(), any(),
                any(), any(), anyBoolean());
    }

    @Test
    @DisplayName("租户自己那份内置角色副本照常落地：守卫只挡平台目录，不挡租户目录里的内置行")
    void tenantOwnedBuiltinRoleStillActivates() {
        when(roleService.requireGrantableRole(TENANT, TENANT_ROLE_ID))
                .thenReturn(role(TENANT_ROLE_ID, "TENANT_ADMIN", TENANT, 1));

        String ref = TenantContext.runAs(TENANT, true, true,
                () -> service.activate(TENANT, roleTicket(TENANT_ROLE_ID), OPERATOR));

        assertEquals("ROLE:TENANT_ADMIN", ref);
        verify(subjectRoleService).grant(eq(TENANT), eq("USER"), eq(SUBJECT_ID), eq(TENANT_ROLE_ID), isNull(),
                eq(GovConstants.SOURCE_APPROVAL), any(), any(), eq(TICKET_ID), anyString(), eq(OPERATOR), eq(false));
    }

    @Test
    @DisplayName("租户自己的权限点照常落地到载体角色上")
    void tenantOwnedPermissionStillActivates() {
        when(permissionService.requireVisible(TENANT, PERMISSION_ID))
                .thenReturn(permission(PERMISSION_ID, "user:read", TENANT));
        when(roleService.findByCode(TENANT, GovActivationService.carrierRoleCode(PERMISSION_ID)))
                .thenReturn(Optional.of(role(CARRIER_ROLE_ID, GovActivationService.carrierRoleCode(PERMISSION_ID),
                        TENANT, 0)));
        when(roleService.permissionIdsOf(TENANT, CARRIER_ROLE_ID)).thenReturn(List.of(PERMISSION_ID));

        String ref = service.activate(TENANT, permissionTicket(PERMISSION_ID), OPERATOR);

        assertEquals("ROLE:" + GovActivationService.carrierRoleCode(PERMISSION_ID) + "(权限点 user:read)", ref);
        verify(subjectRoleService).grant(eq(TENANT), eq("USER"), eq(SUBJECT_ID), eq(CARRIER_ROLE_ID), isNull(),
                eq(GovConstants.SOURCE_APPROVAL), any(), any(), eq(TICKET_ID), anyString(), eq(OPERATOR), eq(false));
    }

    @Test
    @DisplayName("历史工单识别：ROLE 型指向平台目录 → 需要收口而不是重试")
    void isPlatformTargetDetectsHistoricalRoleTicket() {
        when(roleService.rolesByIds(TENANT, List.of(PLATFORM_ROLE_ID)))
                .thenReturn(List.of(role(PLATFORM_ROLE_ID, "PLATFORM_ADMIN", PLATFORM, 1)));

        assertTrue(service.isPlatformTarget(TENANT, roleTicket(PLATFORM_ROLE_ID)));
    }

    @Test
    @DisplayName("历史工单识别：PERMISSION 型指向平台权限点 → 同样需要收口")
    void isPlatformTargetDetectsHistoricalPermissionTicket() {
        when(permissionService.findByIds(TENANT, List.of(PERMISSION_ID)))
                .thenReturn(List.of(permission(PERMISSION_ID, "oidc-token:reveal", PLATFORM)));

        assertTrue(service.isPlatformTarget(TENANT, permissionTicket(PERMISSION_ID)));
    }

    @Test
    @DisplayName("租户目录里的目标不算平台目标，正常重试落地")
    void isPlatformTargetIsFalseForTenantOwnedTarget() {
        when(roleService.rolesByIds(TENANT, List.of(TENANT_ROLE_ID)))
                .thenReturn(List.of(role(TENANT_ROLE_ID, "TENANT_ADMIN", TENANT, 1)));

        assertFalse(service.isPlatformTarget(TENANT, roleTicket(TENANT_ROLE_ID)));
    }

    @Test
    @DisplayName("目标已被删除时不算平台目标，交给落地路径按「不存在」处理")
    void isPlatformTargetIsFalseWhenTargetNoLongerExists() {
        when(roleService.rolesByIds(TENANT, List.of(PLATFORM_ROLE_ID))).thenReturn(List.of());

        assertFalse(service.isPlatformTarget(TENANT, roleTicket(PLATFORM_ROLE_ID)));
    }

    // ============================== 桩辅助 ==============================

    private static TempPermissionEntity roleTicket(Long roleId) {
        return ticket(GovConstants.GRANT_ROLE, roleId, null);
    }

    private static TempPermissionEntity permissionTicket(Long permissionId) {
        return ticket(GovConstants.GRANT_PERMISSION, null, permissionId);
    }

    private static TempPermissionEntity ticket(String grantType, Long roleId, Long permissionId) {
        return TempPermissionEntity.builder()
                .id(TICKET_ID)
                .tenantId(TENANT)
                .ticketNo("TP20260101000000abcd1234")
                .subjectType("USER")
                .subjectId(SUBJECT_ID)
                .grantType(grantType)
                .roleId(roleId)
                .permissionId(permissionId)
                .reason("季度审计需要只读生产库")
                .durationMinutes(120)
                .effectiveAt(LocalDateTime.now())
                .expireAt(LocalDateTime.now().plusHours(2))
                .status(GovConstants.TEMP_APPROVED)
                .build();
    }

    private static RoleEntity role(Long id, String code, Long ownerTenantId, int systemBuiltin) {
        return RoleEntity.builder()
                .id(id)
                .tenantId(ownerTenantId)
                .code(code)
                .name(code)
                .appId(AppScopes.PLATFORM_APP_ID)
                .systemBuiltin(systemBuiltin)
                .status(RoleService.STATUS_ACTIVE)
                .build();
    }

    private static PermissionEntity permission(Long id, String code, Long ownerTenantId) {
        return PermissionEntity.builder()
                .id(id)
                .tenantId(ownerTenantId)
                .code(code)
                .name(code)
                .appId(AppScopes.PLATFORM_APP_ID)
                .riskLevel("HIGH")
                .status(PermissionService.STATUS_ACTIVE)
                .build();
    }
}