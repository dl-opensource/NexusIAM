package com.nexusiam.governance.service;

import com.baomidou.mybatisplus.core.MybatisConfiguration;
import com.baomidou.mybatisplus.core.metadata.TableInfoHelper;
import com.nexusiam.authz.entity.PermissionEntity;
import com.nexusiam.authz.entity.RoleEntity;
import com.nexusiam.authz.service.PermissionService;
import com.nexusiam.authz.service.RoleService;
import com.nexusiam.authz.service.SubjectRoleService;
import com.nexusiam.authz.support.AppScopes;
import com.nexusiam.common.api.BizException;
import com.nexusiam.common.api.ErrorCode;
import com.nexusiam.common.event.IdentityEventPublisher;
import com.nexusiam.common.tenant.TenantContext;
import com.nexusiam.governance.dto.TempPermissionRequest;
import com.nexusiam.governance.entity.GovApprovalTaskEntity;
import com.nexusiam.governance.entity.TempPermissionEntity;
import com.nexusiam.governance.mapper.GovApprovalFlowMapper;
import com.nexusiam.governance.mapper.TempPermissionMapper;
import com.nexusiam.governance.support.GovAudit;
import com.nexusiam.governance.support.GovConstants;
import com.nexusiam.identity.principal.UserPrincipal;
import com.nexusiam.policy.mapper.PolicyMapper;
import com.nexusiam.policy.service.PolicyService;
import org.apache.ibatis.builder.MapperBuilderAssistant;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.mockito.ArgumentCaptor;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.core.context.SecurityContextHolder;

import java.time.LocalDateTime;
import java.util.List;
import java.util.Optional;
import java.util.concurrent.atomic.AtomicReference;

import static org.junit.jupiter.api.Assertions.assertEquals;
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
 * 指向平台目录的 JIT 工单：受理期拒绝，历史遗留的 APPROVED 工单收口成终结态而不是重试落地
 * （纯 Mockito，无 Spring 上下文/DB）。
 *
 * <p>{@link GovActivationService} 在这里是<b>真实对象</b>，不是桩：缺陷链正是「受理期只查存在性与
 * ACTIVE → 落地时平台守卫对租户管理员抛错 → JitApprovalHandler 吞成 markActivationFailed（状态仍是
 * APPROVED）→ 调度重试跑在 runAs(tenant, true, true) 下，isPlatformAdmin 恒真 → 守卫放行」。
 * 用桩替换落地服务就测不到这条链，所以本类把两层接起来，并刻意在平台身份上下文里断言。</p>
 */
class TempPermissionPlatformTargetTest {

    private static final Long TENANT = 7L;
    private static final Long PLATFORM = TenantContext.PLATFORM_TENANT_ID;
    private static final Long ACTOR = 9L;
    private static final Long PLATFORM_ROLE_ID = 1L;
    private static final Long TENANT_ROLE_ID = 41L;
    private static final Long PERMISSION_ID = 900L;
    private static final Long TICKET_ID = 55L;
    private static final Long FLOW_ID = 66L;
    private static final String OPERATOR = "alice";
    private static final String REASON = "季度审计需要只读生产库";

    private TempPermissionMapper mapper;
    private ApprovalTaskService approvalTaskService;
    private SubjectRoleService subjectRoleService;
    private RoleService roleService;
    private PermissionService permissionService;
    private TempPermissionService service;

    /** {@code mapper.insert} 收到的工单；{@code selectOne} 回读它，模拟真实的主键回填与归属查询。 */
    private final AtomicReference<TempPermissionEntity> inserted = new AtomicReference<>();

    /** Lambda 条件构造器即时解析列名，脱离 Spring/MyBatis 时需手工初始化表元数据缓存。 */
    @BeforeAll
    static void initMybatisPlusTableInfo() {
        TableInfoHelper.initTableInfo(new MapperBuilderAssistant(new MybatisConfiguration(), ""),
                TempPermissionEntity.class);
    }

    @BeforeEach
    void setUp() {
        mapper = mock(TempPermissionMapper.class);
        approvalTaskService = mock(ApprovalTaskService.class);
        subjectRoleService = mock(SubjectRoleService.class);
        roleService = mock(RoleService.class);
        permissionService = mock(PermissionService.class);
        GovDirectory directory = mock(GovDirectory.class);
        GovActivationService activationService = new GovActivationService(subjectRoleService, roleService,
                permissionService, mock(PolicyService.class), mock(PolicyMapper.class));
        service = new TempPermissionService(mapper, mock(GovApprovalFlowMapper.class), approvalTaskService,
                activationService, directory, mock(GovNotifier.class), mock(GovAudit.class),
                roleService, permissionService, mock(IdentityEventPublisher.class));

        when(mapper.insert(any(TempPermissionEntity.class))).thenAnswer(invocation -> {
            TempPermissionEntity ticket = invocation.getArgument(0);
            ticket.setId(TICKET_ID);
            inserted.set(ticket);
            return 1;
        });
        when(mapper.selectOne(any())).thenAnswer(invocation -> inserted.get());
        when(directory.userExists(TENANT, ACTOR)).thenReturn(true);
        when(subjectRoleService.listEffective(any(), anyString(), any())).thenReturn(List.of());
        when(subjectRoleService.checkSeparationOfDuty(any(), anyString(), any(), any())).thenReturn(List.of());
        when(subjectRoleService.grant(any(), any(), any(), any(), any(), any(), any(), any(), any(), any(),
                any(), anyBoolean())).thenReturn(101L);
        authenticate(false);
    }

    @AfterEach
    void tearDown() {
        SecurityContextHolder.clearContext();
        TenantContext.clear();
    }

    // ============================== 受理期 ==============================

    @Test
    @DisplayName("申请 PLATFORM_ADMIN 作为时限授权目标：受理期就拒绝，工单不落库、审批不发起")
    void applyRejectsPlatformRoleTarget() {
        when(roleService.requireGrantableRole(TENANT, PLATFORM_ROLE_ID)).thenReturn(platformRole());

        BizException exception = assertThrows(BizException.class,
                () -> service.apply(TENANT, roleRequest(PLATFORM_ROLE_ID), OPERATOR));

        assertEquals(ErrorCode.OPERATION_NOT_ALLOWED, exception.getErrorCode());
        assertTrue(exception.getMessage().contains("PLATFORM_ADMIN"), exception.getMessage());
        verify(mapper, never()).insert(any(TempPermissionEntity.class));
        verify(approvalTaskService, never()).start(any(), any(), any(), any(), any(), any(), any());
    }

    @Test
    @DisplayName("平台管理员本人申请平台角色做时限授权：同样拒绝，这条判定不看调用方身份")
    void applyRejectsPlatformRoleTargetEvenForPlatformAdmin() {
        authenticate(true);
        when(roleService.requireGrantableRole(TENANT, PLATFORM_ROLE_ID)).thenReturn(platformRole());

        BizException exception = assertThrows(BizException.class,
                () -> service.apply(TENANT, roleRequest(PLATFORM_ROLE_ID), OPERATOR));

        assertEquals(ErrorCode.OPERATION_NOT_ALLOWED, exception.getErrorCode());
        verify(mapper, never()).insert(any(TempPermissionEntity.class));
    }

    @Test
    @DisplayName("申请平台权限点（oidc-token:reveal）做时限授权：受理期拒绝，不建载体角色")
    void applyRejectsPlatformPermissionTarget() {
        when(permissionService.requireVisible(TENANT, PERMISSION_ID))
                .thenReturn(permission(PERMISSION_ID, "oidc-token:reveal", PLATFORM));

        BizException exception = assertThrows(BizException.class,
                () -> service.apply(TENANT, permissionRequest(), OPERATOR));

        assertEquals(ErrorCode.OPERATION_NOT_ALLOWED, exception.getErrorCode());
        assertTrue(exception.getMessage().contains("oidc-token:reveal"), exception.getMessage());
        verify(mapper, never()).insert(any(TempPermissionEntity.class));
        verify(roleService, never()).create(any(), any());
    }

    @Test
    @DisplayName("租户自己那份内置角色副本照常受理：守卫只挡平台目录")
    void applyAcceptsTenantOwnedBuiltinRole() {
        when(roleService.requireGrantableRole(TENANT, TENANT_ROLE_ID))
                .thenReturn(role(TENANT_ROLE_ID, "TENANT_ADMIN", TENANT));

        service.apply(TENANT, roleRequest(TENANT_ROLE_ID), OPERATOR);

        assertEquals(TENANT_ROLE_ID, inserted.get().getRoleId());
        verify(mapper).insert(any(TempPermissionEntity.class));
    }

    // ============================== 历史工单对账 ==============================

    @Test
    @DisplayName("卡在 APPROVED 的平台角色工单：调度身份下对账直接收口成 REJECTED，不再重试落地")
    void reconcileClosesStuckApprovedPlatformRoleTicket() {
        stubStuckTicket(roleTicket(PLATFORM_ROLE_ID));
        when(roleService.rolesByIds(TENANT, List.of(PLATFORM_ROLE_ID))).thenReturn(List.of(platformRole()));

        boolean handled = TenantContext.runAs(TENANT, true, true, () -> service.reconcile(TENANT, TICKET_ID));

        assertTrue(handled, "这类工单必须被处理掉，否则每一轮调度都会再试一次");
        TempPermissionEntity update = capturedUpdate();
        assertEquals(GovConstants.TEMP_REJECTED, update.getStatus());
        assertTrue(update.getRevokeReason().contains("平台目录"), update.getRevokeReason());
        verify(subjectRoleService, never()).grant(any(), any(), any(), any(), any(), any(), any(), any(), any(),
                any(), any(), anyBoolean());
        verify(roleService, never()).requireGrantableRole(any(), any());
    }

    @Test
    @DisplayName("卡在 APPROVED 的平台权限点工单：同样收口成 REJECTED")
    void reconcileClosesStuckApprovedPlatformPermissionTicket() {
        stubStuckTicket(permissionTicket());
        when(permissionService.findByIds(TENANT, List.of(PERMISSION_ID)))
                .thenReturn(List.of(permission(PERMISSION_ID, "oidc-token:reveal", PLATFORM)));

        boolean handled = TenantContext.runAs(TENANT, true, true, () -> service.reconcile(TENANT, TICKET_ID));

        assertTrue(handled);
        assertEquals(GovConstants.TEMP_REJECTED, capturedUpdate().getStatus());
        verify(subjectRoleService, never()).grant(any(), any(), any(), any(), any(), any(), any(), any(), any(),
                any(), any(), anyBoolean());
    }

    @Test
    @DisplayName("租户目录里的目标照常重试落地：收口只针对平台目录，不影响正常的落地重试")
    void reconcileStillRetriesTenantOwnedTicket() {
        stubStuckTicket(roleTicket(TENANT_ROLE_ID));
        when(roleService.rolesByIds(TENANT, List.of(TENANT_ROLE_ID)))
                .thenReturn(List.of(role(TENANT_ROLE_ID, "TENANT_ADMIN", TENANT)));
        when(roleService.requireGrantableRole(TENANT, TENANT_ROLE_ID))
                .thenReturn(role(TENANT_ROLE_ID, "TENANT_ADMIN", TENANT));

        boolean handled = TenantContext.runAs(TENANT, true, true, () -> service.reconcile(TENANT, TICKET_ID));

        assertTrue(handled);
        assertEquals(GovConstants.TEMP_ACTIVE, capturedUpdate().getStatus());
        verify(subjectRoleService).grant(eq(TENANT), eq("USER"), eq(ACTOR), eq(TENANT_ROLE_ID), isNull(),
                eq(GovConstants.SOURCE_APPROVAL), any(), any(), eq(TICKET_ID), anyString(),
                eq(GovConstants.SYSTEM_OPERATOR), eq(false));
    }

    // ============================== 桩与断言辅助 ==============================

    /** 对账路径先按主键取工单，收口/落地内部再按租户范围回读一次，两处都要给到同一张工单。 */
    private void stubStuckTicket(TempPermissionEntity ticket) {
        when(mapper.selectById(TICKET_ID)).thenReturn(ticket);
        when(mapper.selectOne(any())).thenReturn(ticket);
        GovApprovalTaskEntity task = GovApprovalTaskEntity.builder()
                .id(77L)
                .flowId(FLOW_ID)
                .status(GovConstants.TASK_APPROVED)
                .build();
        when(approvalTaskService.latestOf(TENANT, GovConstants.BIZ_TEMP_PERMISSION, TICKET_ID))
                .thenReturn(Optional.of(task));
    }

    private TempPermissionEntity capturedUpdate() {
        ArgumentCaptor<TempPermissionEntity> captor = ArgumentCaptor.forClass(TempPermissionEntity.class);
        verify(mapper).updateById(captor.capture());
        return captor.getValue();
    }

    private static TempPermissionRequest roleRequest(Long roleId) {
        TempPermissionRequest request = new TempPermissionRequest();
        request.setGrantType(GovConstants.GRANT_ROLE);
        request.setRoleId(roleId);
        request.setReason(REASON);
        request.setDurationMinutes(120);
        return request;
    }

    private static TempPermissionRequest permissionRequest() {
        TempPermissionRequest request = new TempPermissionRequest();
        request.setGrantType(GovConstants.GRANT_PERMISSION);
        request.setPermissionId(PERMISSION_ID);
        request.setReason(REASON);
        request.setDurationMinutes(120);
        return request;
    }

    private static TempPermissionEntity roleTicket(Long roleId) {
        return stuckTicket(GovConstants.GRANT_ROLE, roleId, null);
    }

    private static TempPermissionEntity permissionTicket() {
        return stuckTicket(GovConstants.GRANT_PERMISSION, null, PERMISSION_ID);
    }

    private static TempPermissionEntity stuckTicket(String grantType, Long roleId, Long permissionId) {
        return TempPermissionEntity.builder()
                .id(TICKET_ID)
                .tenantId(TENANT)
                .ticketNo("TP20260101000000abcd1234")
                .applicantId(ACTOR)
                .applicantType(UserPrincipal.TYPE_USER)
                .subjectType("USER")
                .subjectId(ACTOR)
                .grantType(grantType)
                .roleId(roleId)
                .permissionId(permissionId)
                .reason(REASON)
                .durationMinutes(120)
                .effectiveAt(LocalDateTime.now().minusHours(1))
                .expireAt(LocalDateTime.now().plusHours(1))
                .status(GovConstants.TEMP_APPROVED)
                .riskLevel(GovConstants.RISK_HIGH)
                .autoApproved(0)
                .notifiedBefore(0)
                .build();
    }

    private static RoleEntity platformRole() {
        return role(PLATFORM_ROLE_ID, "PLATFORM_ADMIN", PLATFORM);
    }

    private static RoleEntity role(Long id, String code, Long ownerTenantId) {
        return RoleEntity.builder()
                .id(id)
                .tenantId(ownerTenantId)
                .code(code)
                .name(code)
                .appId(AppScopes.PLATFORM_APP_ID)
                .systemBuiltin(1)
                .riskLevel(GovConstants.RISK_HIGH)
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
                .riskLevel(GovConstants.RISK_HIGH)
                .status(PermissionService.STATUS_ACTIVE)
                .build();
    }

    private void authenticate(boolean platformAdmin) {
        UserPrincipal principal = UserPrincipal.builder()
                .id(ACTOR)
                .tenantId(TENANT)
                .username(OPERATOR)
                .status("ACTIVE")
                .principalType(UserPrincipal.TYPE_USER)
                .platformAdmin(platformAdmin)
                .tenantAdmin(true)
                .build();
        SecurityContextHolder.getContext().setAuthentication(
                UsernamePasswordAuthenticationToken.authenticated(principal, null, principal.getAuthorities()));
    }
}