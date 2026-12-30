package com.nexusiam.governance.service;

import com.nexusiam.authz.service.RoleService;
import com.nexusiam.common.tenant.TenantContext;
import com.nexusiam.governance.dto.ApprovalStep;
import com.nexusiam.governance.mapper.GovDirectoryMapper;
import com.nexusiam.governance.support.GovConstants;
import com.nexusiam.identity.service.OrgService;
import com.nexusiam.identity.spi.UserDirectoryPort;
import org.apache.ibatis.annotations.Select;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.ObjectProvider;

import java.lang.reflect.Method;
import java.time.LocalDateTime;
import java.util.List;
import java.util.Optional;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

/**
 * ROLE 型审批节点的审批人只能来自工单自己的租户（纯 Mockito，无 Spring 上下文/DB）。
 *
 * <p>角色读范围刻意含平台目录（{@code tenant_id IN (0, 本租户)}），因此租户管理员可以配置
 * PLATFORM_ADMIN 这个节点；而平台内置角色在<b>每个</b>租户里各有一份成员绑定。成员查询若只按
 * role_id 过滤，其他租户的管理员就会被写进本租户的 {@code approver_snapshot} 与 {@code nxi_approval_todo}、
 * 收到本租户的审批通知，还会占用 {@code ApprovalTaskService#limit} 的 200 条名额，排除本租户真正
 * 应审批的主体。节点随后超时，按 {@code TIMEOUT_AUTO_APPROVE} 通过无人审阅的单据。</p>
 *
 * <p>因此租户谓词必须落在<b>绑定行</b>（{@code nxi_subject_role.tenant_id}）上：只按角色的租户过滤、
 * 或者写成 {@code tenant_id IN (0, ?)}，都无法阻止这条泄漏。</p>
 */
class GovDirectoryRoleApproverTenantTest {

    private static final Long TENANT = 7L;
    private static final Long PLATFORM = TenantContext.PLATFORM_TENANT_ID;
    private static final Long PLATFORM_ROLE_ID = 1L;
    private static final Long APPLICANT = 9L;
    private static final Long LOCAL_APPROVER = 10L;
    private static final LocalDateTime NOW = LocalDateTime.now();

    private GovDirectoryMapper directoryMapper;
    private RoleService roleService;
    private GovDirectory directory;

    @BeforeEach
    @SuppressWarnings("unchecked")
    void setUp() {
        directoryMapper = mock(GovDirectoryMapper.class);
        roleService = mock(RoleService.class);
        ObjectProvider<UserDirectoryPort> userDirectoryPort = mock(ObjectProvider.class);
        directory = new GovDirectory(directoryMapper, mock(OrgService.class), roleService, userDirectoryPort);
    }

    @Test
    @DisplayName("节点指向平台内置角色：审批人按工单租户的绑定行取，不碰平台自己那一份成员")
    void roleApproversComeFromTheTicketTenantsBindings() {
        when(directoryMapper.selectActiveUserIdsOfRole(TENANT, PLATFORM_ROLE_ID, NOW))
                .thenReturn(List.of(APPLICANT, LOCAL_APPROVER));

        List<Long> approvers = directory.resolveApprovers(TENANT, roleStep(PLATFORM_ROLE_ID), APPLICANT, NOW);

        assertEquals(List.of(APPLICANT, LOCAL_APPROVER), approvers);
        verify(directoryMapper).selectActiveUserIdsOfRole(TENANT, PLATFORM_ROLE_ID, NOW);
        verify(directoryMapper, never()).selectActiveUserIdsOfRole(eq(PLATFORM), any(), any());
    }

    @Test
    @DisplayName("只配了 roleCode 的节点（平台下发流程的唯一合法写法）同样按工单租户取成员")
    void roleCodeOnlyStepStillScopesMembersToTheTicketTenant() {
        when(roleService.findRoleId(TENANT, "TENANT_ADMIN")).thenReturn(Optional.of(PLATFORM_ROLE_ID));
        when(directoryMapper.selectActiveUserIdsOfRole(TENANT, PLATFORM_ROLE_ID, NOW))
                .thenReturn(List.of(LOCAL_APPROVER));

        List<Long> approvers = directory.resolveApprovers(TENANT, roleCodeStep("TENANT_ADMIN"), APPLICANT, NOW);

        assertEquals(List.of(LOCAL_APPROVER), approvers);
        verify(roleService).findRoleId(TENANT, "TENANT_ADMIN");
        verify(directoryMapper).selectActiveUserIdsOfRole(TENANT, PLATFORM_ROLE_ID, NOW);
    }

    @Test
    @DisplayName("本租户在这个角色上一个成员都没有：解析出空集合，由引擎决定跳过还是驳回，绝不借外租户的人")
    void noLocalBindingYieldsNoApprovers() {
        when(directoryMapper.selectActiveUserIdsOfRole(TENANT, PLATFORM_ROLE_ID, NOW)).thenReturn(List.of());

        assertTrue(directory.resolveApprovers(TENANT, roleStep(PLATFORM_ROLE_ID), APPLICANT, NOW).isEmpty());
    }

    @Test
    @DisplayName("租户为空时回落到平台口径：平台自己的流程照常解析平台租户的成员")
    void nullTenantFallsBackToPlatformScope() {
        when(directoryMapper.selectActiveUserIdsOfRole(PLATFORM, PLATFORM_ROLE_ID, NOW))
                .thenReturn(List.of(LOCAL_APPROVER));

        assertEquals(List.of(LOCAL_APPROVER),
                directory.resolveApprovers(null, roleStep(PLATFORM_ROLE_ID), APPLICANT, NOW));
        verify(directoryMapper).selectActiveUserIdsOfRole(PLATFORM, PLATFORM_ROLE_ID, NOW);
    }

    @Test
    @DisplayName("SQL 本身必须把租户谓词写在绑定行上：IN (0, ?) 或只按角色过滤都无法阻止跨租户泄漏")
    void mapperSqlFiltersBindingRowsByTenantEquality() throws Exception {
        Method method = GovDirectoryMapper.class.getMethod("selectActiveUserIdsOfRole",
                Long.class, Long.class, LocalDateTime.class);
        String sql = String.join(" ", method.getAnnotation(Select.class).value());

        assertTrue(sql.contains("nxi_subject_role"), "成员必须取自绑定表：" + sql);
        assertTrue(sql.contains("tenant_id = #{tenantId}"),
                "租户谓词必须是绑定行上的等值条件，否则外租户的成员会进本租户的审批人快照与待办：" + sql);
        assertFalse(sql.contains("tenant_id IN (0"),
                "IN (0, ?) 会把平台自己那一份成员也算进来，平台内置角色在每个租户各有一份绑定：" + sql);
        assertFalse(sql.contains("nxi_role"),
                "按角色的租户过滤是不够的：平台角色（tenant_id = 0）的成员分布在各租户里：" + sql);
    }

    // ============================== 桩辅助 ==============================

    private static ApprovalStep roleStep(Long roleId) {
        ApprovalStep step = new ApprovalStep();
        step.setStep(1);
        step.setName("角色成员审批");
        step.setApproverType(GovConstants.APPROVER_ROLE);
        step.setRoleId(roleId);
        return step;
    }

    private static ApprovalStep roleCodeStep(String roleCode) {
        ApprovalStep step = roleStep(null);
        step.setRoleCode(roleCode);
        return step;
    }
}