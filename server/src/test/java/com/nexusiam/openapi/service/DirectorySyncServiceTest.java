package com.nexusiam.openapi.service;

import com.nexusiam.app.service.AppService;
import com.nexusiam.authz.dto.RoleQuery;
import com.nexusiam.authz.mapper.RolePermissionMapper;
import com.nexusiam.authz.service.PermissionService;
import com.nexusiam.authz.service.RoleService;
import com.nexusiam.authz.vo.PermissionTreeVO;
import com.nexusiam.common.api.BizException;
import com.nexusiam.common.api.ErrorCode;
import com.nexusiam.common.api.PageQuery;
import com.nexusiam.common.api.PageResult;
import com.nexusiam.common.tenant.TenantContext;
import com.nexusiam.identity.dto.OrgVO;
import com.nexusiam.identity.dto.TenantVO;
import com.nexusiam.identity.dto.UserQuery;
import com.nexusiam.identity.dto.UserVO;
import com.nexusiam.identity.mapper.GroupMemberMapper;
import com.nexusiam.identity.mapper.UserOrgMapper;
import com.nexusiam.identity.service.OrgService;
import com.nexusiam.identity.service.TenantService;
import com.nexusiam.identity.service.UserGroupService;
import com.nexusiam.identity.service.UserService;
import com.nexusiam.openapi.dto.DirectoryQuery;
import com.nexusiam.openapi.vo.DirectoryPermissionTreeVO;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.mockito.ArgumentCaptor;
import org.springframework.test.util.ReflectionTestUtils;

import java.util.List;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyLong;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.ArgumentMatchers.isNull;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.times;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

/**
 * 目录同步的取数约束：范围、翻页终止、上限、扁平化，以及平台级仅作遍历档、不合成租户行。
 *
 * <p>这几条各自都会使导出结果看似正常但实际错误：提前终止导致静默缺失尾部记录、超限截断使
 * 调用方将部分快照当作全量、未关闭 {@code includePlatform} 导致平台角色重复 N 份、组织树不清空
 * {@code children} 使同一行随每层祖先重复出现。四种情况均不报错，因此在此固化。</p>
 */
class DirectorySyncServiceTest {

    private TenantService tenantService;
    private UserService userService;
    private OrgService orgService;
    private UserGroupService userGroupService;
    private RoleService roleService;
    private PermissionService permissionService;
    private AppService appService;
    private DirectorySyncService service;

    @BeforeEach
    void setUp() {
        tenantService = mock(TenantService.class);
        userService = mock(UserService.class);
        orgService = mock(OrgService.class);
        userGroupService = mock(UserGroupService.class);
        roleService = mock(RoleService.class);
        permissionService = mock(PermissionService.class);
        appService = mock(AppService.class);

        service = new DirectorySyncService(tenantService, userService, orgService, userGroupService,
                roleService, permissionService, appService,
                mock(UserOrgMapper.class), mock(GroupMemberMapper.class), mock(RolePermissionMapper.class));

        when(tenantService.codeOf(TenantContext.PLATFORM_TENANT_ID)).thenReturn(TenantService.PLATFORM_TENANT_CODE);
        when(tenantService.codeOf(1L)).thenReturn("acme");
        when(tenantService.page(any(PageQuery.class), isNull(), isNull()))
                .thenReturn(PageResult.of(List.of(tenant(1L, "acme")), 1, 1, 500));
    }

    @Test
    @DisplayName("租户清单仅返回真实行：不为 tenant_id = 0 构造合成占位行")
    void tenantsReturnOnlyRealRows() {
        List<TenantVO> tenants = service.tenants(new DirectoryQuery());

        assertEquals(List.of("acme"), tenants.stream().map(TenantVO::getCode).toList(),
                "合成行会使同一批字段在真实行上非空、在合成行上为 null");
        assertTrue(tenants.stream().noneMatch(tenant -> tenant.getId() != null
                        && tenant.getId() == TenantContext.PLATFORM_TENANT_ID),
                "平台级在 nxi_tenant 中没有行，不应出现在租户清单中");
    }

    @Test
    @DisplayName("移除平台租户行不影响遍历：tenant_id = 0 的用户与权限点仍被导出")
    void platformScopeSurvivesWithoutATenantRow() {
        when(userService.page(eq(TenantContext.PLATFORM_TENANT_ID), any(UserQuery.class)))
                .thenReturn(PageResult.empty(1, 500));
        when(permissionService.tree(TenantContext.PLATFORM_TENANT_ID)).thenReturn(List.of());

        service.users(new DirectoryQuery());
        List<DirectoryPermissionTreeVO> groups = service.permissions(new DirectoryQuery());

        verify(userService, times(1)).page(eq(TenantContext.PLATFORM_TENANT_ID), any(UserQuery.class));
        assertEquals(TenantService.PLATFORM_TENANT_CODE, groups.get(0).getTenantCode(),
                "平台管理员与出厂权限点都挂在 tenant_id = 0 上，遗漏该档会导致本地库数据不完整");
    }

    @Test
    @DisplayName("tenantCode 填 platform 时租户清单是空集合，不是 404")
    void platformCodeSelectsNoTenantRow() {
        DirectoryQuery query = new DirectoryQuery();
        query.setTenantCode(TenantService.PLATFORM_TENANT_CODE);

        List<TenantVO> tenants = service.tenants(query);

        assertTrue(tenants.isEmpty(),
                "编码本身合法（调用 users / roles 仍能取得平台级数据），只是该档没有租户行");
    }

    @Test
    @DisplayName("指定不存在的租户编码必须报错，不得静默返回空集合")
    void unknownTenantCodeIsRejected() {
        DirectoryQuery query = new DirectoryQuery();
        query.setTenantCode("ghost");

        BizException error = assertThrows(BizException.class, () -> service.users(query));

        assertTrue(error.getMessage().contains("ghost"),
                "错误消息需带上调用方填写的编码，否则无法区分编码拼写错误与租户确实不存在");
        verify(userService, never()).page(anyLong(), any(UserQuery.class));
    }

    @Test
    @DisplayName("指定租户编码后仅查询该租户，平台级 (tenant_id = 0) 不参与")
    void tenantCodeNarrowsTheScope() {
        DirectoryQuery query = new DirectoryQuery();
        query.setTenantCode("acme");
        when(userService.page(anyLong(), any(UserQuery.class)))
                .thenReturn(PageResult.empty(1, 500));

        service.users(query);

        verify(userService, times(1)).page(eq(1L), any(UserQuery.class));
        verify(userService, never()).page(eq(TenantContext.PLATFORM_TENANT_ID), any(UserQuery.class));
    }

    @Test
    @DisplayName("翻页终止依据本条查询实际请求的条数，而非内部常量")
    void pagingTerminatesOnRequestedPageSize() {
        // 模拟会收敛 pageSize 的查询：请求 500，实际按 2 条分页
        when(userService.page(anyLong(), any(UserQuery.class))).thenAnswer(invocation -> {
            UserQuery query = invocation.getArgument(1);
            return query.getPageNum() == 1
                    ? PageResult.of(List.of(user(1L), user(2L)), 3, 1, 2)
                    : PageResult.of(List.of(user(3L)), 3, 2, 2);
        });

        List<UserVO> users = service.users(acmeOnly());

        assertEquals(3, users.size(),
                "用常量 500 比较本页仅 2 条会判定为已取完，导出静默缺失尾部记录");
        verify(userService, times(2)).page(eq(1L), any(UserQuery.class));
    }

    @Test
    @DisplayName("超过行数上限必须报错，不得截断后作为完整快照返回")
    void overLimitFailsInsteadOfTruncating() {
        ReflectionTestUtils.setField(service, "maxRows", 3);
        when(userService.page(anyLong(), any(UserQuery.class)))
                .thenReturn(PageResult.of(List.of(user(1L), user(2L)), 4, 1, 2));

        BizException error = assertThrows(BizException.class,
                () -> service.users(new DirectoryQuery()));

        assertEquals(ErrorCode.OPERATION_NOT_ALLOWED.getCode(), error.getCode());
        assertTrue(error.getMessage().contains("tenantCode"),
                "错误消息需给出处理方式：按 tenantCode 分批");
    }

    @Test
    @DisplayName("上限按整次请求计算：各租户均未超限但总和超限时也必须报错")
    void theLimitAppliesToTheWholeRequestNotPerTenant() {
        ReflectionTestUtils.setField(service, "maxRows", 3);
        // 每个租户各 2 行且本页已取完（2 < 500，不会继续翻页），单租户口径下不超限
        when(userService.page(anyLong(), any(UserQuery.class)))
                .thenReturn(PageResult.of(List.of(user(1L), user(2L)), 2, 1, 500));

        BizException error = assertThrows(BizException.class,
                () -> service.users(new DirectoryQuery()));

        assertEquals(ErrorCode.OPERATION_NOT_ALLOWED.getCode(), error.getCode(),
                "仅在租户内部计数时，N 个租户的总和无界（N × max-rows），单个请求即可耗尽内存");
        assertTrue(error.getMessage().contains("用户"), error.getMessage());
    }

    @Test
    @DisplayName("组织树扁平化：每行只出现一次，children 必须清空")
    void orgsAreFlattenedWithoutDuplicates() {
        OrgVO child = org(2L, 1L);
        OrgVO grandChild = org(3L, 2L);
        child.setChildren(List.of(grandChild));
        OrgVO root = org(1L, null);
        root.setChildren(List.of(child));
        when(orgService.tree(anyLong(), isNull(), isNull())).thenReturn(List.of(root));

        List<OrgVO> orgs = service.orgs(acmeOnly());

        assertEquals(3, orgs.size(), "同一行随祖先重复出现会使 500 个节点的树膨胀为几万行");
        orgs.forEach(node -> assertTrue(node.getChildren().isEmpty(),
                "扁平结构中再带 children，调用方按 id 去重后会判定数据异常"));
    }

    @Test
    @DisplayName("角色查询必须关闭平台合并，否则每个租户都会将平台角色再导出一份")
    void rolesTurnOffPlatformMerge() {
        when(roleService.page(anyLong(), any(RoleQuery.class))).thenReturn(PageResult.empty(1, 500));

        service.roles(new DirectoryQuery());

        ArgumentCaptor<RoleQuery> captor = ArgumentCaptor.forClass(RoleQuery.class);
        verify(roleService, times(1)).page(eq(TenantContext.PLATFORM_TENANT_ID), captor.capture());
        assertFalse(Boolean.TRUE.equals(captor.getValue().getIncludePlatform()),
                "includePlatform 默认 true，N 个租户就是 N 份重复的平台角色");
    }

    @Test
    @DisplayName("权限树按租户分组，分组上带各自租户编码与权限点总数")
    void permissionsAreGroupedPerTenant() {
        when(permissionService.tree(TenantContext.PLATFORM_TENANT_ID)).thenReturn(List.of(module(2)));
        when(permissionService.tree(1L)).thenReturn(List.of(module(3)));

        List<DirectoryPermissionTreeVO> groups = service.permissions(new DirectoryQuery());

        assertEquals(2, groups.size(), "跨租户导出不加分组时，不同租户的同码权限会落入同一个模块节点");
        assertEquals(TenantService.PLATFORM_TENANT_CODE, groups.get(0).getTenantCode());
        assertEquals(2, groups.get(0).getTotal());
        assertEquals("acme", groups.get(1).getTenantCode());
        assertEquals(3, groups.get(1).getTotal());
    }

    private static DirectoryQuery acmeOnly() {
        DirectoryQuery query = new DirectoryQuery();
        query.setTenantCode("acme");
        return query;
    }

    private static TenantVO tenant(Long id, String code) {
        TenantVO vo = new TenantVO();
        vo.setId(id);
        vo.setCode(code);
        return vo;
    }

    private static UserVO user(Long id) {
        UserVO vo = new UserVO();
        vo.setId(id);
        return vo;
    }

    private static OrgVO org(Long id, Long parentId) {
        OrgVO vo = new OrgVO();
        vo.setId(id);
        vo.setParentId(parentId);
        return vo;
    }

    private static PermissionTreeVO module(int total) {
        PermissionTreeVO vo = new PermissionTreeVO();
        vo.setTotal(total);
        return vo;
    }
}
