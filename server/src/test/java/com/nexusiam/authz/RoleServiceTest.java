package com.nexusiam.authz;

import com.baomidou.mybatisplus.core.MybatisConfiguration;
import com.baomidou.mybatisplus.core.conditions.query.LambdaQueryWrapper;
import com.baomidou.mybatisplus.core.metadata.TableInfoHelper;
import com.baomidou.mybatisplus.extension.plugins.pagination.Page;
import com.nexusiam.audit.AuditService;
import com.nexusiam.authz.dto.RoleQuery;
import com.nexusiam.authz.dto.RoleSaveRequest;
import com.nexusiam.authz.entity.PermissionEntity;
import com.nexusiam.authz.entity.RoleEntity;
import com.nexusiam.authz.entity.RolePermissionEntity;
import com.nexusiam.authz.mapper.PermissionMapper;
import com.nexusiam.authz.mapper.RoleMapper;
import com.nexusiam.authz.mapper.RolePermissionMapper;
import com.nexusiam.authz.mapper.SubjectRoleMapper;
import com.nexusiam.authz.service.PermissionService;
import com.nexusiam.authz.service.RoleService;
import com.nexusiam.authz.support.AppScopes;
import com.nexusiam.authz.support.AuthzCache;
import com.nexusiam.common.api.BizException;
import com.nexusiam.common.api.ErrorCode;
import com.nexusiam.common.event.IdentityEventPublisher;
import org.apache.ibatis.builder.MapperBuilderAssistant;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.mockito.ArgumentCaptor;

import java.util.List;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.doReturn;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.times;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

/**
 * 角色列表的平台行收敛、系统内置守卫，以及角色的应用归属（纯 Mockito，无 Spring 上下文/DB）。
 *
 * <p>针对的线上现象是「角色页面查询有很多重复角色，有的只能查看详情，有的能编辑，
 * 有的能强制删除」：{@code uk_role_code} 把 {@code tenant_id} 算进唯一键，
 * 平台目录行（tenant_id = 0）与租户副本同码并存合法，列表于是两行紧挨着；
 * 而 {@code system_builtin} 恒为 0 又让三道内置守卫全部失效，两行的可用动作还不一样。</p>
 */
class RoleServiceTest {

    private static final Long TENANT = 1L;

    private RoleMapper roleMapper;
    private RolePermissionMapper rolePermissionMapper;
    private PermissionService permissionService;
    private RoleService service;

    /** LambdaQueryWrapper 即时解析列名，脱离 Spring/MyBatis 时需手工初始化表元数据缓存。 */
    @BeforeAll
    static void initMybatisPlusTableInfo() {
        MapperBuilderAssistant assistant = new MapperBuilderAssistant(new MybatisConfiguration(), "");
        TableInfoHelper.initTableInfo(assistant, RoleEntity.class);
    }

    @BeforeEach
    void setUp() {
        roleMapper = mock(RoleMapper.class);
        rolePermissionMapper = mock(RolePermissionMapper.class);
        permissionService = mock(PermissionService.class);
        service = new RoleService(roleMapper, rolePermissionMapper, mock(SubjectRoleMapper.class),
                mock(PermissionMapper.class), permissionService, mock(AuthzCache.class),
                mock(AuditService.class), mock(IdentityEventPublisher.class));
        doReturn(new Page<RoleEntity>(1, 20)).when(roleMapper).selectPage(any(), any());
    }

    @Test
    @DisplayName("租户已有同码副本时，平台目录行在 SQL 层被排除（分页 total 才正确）")
    void platformRowIsExcludedWhenTenantOwnsTheCode() {
        when(roleMapper.selectList(any())).thenReturn(List.of(role(11L, "TENANT_ADMIN", 1, "ACTIVE")));

        String sql = sqlOfPage(new RoleQuery());

        assertTrue(sql.contains("tenant_id <> ?"), sql);
        assertTrue(sql.contains("code NOT IN (?)"), sql);
    }

    @Test
    @DisplayName("租户一行副本都没有时不追加收敛条件，平台目录行照常显示")
    void platformRowsSurviveWhenTenantHasNoCopies() {
        when(roleMapper.selectList(any())).thenReturn(List.of());

        String sql = sqlOfPage(new RoleQuery());

        assertFalse(sql.contains("NOT IN"), sql);
        assertTrue(sql.contains("tenant_id IN (?,?)"), sql);
    }

    @Test
    @DisplayName("includePlatform=false 时范围只有本租户，不再多发一次编码查询")
    void tenantOnlyScopeSkipsTheExtraLookup() {
        RoleQuery query = new RoleQuery();
        query.setIncludePlatform(false);

        String sql = sqlOfPage(query);

        assertTrue(sql.contains("tenant_id IN (?)"), sql);
        assertFalse(sql.contains("NOT IN"), sql);
        verify(roleMapper, never()).selectList(any());
    }

    @Test
    @DisplayName("内置角色不可停用：停掉 TENANT_ADMIN 会把租户管理员锁在门外且无法自行恢复")
    void builtinRoleCannotBeDisabled() {
        when(roleMapper.selectOne(any())).thenReturn(role(11L, "TENANT_ADMIN", 1, "ACTIVE"));

        BizException exception = assertThrows(BizException.class,
                () -> service.changeStatus(TENANT, 11L, "DISABLED"));

        assertEquals(ErrorCode.OPERATION_NOT_ALLOWED, exception.getErrorCode());
        verify(roleMapper, never()).updateById(any(RoleEntity.class));
    }

    @Test
    @DisplayName("自定义角色仍可停用；已停用的内置角色仍可恢复，守卫只挡停用方向")
    void customRoleCanBeDisabledAndBuiltinCanBeReactivated() {
        when(roleMapper.selectOne(any())).thenReturn(role(12L, "PAYMENT_APPROVER", 0, "ACTIVE"));
        service.changeStatus(TENANT, 12L, "DISABLED");

        when(roleMapper.selectOne(any())).thenReturn(role(11L, "TENANT_ADMIN", 1, "DISABLED"));
        service.changeStatus(TENANT, 11L, "ACTIVE");

        verify(roleMapper, times(2)).updateById(any(RoleEntity.class));
    }

    @Test
    @DisplayName("编辑表单也不能把内置角色改成停用，否则 changeStatus 的守卫可以绕行")
    void builtinRoleCannotBeDisabledThroughUpdate() {
        when(roleMapper.selectOne(any())).thenReturn(role(11L, "TENANT_ADMIN", 1, "ACTIVE"));
        RoleSaveRequest request = new RoleSaveRequest();
        request.setName("租户管理员");
        request.setStatus("DISABLED");

        BizException exception = assertThrows(BizException.class, () -> service.update(TENANT, 11L, request));

        assertEquals(ErrorCode.OPERATION_NOT_ALLOWED, exception.getErrorCode());
        verify(roleMapper, never()).updateById(any(RoleEntity.class));
    }

    @Test
    @DisplayName("内置角色仍可改名等编辑，原样提交启用状态不算停用")
    void builtinRoleCanBeEditedWhenStatusIsUnchanged() {
        when(roleMapper.selectOne(any())).thenReturn(role(11L, "TENANT_ADMIN", 1, "ACTIVE"));
        RoleSaveRequest request = new RoleSaveRequest();
        request.setName("租户管理员");
        request.setStatus("ACTIVE");

        service.update(TENANT, 11L, request);

        verify(roleMapper).updateById(any(RoleEntity.class));
    }

    @Test
    @DisplayName("内置角色不可删除，force=true 也不行")
    void builtinRoleCannotBeDeleted() {
        when(roleMapper.selectOne(any())).thenReturn(role(11L, "TENANT_ADMIN", 1, "ACTIVE"));

        BizException exception = assertThrows(BizException.class, () -> service.delete(TENANT, 11L, true));

        assertEquals(ErrorCode.OPERATION_NOT_ALLOWED, exception.getErrorCode());
        verify(roleMapper, never()).deleteById(any(Long.class));
    }

    // ============================== 应用命名空间 ==============================

    @Test
    @DisplayName("同一个编码在不同应用里各有一行是合法的：uk_role_code 已经把 app_id 算进唯一键")
    void sameCodeInAnotherApplicationIsNotADuplicate() {
        // 平台档里已经有一个 FINANCE_ADMIN。查重若不带应用维度，业务应用就再也建不出同名角色
        when(roleMapper.selectByCode(TENANT, "FINANCE_ADMIN", AppScopes.PLATFORM_APP_ID))
                .thenReturn(role(11L, "FINANCE_ADMIN", 0, "ACTIVE"));
        when(roleMapper.insert(any(RoleEntity.class))).thenAnswer(invocation -> {
            invocation.getArgument(0, RoleEntity.class).setId(90L);
            return 1;
        });
        RoleSaveRequest request = new RoleSaveRequest();
        request.setCode("FINANCE_ADMIN");
        request.setName("财务管理员");
        request.setAppId(5L);

        assertEquals(90L, service.create(TENANT, request).longValue());

        ArgumentCaptor<RoleEntity> captor = ArgumentCaptor.forClass(RoleEntity.class);
        verify(roleMapper).insert(captor.capture());
        assertEquals(Long.valueOf(5L), captor.getValue().getAppId(),
                "新角色必须落在请求指定的应用档。落到平台档就会与出厂目录混在一起，"
                        + "而控制台鉴权只展开平台档，等于额外产生一条 IAM 自身的权限");
    }

    @Test
    @DisplayName("同一个应用内的同码角色仍然是冲突：应用维度只放宽了跨应用，没放宽查重本身")
    void sameCodeWithinTheSameApplicationIsStillADuplicate() {
        when(roleMapper.selectByCode(TENANT, "FINANCE_ADMIN", 5L))
                .thenReturn(role(11L, "FINANCE_ADMIN", 0, "ACTIVE"));
        RoleSaveRequest request = new RoleSaveRequest();
        request.setCode("FINANCE_ADMIN");
        request.setName("财务管理员");
        request.setAppId(5L);

        BizException exception = assertThrows(BizException.class, () -> service.create(TENANT, request));

        assertEquals(ErrorCode.CONFLICT, exception.getErrorCode());
        verify(roleMapper, never()).insert(any(RoleEntity.class));
    }

    @Test
    @DisplayName("不能把别的应用的权限点绑到角色上：时限授权会顺着这条绑定把权限放出去")
    void bindingAPermissionFromAnotherApplicationIsRejected() {
        when(roleMapper.selectOne(any())).thenReturn(role(11L, "FINANCE_ADMIN", 0, "ACTIVE"));
        when(permissionService.findByIds(eq(TENANT), any()))
                .thenReturn(List.of(permission(21L, "user:read", 5L)));

        BizException exception = assertThrows(BizException.class,
                () -> service.bindPermissions(TENANT, 11L, List.of(21L)));

        assertEquals(ErrorCode.BAD_REQUEST, exception.getErrorCode());
        assertTrue(exception.getMessage().contains("user:read"),
                "错误信息必须点名是哪个权限点越了界，否则管理员看不出该改角色还是改权限点："
                        + exception.getMessage());
        verify(rolePermissionMapper, never()).insert(any(RolePermissionEntity.class));
    }

    @Test
    @DisplayName("同一档内的权限点照常绑定，守卫只挡跨界的那一条")
    void bindingAPermissionFromTheSameApplicationIsAllowed() {
        when(roleMapper.selectOne(any())).thenReturn(role(11L, "FINANCE_ADMIN", 0, "ACTIVE"));
        when(permissionService.findByIds(eq(TENANT), any()))
                .thenReturn(List.of(permission(21L, "user:read", AppScopes.PLATFORM_APP_ID)));

        service.bindPermissions(TENANT, 11L, List.of(21L));

        verify(rolePermissionMapper).insert(any(RolePermissionEntity.class));
    }

    @SuppressWarnings("unchecked")
    private String sqlOfPage(RoleQuery query) {
        service.page(TENANT, query);
        ArgumentCaptor<LambdaQueryWrapper<RoleEntity>> captor = ArgumentCaptor.forClass(LambdaQueryWrapper.class);
        verify(roleMapper).selectPage(any(), captor.capture());
        return captor.getValue().getTargetSql();
    }

    private static RoleEntity role(Long id, String code, int systemBuiltin, String status) {
        return RoleEntity.builder()
                .id(id)
                .tenantId(TENANT)
                .code(code)
                .name(code)
                .type(RoleService.TYPE_SYSTEM)
                .scopeType("TENANT")
                // 列是 NOT NULL DEFAULT 0，真实环境永远不会是 null
                .appId(AppScopes.PLATFORM_APP_ID)
                .systemBuiltin(systemBuiltin)
                .status(status)
                .build();
    }

    private static PermissionEntity permission(Long id, String code, Long appId) {
        return PermissionEntity.builder()
                .id(id)
                .tenantId(TENANT)
                .code(code)
                .name(code)
                .appId(appId)
                .status(PermissionService.STATUS_ACTIVE)
                .build();
    }
}
