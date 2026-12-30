package com.nexusiam.authz;

import com.baomidou.mybatisplus.core.MybatisConfiguration;
import com.baomidou.mybatisplus.core.conditions.query.LambdaQueryWrapper;
import com.baomidou.mybatisplus.core.metadata.TableInfoHelper;
import com.nexusiam.audit.AuditService;
import com.nexusiam.authz.dto.RoleSaveRequest;
import com.nexusiam.authz.entity.PermissionEntity;
import com.nexusiam.authz.entity.RoleEntity;
import com.nexusiam.authz.entity.RolePermissionEntity;
import com.nexusiam.authz.entity.SubjectRoleEntity;
import com.nexusiam.authz.mapper.PermissionMapper;
import com.nexusiam.authz.mapper.RoleMapper;
import com.nexusiam.authz.mapper.RolePermissionMapper;
import com.nexusiam.authz.mapper.SubjectRoleMapper;
import com.nexusiam.authz.service.PermissionService;
import com.nexusiam.authz.service.RoleService;
import com.nexusiam.authz.support.AppScopes;
import com.nexusiam.authz.support.AuthzCache;
import com.nexusiam.authz.vo.RoleVO;
import com.nexusiam.common.api.BizException;
import com.nexusiam.common.api.ErrorCode;
import com.nexusiam.common.event.IdentityEventPublisher;
import com.nexusiam.common.tenant.TenantContext;
import com.nexusiam.identity.principal.UserPrincipal;
import org.apache.ibatis.builder.MapperBuilderAssistant;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.mockito.ArgumentCaptor;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.core.context.SecurityContextHolder;

import java.util.List;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.atLeastOnce;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

/**
 * 租户管理员不得借角色继承与权限绑定拿到平台目录的能力（纯 Mockito，无 Spring 上下文/DB）。
 *
 * <p>读范围刻意含平台目录（{@code tenant_id IN (0, 本租户)}），因此租户管理员在界面上即可看到
 * PLATFORM_ADMIN 与 {@code oidc-token:reveal} 的 id。若 {@code validatedInheritIds} 只校验
 * 存在性、自继承与环，{@code replaceBindings} 只校验应用命名空间，则「自建一个角色继承
 * PLATFORM_ADMIN」或「把平台权限点绑到自建角色上」都能把平台全部权限点纳入租户主体的闭包。</p>
 *
 * <p>最后一组断言成员数口径：同一个 {@code countActiveMembers} 既用于列表展示又用于
 * {@code max_members} 上限判定，不带租户谓词时前者泄漏平台绑定规模、后者把租户配额变成全平台配额。</p>
 */
class RoleServicePlatformBoundaryTest {

    private static final Long TENANT = 7L;
    private static final Long PLATFORM = TenantContext.PLATFORM_TENANT_ID;
    private static final Long SELF_ID = 30L;
    private static final Long PLATFORM_ROLE_ID = 1L;
    private static final Long TENANT_ROLE_ID = 31L;
    private static final Long PERMISSION_ID = 900L;

    private RoleMapper roleMapper;
    private RolePermissionMapper rolePermissionMapper;
    private SubjectRoleMapper subjectRoleMapper;
    private PermissionService permissionService;
    private RoleService service;

    /** Lambda 条件构造器即时解析列名，脱离 Spring/MyBatis 时需手工初始化表元数据缓存。 */
    @BeforeAll
    static void initMybatisPlusTableInfo() {
        MapperBuilderAssistant assistant = new MapperBuilderAssistant(new MybatisConfiguration(), "");
        TableInfoHelper.initTableInfo(assistant, RoleEntity.class);
        TableInfoHelper.initTableInfo(assistant, SubjectRoleEntity.class);
        TableInfoHelper.initTableInfo(assistant, RolePermissionEntity.class);
        TableInfoHelper.initTableInfo(assistant, PermissionEntity.class);
    }

    @BeforeEach
    void setUp() {
        roleMapper = mock(RoleMapper.class);
        rolePermissionMapper = mock(RolePermissionMapper.class);
        subjectRoleMapper = mock(SubjectRoleMapper.class);
        permissionService = mock(PermissionService.class);
        service = new RoleService(roleMapper, rolePermissionMapper, subjectRoleMapper,
                mock(PermissionMapper.class), permissionService, mock(AuthzCache.class),
                mock(AuditService.class), mock(IdentityEventPublisher.class));
    }

    @AfterEach
    void tearDown() {
        SecurityContextHolder.clearContext();
        TenantContext.clear();
    }

    // ============================== 角色继承 ==============================

    @Test
    @DisplayName("新建角色继承 PLATFORM_ADMIN：当场拒绝，一行都不写")
    void createCannotInheritPlatformRole() {
        authenticate(false);
        when(roleMapper.selectList(any())).thenReturn(List.of(platformRole()));

        BizException exception = assertThrows(BizException.class,
                () -> service.create(TENANT, inheritRequest(PLATFORM_ROLE_ID)));

        assertEquals(ErrorCode.TENANT_FORBIDDEN, exception.getErrorCode());
        assertTrue(exception.getMessage().contains("PLATFORM_ADMIN"),
                "错误信息必须点名是哪个角色越了界：" + exception.getMessage());
        verify(roleMapper, never()).insert(any(RoleEntity.class));
    }

    @Test
    @DisplayName("编辑角色继承 PLATFORM_ADMIN：与新建同口径，否则改一次表单就绕过去了")
    void updateCannotInheritPlatformRole() {
        authenticate(false);
        when(roleMapper.selectOne(any())).thenReturn(tenantRole(SELF_ID, "OPS_ESCALATION", 0));
        when(roleMapper.selectList(any())).thenReturn(List.of(platformRole()));

        BizException exception = assertThrows(BizException.class,
                () -> service.update(TENANT, SELF_ID, inheritRequest(PLATFORM_ROLE_ID)));

        assertEquals(ErrorCode.TENANT_FORBIDDEN, exception.getErrorCode());
        verify(roleMapper, never()).updateById(any(RoleEntity.class));
    }

    @Test
    @DisplayName("租户自己那份内置角色副本照常可继承：口径与直接授予一致，只挡平台归属")
    void tenantOwnedBuiltinRoleCopyCanBeInherited() {
        authenticate(false);
        when(roleMapper.selectList(any())).thenReturn(List.of(tenantRole(TENANT_ROLE_ID, "TENANT_ADMIN", 1)));
        stubInsertId();

        service.create(TENANT, inheritRequest(TENANT_ROLE_ID));

        ArgumentCaptor<RoleEntity> captor = ArgumentCaptor.forClass(RoleEntity.class);
        verify(roleMapper).insert(captor.capture());
        assertEquals(String.valueOf(TENANT_ROLE_ID), captor.getValue().getInheritRoleIds());
    }

    @Test
    @DisplayName("本租户的自定义角色照常继承：守卫只挡平台目录")
    void tenantCustomRoleInheritanceStillWorks() {
        authenticate(false);
        when(roleMapper.selectList(any())).thenReturn(List.of(tenantRole(TENANT_ROLE_ID, "OPS_READER", 0)));
        stubInsertId();

        service.create(TENANT, inheritRequest(TENANT_ROLE_ID));

        ArgumentCaptor<RoleEntity> captor = ArgumentCaptor.forClass(RoleEntity.class);
        verify(roleMapper).insert(captor.capture());
        assertEquals(String.valueOf(TENANT_ROLE_ID), captor.getValue().getInheritRoleIds());
    }

    @Test
    @DisplayName("平台管理员仍可继承平台角色：平台目录之间的继承是平台自己的定义权")
    void platformAdminMayInheritPlatformRole() {
        authenticate(true);
        when(roleMapper.selectList(any())).thenReturn(List.of(platformRole()));
        stubInsertId();

        service.create(TENANT, inheritRequest(PLATFORM_ROLE_ID));

        verify(roleMapper).insert(any(RoleEntity.class));
    }

    // ============================== 权限绑定 ==============================

    @Test
    @DisplayName("平台权限点绑到租户角色上：拒绝。应用命名空间一致不代表租户有权拿到这条能力")
    void bindingPlatformPermissionOntoTenantRoleIsRejected() {
        authenticate(false);
        when(roleMapper.selectOne(any())).thenReturn(tenantRole(SELF_ID, "OPS_ESCALATION", 0));
        when(permissionService.findByIds(eq(TENANT), any()))
                .thenReturn(List.of(permission(PLATFORM, "oidc-token:reveal", 1)));

        BizException exception = assertThrows(BizException.class,
                () -> service.bindPermissions(TENANT, SELF_ID, List.of(PERMISSION_ID)));

        assertEquals(ErrorCode.TENANT_FORBIDDEN, exception.getErrorCode());
        assertTrue(exception.getMessage().contains("oidc-token:reveal"),
                "错误信息必须点名是哪条权限点：" + exception.getMessage());
        verify(rolePermissionMapper, never()).insert(any(RolePermissionEntity.class));
    }

    @Test
    @DisplayName("租户自己那份内置权限点副本照常可绑：它与平台行同码，但能力范围只到本租户")
    void bindingTenantOwnBuiltinPermissionCopyIsAllowed() {
        authenticate(false);
        when(roleMapper.selectOne(any())).thenReturn(tenantRole(SELF_ID, "OPS_READER", 0));
        when(permissionService.findByIds(eq(TENANT), any()))
                .thenReturn(List.of(permission(TENANT, "user:read", 1)));

        service.bindPermissions(TENANT, SELF_ID, List.of(PERMISSION_ID));

        verify(rolePermissionMapper).insert(any(RolePermissionEntity.class));
    }

    // ============================== 成员数口径 ==============================

    @Test
    @DisplayName("租户看平台角色的成员数只数本租户的绑定，不泄漏全平台绑定规模")
    void memberCountIsTenantScopedForTenantCaller() {
        when(roleMapper.selectOne(any())).thenReturn(platformRole());
        when(subjectRoleMapper.selectCount(any())).thenReturn(2L);

        RoleVO vo = service.get(TENANT, PLATFORM_ROLE_ID);

        assertEquals(2L, vo.getMemberCount().longValue());
        assertTrue(memberCountSql().contains("tenant_id = ?"),
                "展示口径必须带租户等值条件，否则任何租户都能读出 PLATFORM_ADMIN 在全平台的成员数");
    }

    @Test
    @DisplayName("平台口径（tenant_id = 0）看平台角色才是全平台成员数")
    void memberCountIsPlatformWideForPlatformCaller() {
        when(roleMapper.selectOne(any())).thenReturn(platformRole());
        when(subjectRoleMapper.selectCount(any())).thenReturn(9L);

        RoleVO vo = service.get(PLATFORM, PLATFORM_ROLE_ID);

        assertEquals(9L, vo.getMemberCount().longValue());
        assertFalse(memberCountSql().contains("tenant_id"),
                "平台管理员看平台目录时要的是全平台规模，这里不该出现租户条件");
    }

    @Test
    @DisplayName("上限判定恒定按租户等值计数，平台租户也不例外")
    void memberCapCountIsAlwaysTenantScoped() {
        when(subjectRoleMapper.selectCount(any())).thenReturn(3L);

        assertEquals(3L, service.countActiveMembersInTenant(TENANT, PLATFORM_ROLE_ID));
        assertTrue(memberCountSql().contains("tenant_id = ?"));

        assertEquals(3L, service.countActiveMembersInTenant(PLATFORM, PLATFORM_ROLE_ID));
        assertTrue(memberCountSql().contains("tenant_id = ?"),
                "max_members 是租户内的容量，平台租户授予时同样只数平台自己那一份绑定");
    }

    // ============================== 桩与断言辅助 ==============================

    @SuppressWarnings("unchecked")
    private String memberCountSql() {
        ArgumentCaptor<LambdaQueryWrapper<SubjectRoleEntity>> captor =
                ArgumentCaptor.forClass(LambdaQueryWrapper.class);
        verify(subjectRoleMapper, atLeastOnce()).selectCount(captor.capture());
        return captor.getValue().getTargetSql();
    }

    private void stubInsertId() {
        when(roleMapper.insert(any(RoleEntity.class))).thenAnswer(invocation -> {
            invocation.getArgument(0, RoleEntity.class).setId(SELF_ID);
            return 1;
        });
    }

    private static RoleSaveRequest inheritRequest(Long inheritRoleId) {
        RoleSaveRequest request = new RoleSaveRequest();
        request.setCode("OPS_ESCALATION");
        request.setName("运维提权");
        request.setInheritRoleIds(List.of(inheritRoleId));
        return request;
    }

    private static RoleEntity platformRole() {
        return role(PLATFORM_ROLE_ID, "PLATFORM_ADMIN", PLATFORM, 1);
    }

    private static RoleEntity tenantRole(Long id, String code, int systemBuiltin) {
        return role(id, code, TENANT, systemBuiltin);
    }

    private static RoleEntity role(Long id, String code, Long tenantId, int systemBuiltin) {
        return RoleEntity.builder()
                .id(id)
                .tenantId(tenantId)
                .code(code)
                .name(code)
                .type(RoleService.TYPE_SYSTEM)
                .scopeType("TENANT")
                .appId(AppScopes.PLATFORM_APP_ID)
                .systemBuiltin(systemBuiltin)
                .maxMembers(0)
                .reviewIntervalDays(0)
                .riskLevel("HIGH")
                .status(RoleService.STATUS_ACTIVE)
                .build();
    }

    private static PermissionEntity permission(Long tenantId, String code, int systemBuiltin) {
        return PermissionEntity.builder()
                .id(PERMISSION_ID)
                .tenantId(tenantId)
                .code(code)
                .name(code)
                .appId(AppScopes.PLATFORM_APP_ID)
                .systemBuiltin(systemBuiltin)
                .riskLevel("HIGH")
                .status(PermissionService.STATUS_ACTIVE)
                .build();
    }

    private void authenticate(boolean platformAdmin) {
        UserPrincipal principal = UserPrincipal.builder()
                .id(9L)
                .tenantId(TENANT)
                .username("tenant-admin")
                .status("ACTIVE")
                .principalType(UserPrincipal.TYPE_USER)
                .platformAdmin(platformAdmin)
                .tenantAdmin(true)
                .build();
        SecurityContextHolder.getContext().setAuthentication(
                UsernamePasswordAuthenticationToken.authenticated(principal, null, principal.getAuthorities()));
    }
}