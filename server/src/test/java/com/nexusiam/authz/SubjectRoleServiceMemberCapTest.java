package com.nexusiam.authz;

import com.baomidou.mybatisplus.core.MybatisConfiguration;
import com.baomidou.mybatisplus.core.metadata.TableInfoHelper;
import com.nexusiam.audit.AuditService;
import com.nexusiam.authz.entity.RoleEntity;
import com.nexusiam.authz.entity.SubjectRoleEntity;
import com.nexusiam.authz.mapper.SubjectRoleMapper;
import com.nexusiam.authz.service.RoleService;
import com.nexusiam.authz.service.SubjectRoleService;
import com.nexusiam.authz.support.AppScopes;
import com.nexusiam.authz.support.AuthzCache;
import com.nexusiam.authz.support.AuthzCacheInvalidator;
import com.nexusiam.authz.support.SubjectScopeResolver;
import com.nexusiam.common.api.BizException;
import com.nexusiam.common.api.ErrorCode;
import com.nexusiam.common.event.IdentityEventPublisher;
import com.nexusiam.common.tenant.TenantContext;
import com.nexusiam.identity.principal.UserPrincipal;
import com.nexusiam.identity.spi.UserDirectoryPort;
import com.nexusiam.session.impl.RedisLockSupport;
import org.apache.ibatis.builder.MapperBuilderAssistant;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.ObjectProvider;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.core.context.SecurityContextHolder;

import java.time.LocalDateTime;
import java.util.List;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

/**
 * {@code max_members} 是租户内的容量，不是全平台配额（纯 Mockito，无 Spring 上下文/DB/Redis）。
 *
 * <p>平台角色被多个租户共用，上限判定若走展示口径的跨租户计数，别的租户把名额用满就会让本租户
 * 一个人都加不进去，报的还是「角色成员数已达上限」。</p>
 */
class SubjectRoleServiceMemberCapTest {

    private static final Long TENANT = 7L;
    private static final Long PLATFORM = TenantContext.PLATFORM_TENANT_ID;
    private static final Long ROLE_ID = 500L;
    private static final Long USER_ID = 1L;
    private static final Long BINDING_ID = 999L;
    private static final Long TICKET_ID = 4200L;

    private SubjectRoleMapper subjectRoleMapper;
    private RoleService roleService;
    private AuthzCache authzCache;
    private SubjectRoleService service;

    /** Lambda 条件构造器即时解析列名，脱离 Spring/MyBatis 时需手工初始化表元数据缓存。 */
    @BeforeAll
    static void initMybatisPlusTableInfo() {
        MapperBuilderAssistant assistant = new MapperBuilderAssistant(new MybatisConfiguration(), "");
        TableInfoHelper.initTableInfo(assistant, SubjectRoleEntity.class);
        TableInfoHelper.initTableInfo(assistant, RoleEntity.class);
    }

    @BeforeEach
    @SuppressWarnings("unchecked")
    void setUp() {
        subjectRoleMapper = mock(SubjectRoleMapper.class);
        roleService = mock(RoleService.class);
        authzCache = mock(AuthzCache.class);
        ObjectProvider<UserDirectoryPort> directoryPort = mock(ObjectProvider.class);
        when(directoryPort.getIfAvailable()).thenReturn(null);
        service = new SubjectRoleService(subjectRoleMapper, roleService, mock(SubjectScopeResolver.class),
                new AuthzCacheInvalidator(authzCache), mock(AuditService.class),
                mock(IdentityEventPublisher.class), directoryPort, mock(RedisLockSupport.class));
        when(roleService.expandRoles(any(), any())).thenReturn(List.of());
        when(subjectRoleMapper.selectOne(any())).thenReturn(null);
        when(subjectRoleMapper.insert(any(SubjectRoleEntity.class))).thenAnswer(invocation -> {
            invocation.getArgument(0, SubjectRoleEntity.class).setId(BINDING_ID);
            return 1;
        });
    }

    @AfterEach
    void tearDown() {
        SecurityContextHolder.clearContext();
        TenantContext.clear();
    }

    @Test
    @DisplayName("上限判定只数授予租户自己的绑定，不走跨租户的展示口径")
    void capCountsOnlyTheGrantingTenantsBindings() {
        when(roleService.requireGrantableRole(TENANT, ROLE_ID)).thenReturn(role(TENANT, 3));
        when(roleService.countActiveMembersInTenant(TENANT, ROLE_ID)).thenReturn(2L);

        Long id = service.grant(TENANT, "USER", USER_ID, ROLE_ID, null, "MANUAL",
                null, null, TICKET_ID, "项目需要", "admin", false);

        assertEquals(BINDING_ID, id);
        verify(roleService).countActiveMembersInTenant(TENANT, ROLE_ID);
        verify(roleService, never()).countActiveMembers(any(), any());
    }

    @Test
    @DisplayName("拒绝本租户名额用满才：达到上限时一行都不写")
    void capRejectsWhenTheGrantingTenantReachesTheLimit() {
        when(roleService.requireGrantableRole(TENANT, ROLE_ID)).thenReturn(role(TENANT, 3));
        when(roleService.countActiveMembersInTenant(TENANT, ROLE_ID)).thenReturn(3L);

        BizException exception = assertThrows(BizException.class, () -> service.grant(TENANT, "USER", USER_ID,
                ROLE_ID, null, "MANUAL", null, null, TICKET_ID, "项目需要", "admin", false));

        assertEquals(ErrorCode.OPERATION_NOT_ALLOWED, exception.getErrorCode());
        assertTrue(exception.getMessage().contains("上限"), exception.getMessage());
        verify(subjectRoleMapper, never()).insert(any(SubjectRoleEntity.class));
    }

    @Test
    @DisplayName("平台共用角色的上限不是全平台配额：其他租户用满 99 个名额也不阻止本租户授予")
    void platformSharedRoleCapIsNotAGlobalQuota() {
        authenticatePlatformAdmin();
        when(roleService.requireGrantableRole(TENANT, ROLE_ID)).thenReturn(role(PLATFORM, 2));
        when(roleService.countActiveMembers(any(), any())).thenReturn(99L);
        when(roleService.countActiveMembersInTenant(TENANT, ROLE_ID)).thenReturn(1L);

        Long id = service.grant(TENANT, "USER", USER_ID, ROLE_ID, null, "MANUAL",
                null, null, TICKET_ID, "平台共用角色", "platform", false);

        assertEquals(BINDING_ID, id);
        verify(roleService).countActiveMembersInTenant(TENANT, ROLE_ID);
        verify(roleService, never()).countActiveMembers(any(), any());
    }

    @Test
    @DisplayName("续期已生效的绑定不重新占名额，上限判定根本不触发")
    void renewingAnActiveBindingDoesNotRecountMembers() {
        when(roleService.requireGrantableRole(TENANT, ROLE_ID)).thenReturn(role(TENANT, 1));
        when(subjectRoleMapper.selectOne(any())).thenReturn(activeBinding());
        when(subjectRoleMapper.update(any(), any())).thenReturn(1);

        Long id = service.grant(TENANT, "USER", USER_ID, ROLE_ID, null, "MANUAL",
                null, LocalDateTime.now().plusDays(1), TICKET_ID, "续期", "admin", false);

        assertEquals(BINDING_ID, id);
        verify(roleService, never()).countActiveMembersInTenant(any(), any());
        verify(subjectRoleMapper, never()).insert(any(SubjectRoleEntity.class));
    }

    @Test
    @DisplayName("max_members 为 0 表示不限名额，不做任何计数")
    void zeroMaxMembersMeansNoCap() {
        when(roleService.requireGrantableRole(TENANT, ROLE_ID)).thenReturn(role(TENANT, 0));

        service.grant(TENANT, "USER", USER_ID, ROLE_ID, null, "MANUAL",
                null, null, TICKET_ID, "不限名额", "admin", false);

        verify(roleService, never()).countActiveMembersInTenant(any(), any());
        verify(subjectRoleMapper).insert(any(SubjectRoleEntity.class));
    }

    // ============================== 桩辅助 ==============================

    private static RoleEntity role(Long ownerTenantId, int maxMembers) {
        return RoleEntity.builder()
                .id(ROLE_ID)
                .tenantId(ownerTenantId)
                .code("PAYMENT_APPROVER")
                .name("付款审批")
                .type(RoleService.TYPE_SYSTEM)
                .scopeType("TENANT")
                .appId(AppScopes.PLATFORM_APP_ID)
                .systemBuiltin(1)
                .maxMembers(maxMembers)
                .riskLevel("HIGH")
                .status(RoleService.STATUS_ACTIVE)
                .build();
    }

    private static SubjectRoleEntity activeBinding() {
        return SubjectRoleEntity.builder()
                .id(BINDING_ID)
                .tenantId(TENANT)
                .subjectType("USER")
                .subjectId(USER_ID)
                .roleId(ROLE_ID)
                .source("MANUAL")
                .grantTicketId(TICKET_ID)
                .effectiveAt(LocalDateTime.now().minusDays(1))
                .status(SubjectRoleService.STATUS_ACTIVE)
                .build();
    }

    private void authenticatePlatformAdmin() {
        UserPrincipal principal = UserPrincipal.builder()
                .id(9L)
                .tenantId(TENANT)
                .username("platform-admin")
                .status("ACTIVE")
                .principalType(UserPrincipal.TYPE_USER)
                .platformAdmin(true)
                .tenantAdmin(true)
                .build();
        SecurityContextHolder.getContext().setAuthentication(
                UsernamePasswordAuthenticationToken.authenticated(principal, null, principal.getAuthorities()));
    }
}