package com.nexusiam.identity.service;

import com.baomidou.mybatisplus.core.MybatisConfiguration;
import com.baomidou.mybatisplus.core.metadata.TableInfoHelper;
import com.nexusiam.audit.AuditService;
import com.nexusiam.authz.entity.RoleEntity;
import com.nexusiam.authz.entity.SubjectRoleEntity;
import com.nexusiam.authz.mapper.SubjectRoleMapper;
import com.nexusiam.authz.service.RoleService;
import com.nexusiam.authz.service.SubjectRoleService;
import com.nexusiam.authz.support.AuthzCache;
import com.nexusiam.authz.support.AuthzCacheInvalidator;
import com.nexusiam.authz.support.SubjectScopeResolver;
import com.nexusiam.common.api.BizException;
import com.nexusiam.common.api.ErrorCode;
import com.nexusiam.common.event.IdentityEventPublisher;
import com.nexusiam.common.security.SecurityUtils;
import com.nexusiam.common.tenant.TenantContext;
import com.nexusiam.crypto.PasswordHasher;
import com.nexusiam.identity.dto.UserUpdateRequest;
import com.nexusiam.identity.entity.UserEntity;
import com.nexusiam.identity.entity.UserOrgEntity;
import com.nexusiam.identity.mapper.CredentialMapper;
import com.nexusiam.identity.mapper.GroupMemberMapper;
import com.nexusiam.identity.mapper.OrgMapper;
import com.nexusiam.identity.mapper.PasswordHistoryMapper;
import com.nexusiam.identity.mapper.UserMapper;
import com.nexusiam.identity.mapper.UserOrgMapper;
import com.nexusiam.identity.principal.UserPrincipal;
import com.nexusiam.identity.spi.UserDirectoryPort;
import com.nexusiam.identity.support.UserStatusFlow;
import com.nexusiam.session.impl.RedisLockSupport;
import org.apache.ibatis.builder.MapperBuilderAssistant;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Nested;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.ObjectProvider;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.transaction.PlatformTransactionManager;
import org.springframework.transaction.support.TransactionTemplate;

import java.util.List;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertDoesNotThrow;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyLong;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

/**
 * 「平台管理员账号只能由平台管理员操作」这条边界的两个方向。
 *
 * <p>需要拦截的链路：{@code PLATFORM_ADMIN} 的跨租户能力来自
 * {@code TenantContext.PLATFORM_TENANT_ID} 上的角色绑定，<b>与账号行所属租户无关</b>；
 * 而租户内的用户写路径（{@code UserService#requireUser}、{@code PasswordService#requireUser}）
 * 只按 {@code tenant_id} 过滤。因此与平台管理员同租户的 {@code TENANT_ADMIN} 取得其 id 后，
 * 即可重置口令、修改邮箱（再走忘记密码）或删除账号，最终取得全平台权限。</p>
 *
 * <p>另一方向同样重要：放行必须实际放行。引入 {@code requireCanOperatePlatformAdmin} 后，
 * 对普通用户的全部写操作必须正常完成，否则用户管理页整体变为只读。</p>
 *
 * <p>判定口径同样在此固定：{@code is_platform_admin} 为 {@code null} / {@code 0} 的行不是防护对象，
 * 拦截这类行只会产生无关故障（同步进来的账号与存量数据中该标志可能为空）。</p>
 */
class PlatformAdminAccountGuardTest {

    private static final Long TENANT = 7L;

    /** 目标账号：{@code nxi_user.is_platform_admin = 1}。 */
    private static final Long PLATFORM_ADMIN_ID = 99L;

    /** 目标账号：普通用户，标志为 0 / null。 */
    private static final Long ORDINARY_ID = 31L;

    private static final Long ROLE_ID = 500L;

    private UserMapper userMapper;
    private UserOrgMapper userOrgMapper;
    private GroupMemberMapper groupMemberMapper;
    private UserService userService;

    /** Lambda 条件与更新包装器都要即时解析列名，脱离 Spring/MyBatis 时需手工初始化表元数据缓存。 */
    @BeforeAll
    static void initMybatisPlusTableInfo() {
        MapperBuilderAssistant assistant = new MapperBuilderAssistant(new MybatisConfiguration(), "");
        TableInfoHelper.initTableInfo(assistant, UserEntity.class);
        TableInfoHelper.initTableInfo(assistant, UserOrgEntity.class);
        TableInfoHelper.initTableInfo(assistant, SubjectRoleEntity.class);
        TableInfoHelper.initTableInfo(assistant, RoleEntity.class);
    }

    @BeforeEach
    void setUp() {
        userMapper = mock(UserMapper.class);
        userOrgMapper = mock(UserOrgMapper.class);
        groupMemberMapper = mock(GroupMemberMapper.class);
        userService = new UserService(userMapper, userOrgMapper, mock(OrgMapper.class),
                groupMemberMapper, mock(OrgService.class), mock(UserAttributeService.class),
                mock(PasswordService.class), mock(PasswordPolicyService.class), mock(TenantService.class),
                mock(AuditService.class), mock(IdentityEventPublisher.class),
                new TransactionTemplate(mock(PlatformTransactionManager.class)),
                mock(SubjectRoleService.class), new AuthzCacheInvalidator(mock(AuthzCache.class)));
    }

    @AfterEach
    void clearContexts() {
        // surefire 复用同一个 JVM 与同一条线程：任何一处泄漏都会让后面的用例莫名其妙地变成管理员
        SecurityContextHolder.clearContext();
        TenantContext.clear();
    }

    // ============================== 守卫本身 ==============================

    @Nested
    @DisplayName("requireCanOperatePlatformAdmin 的判定矩阵")
    class GuardMatrix {

        @Test
        @DisplayName("租户管理员操作平台管理员账号：拒绝")
        void tenantAdminMayNotTouchAPlatformAdminAccount() {
            loginAs(TENANT, true, false);

            BizException e = assertThrows(BizException.class,
                    () -> SecurityUtils.requireCanOperatePlatformAdmin(1));

            assertEquals(ErrorCode.FORBIDDEN, e.getErrorCode());
        }

        @Test
        @DisplayName("拒绝没有安全上下文（无主体的内部流程）默认：不可达的是放行，不是拦截")
        void anonymousCallerIsDenied() {
            BizException e = assertThrows(BizException.class,
                    () -> SecurityUtils.requireCanOperatePlatformAdmin(1));

            assertEquals(ErrorCode.FORBIDDEN, e.getErrorCode(),
                    "没有主体又没有 TenantContext 平台身份时，默认必须是拒绝");
        }

        @Test
        @DisplayName("平台管理员操作平台管理员账号：放行")
        void platformAdminMayTouchAPlatformAdminAccount() {
            loginAs(TenantContext.PLATFORM_TENANT_ID, true, true);

            assertDoesNotThrow(() -> SecurityUtils.requireCanOperatePlatformAdmin(1));
        }

        @Test
        @DisplayName("目标不是平台管理员时一律放行，null 也不拦")
        void nonPlatformAdminTargetsAreNeverBlocked() {
            loginAs(TENANT, true, false);

            assertDoesNotThrow(() -> SecurityUtils.requireCanOperatePlatformAdmin(0));
            assertDoesNotThrow(() -> SecurityUtils.requireCanOperatePlatformAdmin(null));
        }
    }

    // ============================== 口令重置 ==============================

    @Nested
    @DisplayName("PasswordService.adminResetPassword")
    class AdminResetPassword {

        private UserMapper mapper;
        private PasswordPolicyService policyService;
        private PasswordService passwordService;

        @BeforeEach
        void setUp() {
            mapper = mock(UserMapper.class);
            policyService = mock(PasswordPolicyService.class);
            passwordService = new PasswordService(mock(CredentialMapper.class),
                    mock(PasswordHistoryMapper.class), mapper, mock(PasswordHasher.class), policyService,
                    mock(AuditService.class), mock(IdentityEventPublisher.class));
        }

        @Test
        @DisplayName("租户管理员重置平台管理员口令：拒绝，且什么都没写")
        void deniedBeforeAnyWrite() {
            loginAs(TENANT, true, false);
            when(mapper.selectOne(any())).thenReturn(platformAdmin());

            BizException e = assertThrows(BizException.class,
                    () -> passwordService.adminResetPassword(TENANT, PLATFORM_ADMIN_ID, "Nexusiam@2026",
                            false, "tenant-admin", "test"));

            assertEquals(ErrorCode.FORBIDDEN, e.getErrorCode());
            verify(mapper, never()).updateById(any(UserEntity.class));
            verify(policyService, never()).validateForUser(anyLong(), anyLong(), anyString(), anyString());
        }

        @Test
        @DisplayName("同样调用对普通用户仍生效：守卫不得把整条路径变成只读")
        void allowedForOrdinaryTargets() {
            loginAs(TENANT, true, false);
            when(mapper.selectOne(any())).thenReturn(ordinaryUser(UserStatusFlow.ACTIVE));
            // 进入策略校验即表示守卫已放行；返回策略错误可避免为执行完整 store() 铺设十余个桩
            when(policyService.validateForUser(anyLong(), anyLong(), anyString(), anyString()))
                    .thenReturn(List.of("口令太短"));

            BizException e = assertThrows(BizException.class,
                    () -> passwordService.adminResetPassword(TENANT, ORDINARY_ID, "short",
                            false, "tenant-admin", "test"));

            assertEquals(ErrorCode.PASSWORD_POLICY_VIOLATION, e.getErrorCode(),
                    "到这里应该是策略拦的，不是守卫拦的");
        }
    }

    // ============================== 用户写路径 ==============================

    @Nested
    @DisplayName("UserService 的写路径")
    class UserWritePaths {

        @Test
        @DisplayName("改资料（改邮箱是接管路径）：拒绝且不落任何写")
        void updateIsDenied() {
            loginAs(TENANT, true, false);
            when(userMapper.selectOne(any())).thenReturn(platformAdmin());

            BizException e = assertThrows(BizException.class,
                    () -> userService.update(TENANT, PLATFORM_ADMIN_ID, new UserUpdateRequest()));

            assertEquals(ErrorCode.FORBIDDEN, e.getErrorCode());
            verify(userMapper, never()).updateById(any(UserEntity.class));
        }

        @Test
        @DisplayName("启停 / 解锁 / 删除：三条都拒绝")
        void lifecyclePathsAreDenied() {
            loginAs(TENANT, true, false);
            when(userMapper.selectOne(any())).thenReturn(platformAdmin());

            assertEquals(ErrorCode.FORBIDDEN, assertThrows(BizException.class,
                    () -> userService.changeStatus(TENANT, PLATFORM_ADMIN_ID, UserStatusFlow.SUSPENDED,
                            "test", "tenant-admin")).getErrorCode());
            assertEquals(ErrorCode.FORBIDDEN, assertThrows(BizException.class,
                    () -> userService.unlock(TENANT, PLATFORM_ADMIN_ID)).getErrorCode());
            assertEquals(ErrorCode.FORBIDDEN, assertThrows(BizException.class,
                    () -> userService.delete(TENANT, PLATFORM_ADMIN_ID, true, "test")).getErrorCode());

            verify(userMapper, never()).updateById(any(UserEntity.class));
            verify(userOrgMapper, never()).delete(any());
        }

        @Test
        @DisplayName("改组织归属：拒绝，且一行关系都没动")
        void bindOrgsIsDenied() {
            loginAs(TENANT, true, false);
            when(userMapper.selectOne(any())).thenReturn(platformAdmin());

            BizException e = assertThrows(BizException.class,
                    () -> userService.bindOrgs(TENANT, PLATFORM_ADMIN_ID, List.of(), null));

            assertEquals(ErrorCode.FORBIDDEN, e.getErrorCode());
            verify(userOrgMapper, never()).delete(any());
        }

        @Test
        @DisplayName("同一批调用作用于普通用户时全部保持不变：守卫不误伤")
        void ordinaryTargetsAreUnaffected() {
            loginAs(TENANT, true, false);
            when(userMapper.selectOne(any())).thenReturn(ordinaryUser(UserStatusFlow.ACTIVE));

            assertDoesNotThrow(() -> userService.changeStatus(TENANT, ORDINARY_ID,
                    UserStatusFlow.SUSPENDED, "test", "tenant-admin"));
            // ACTIVE 且没有 locked_until：走到「未处于锁定状态」这句业务判断，说明已经过守卫
            assertEquals(ErrorCode.OPERATION_NOT_ALLOWED, assertThrows(BizException.class,
                    () -> userService.unlock(TENANT, ORDINARY_ID)).getErrorCode());
            assertDoesNotThrow(() -> userService.bindOrgs(TENANT, ORDINARY_ID, List.of(), null));
        }

        @Test
        @DisplayName("标志为 null 的历史账号不属于防护对象")
        void nullFlagIsNotGuarded() {
            loginAs(TENANT, true, false);
            UserEntity legacy = ordinaryUser(UserStatusFlow.ACTIVE);
            legacy.setIsPlatformAdmin(null);
            when(userMapper.selectOne(any())).thenReturn(legacy);

            assertDoesNotThrow(() -> userService.changeStatus(TENANT, ORDINARY_ID,
                    UserStatusFlow.SUSPENDED, "test", "tenant-admin"));
        }
    }

    // ============================== 角色授予 ==============================

    @Nested
    @DisplayName("SubjectRoleService.grant 对平台内置角色")
    class GrantPlatformCatalogRole {

        private RoleService roleService;
        private SubjectRoleMapper subjectRoleMapper;
        private SubjectRoleService subjectRoleService;

        @BeforeEach
        @SuppressWarnings("unchecked")
        void setUp() {
            roleService = mock(RoleService.class);
            subjectRoleMapper = mock(SubjectRoleMapper.class);
            ObjectProvider<UserDirectoryPort> directoryPorts = mock(ObjectProvider.class);
            subjectRoleService = new SubjectRoleService(subjectRoleMapper, roleService,
                    mock(SubjectScopeResolver.class), new AuthzCacheInvalidator(mock(AuthzCache.class)),
                    mock(AuditService.class),
                    mock(IdentityEventPublisher.class), directoryPorts, mock(RedisLockSupport.class));
        }

        @Test
        @DisplayName("租户管理员授予 tenant_id=0 的内置角色：拒绝")
        void denied() {
            loginAs(TENANT, true, false);
            when(roleService.requireGrantableRole(eq(TENANT), eq(ROLE_ID)))
                    .thenReturn(role(0L, "PLATFORM_ADMIN"));

            BizException e = assertThrows(BizException.class, () -> subjectRoleService.grant(
                    TENANT, "USER", ORDINARY_ID, ROLE_ID, null, "MANUAL",
                    null, null, null, "test", "tenant-admin", true));

            assertEquals(ErrorCode.FORBIDDEN, e.getErrorCode());
            verify(subjectRoleMapper, never()).insert(any(SubjectRoleEntity.class));
        }

        @Test
        @DisplayName("授予本租户自己的角色副本：放行（播种与日常授权走的就是这条路）")
        void tenantOwnedRoleIsAllowed() {
            loginAs(TENANT, true, false);
            when(roleService.requireGrantableRole(eq(TENANT), eq(ROLE_ID)))
                    .thenReturn(role(TENANT, "TENANT_ADMIN"));
            when(subjectRoleMapper.selectOne(any())).thenReturn(null);

            assertDoesNotThrow(() -> subjectRoleService.grant(
                    TENANT, "USER", ORDINARY_ID, ROLE_ID, null, "MANUAL",
                    null, null, null, "test", "tenant-admin", true));
            verify(subjectRoleMapper).insert(any(SubjectRoleEntity.class));
        }

        @Test
        @DisplayName("平台管理员本人授予平台内置角色：放行")
        void platformAdminMayGrant() {
            loginAs(TenantContext.PLATFORM_TENANT_ID, true, true);
            when(roleService.requireGrantableRole(eq(TENANT), eq(ROLE_ID)))
                    .thenReturn(role(0L, "PLATFORM_ADMIN"));
            when(subjectRoleMapper.selectOne(any())).thenReturn(null);

            assertDoesNotThrow(() -> subjectRoleService.grant(
                    TENANT, "USER", ORDINARY_ID, ROLE_ID, null, "MANUAL",
                    null, null, null, "ops", "platform-admin", true));
        }
    }

    // ============================== 夹具 ==============================

    private static UserEntity platformAdmin() {
        UserEntity user = ordinaryUser(UserStatusFlow.ACTIVE);
        user.setId(PLATFORM_ADMIN_ID);
        user.setIsPlatformAdmin(1);
        user.setUsername("admin");
        return user;
    }

    private static UserEntity ordinaryUser(String status) {
        UserEntity user = new UserEntity();
        user.setId(ORDINARY_ID);
        user.setTenantId(TENANT);
        user.setUsername("zhangsan");
        user.setStatus(status);
        user.setIsPlatformAdmin(0);
        return user;
    }

    private static RoleEntity role(Long tenantId, String code) {
        return RoleEntity.builder()
                .id(ROLE_ID)
                .tenantId(tenantId)
                .code(code)
                .status("ACTIVE")
                .build();
    }

    private static void loginAs(Long tenantId, boolean tenantAdmin, boolean platformAdmin) {
        UserPrincipal principal = UserPrincipal.builder()
                .id(1L)
                .tenantId(tenantId)
                .username(platformAdmin ? "ops" : "tenant-admin")
                .principalType(UserPrincipal.TYPE_USER)
                .status(UserStatusFlow.ACTIVE)
                .tenantAdmin(tenantAdmin)
                .platformAdmin(platformAdmin)
                .build();
        SecurityContextHolder.getContext().setAuthentication(
                new UsernamePasswordAuthenticationToken(principal, null, List.of()));
    }
}
