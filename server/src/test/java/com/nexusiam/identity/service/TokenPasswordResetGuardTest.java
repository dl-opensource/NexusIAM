package com.nexusiam.identity.service;

import com.baomidou.mybatisplus.core.MybatisConfiguration;
import com.baomidou.mybatisplus.core.metadata.TableInfoHelper;
import com.nexusiam.audit.AuditService;
import com.nexusiam.common.api.BizException;
import com.nexusiam.common.api.ErrorCode;
import com.nexusiam.common.event.IdentityEventPublisher;
import com.nexusiam.common.tenant.TenantContext;
import com.nexusiam.crypto.PasswordHasher;
import com.nexusiam.identity.entity.CredentialEntity;
import com.nexusiam.identity.entity.PasswordHistoryEntity;
import com.nexusiam.identity.entity.UserEntity;
import com.nexusiam.identity.mapper.CredentialMapper;
import com.nexusiam.identity.mapper.PasswordHistoryMapper;
import com.nexusiam.identity.mapper.UserMapper;
import com.nexusiam.identity.principal.UserPrincipal;
import com.nexusiam.identity.support.UserStatusFlow;
import org.apache.ibatis.builder.MapperBuilderAssistant;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.core.context.SecurityContextHolder;

import java.util.List;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyLong;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

/**
 * 凭令牌改密（{@code resetPasswordByUser}）也要过「平台管理员只能由平台管理员操作」这道守卫。
 *
 * <p>该路径匿名可达：{@code POST /api/v1/one-time-tokens/password-reset} 核销令牌后直接调用它。
 * 守卫只写在签发侧不足：令牌若从其它来源流出（存量令牌、跨类型误用、新增的签发入口），
 * 核销侧即成为绕过 {@code adminResetPassword} 的入口。口令重置是接管账号最直接的步骤。</p>
 *
 * <p>守卫只在<b>有登录主体</b>时生效，该行为是设计约束而非漏洞：找回密码与首登强制改密
 * 提交新口令时用户仍是匿名的（{@code SecurityConfig.PUBLIC_PATHS} 明确放行
 * {@code /api/v1/auth/password/change}），令牌与票据本身即本人的身份证明。无条件拦截会使
 * 引导创建的平台管理员无法设置首个口令，纯净库首次启动即无法登录平台。</p>
 */
class TokenPasswordResetGuardTest {

    private static final Long TENANT = 7L;
    private static final Long PLATFORM_ADMIN_ID = 99L;
    private static final Long ORDINARY_ID = 31L;
    private static final String NEW_PASSWORD = "Nexusiam@2026";

    private UserMapper userMapper;
    private CredentialMapper credentialMapper;
    private PasswordHistoryMapper historyMapper;
    private PasswordPolicyService policyService;
    private PasswordService passwordService;

    @BeforeAll
    static void initMybatisPlusTableInfo() {
        MapperBuilderAssistant assistant = new MapperBuilderAssistant(new MybatisConfiguration(), "");
        TableInfoHelper.initTableInfo(assistant, UserEntity.class);
    }

    @BeforeEach
    void setUp() {
        userMapper = mock(UserMapper.class);
        credentialMapper = mock(CredentialMapper.class);
        historyMapper = mock(PasswordHistoryMapper.class);
        policyService = mock(PasswordPolicyService.class);
        passwordService = new PasswordService(credentialMapper, historyMapper, userMapper,
                mock(PasswordHasher.class), policyService, mock(AuditService.class),
                mock(IdentityEventPublisher.class));
    }

    @AfterEach
    void clearContexts() {
        SecurityContextHolder.clearContext();
        TenantContext.clear();
    }

    @Test
    @DisplayName("租户管理员凭令牌重置平台管理员口令：拒绝，且口令、历史、用户行一个字都没写")
    void tenantAdminIsDeniedBeforeAnyWrite() {
        loginAs(true, false);
        when(userMapper.selectOne(any())).thenReturn(platformAdmin());

        BizException e = assertThrows(BizException.class,
                () -> passwordService.resetPasswordByUser(TENANT, PLATFORM_ADMIN_ID, NEW_PASSWORD));

        assertEquals(ErrorCode.FORBIDDEN, e.getErrorCode());
        verify(policyService, never()).validateForUser(anyLong(), anyLong(), anyString(), anyString());
        verify(credentialMapper, never()).insert(any(CredentialEntity.class));
        verify(credentialMapper, never()).updateById(any(CredentialEntity.class));
        verify(historyMapper, never()).insert(any(PasswordHistoryEntity.class));
        verify(userMapper, never()).updateById(any(UserEntity.class));
    }

    @Test
    @DisplayName("同一调用作用于普通用户时仍生效：守卫不得把找回密码整条路径变成只读")
    void ordinaryTargetPassesTheGuard() {
        loginAs(true, false);
        when(userMapper.selectOne(any())).thenReturn(ordinaryUser());
        // 进入策略校验即表示守卫已放行；返回策略错误可避免为执行完整 store() 铺设十余个桩
        when(policyService.validateForUser(anyLong(), anyLong(), anyString(), anyString()))
                .thenReturn(List.of("口令太短"));

        BizException e = assertThrows(BizException.class,
                () -> passwordService.resetPasswordByUser(TENANT, ORDINARY_ID, "short"));

        assertEquals(ErrorCode.PASSWORD_POLICY_VIOLATION, e.getErrorCode(),
                "到这里应该是策略拦的，不是守卫拦的");
    }

    @Test
    @DisplayName("平台管理员本人凭令牌重置平台管理员口令：放行")
    void platformAdminCallerPassesTheGuard() {
        loginAs(true, true);
        when(userMapper.selectOne(any())).thenReturn(platformAdmin());
        when(policyService.validateForUser(anyLong(), anyLong(), anyString(), anyString()))
                .thenReturn(List.of("口令太短"));

        assertEquals(ErrorCode.PASSWORD_POLICY_VIOLATION, assertThrows(BizException.class,
                () -> passwordService.resetPasswordByUser(TENANT, PLATFORM_ADMIN_ID, "short")).getErrorCode());
    }

    @Test
    @DisplayName("无主体的匿名自助（找回密码 / 首登强制改密）不被守卫打断：令牌就是本人的身份证明")
    void anonymousSelfServiceIsNotBlocked() {
        SecurityContextHolder.clearContext();
        when(userMapper.selectOne(any())).thenReturn(platformAdmin());
        when(policyService.validateForUser(anyLong(), anyLong(), anyString(), anyString()))
                .thenReturn(List.of("口令太短"));

        assertEquals(ErrorCode.PASSWORD_POLICY_VIOLATION, assertThrows(BizException.class,
                () -> passwordService.resetPasswordByUser(TENANT, PLATFORM_ADMIN_ID, "short")).getErrorCode(),
                "无条件拦截会让引导出来的平台管理员永远设不上首个口令");
    }

    @Test
    @DisplayName("is_platform_admin 为 null 的历史账号不属于防护对象")
    void nullFlagIsNotGuarded() {
        loginAs(true, false);
        UserEntity legacy = ordinaryUser();
        legacy.setIsPlatformAdmin(null);
        when(userMapper.selectOne(any())).thenReturn(legacy);
        when(policyService.validateForUser(anyLong(), anyLong(), anyString(), anyString()))
                .thenReturn(List.of("口令太短"));

        assertEquals(ErrorCode.PASSWORD_POLICY_VIOLATION, assertThrows(BizException.class,
                () -> passwordService.resetPasswordByUser(TENANT, ORDINARY_ID, "short")).getErrorCode());
    }

    // ============================== 夹具 ==============================

    private static UserEntity platformAdmin() {
        UserEntity user = ordinaryUser();
        user.setId(PLATFORM_ADMIN_ID);
        user.setUsername("admin");
        user.setIsPlatformAdmin(1);
        return user;
    }

    private static UserEntity ordinaryUser() {
        UserEntity user = new UserEntity();
        user.setId(ORDINARY_ID);
        user.setTenantId(TENANT);
        user.setUsername("zhangsan");
        user.setStatus(UserStatusFlow.ACTIVE);
        user.setIsPlatformAdmin(0);
        return user;
    }

    private static void loginAs(boolean tenantAdmin, boolean platformAdmin) {
        UserPrincipal principal = UserPrincipal.builder()
                .id(1L)
                .tenantId(TENANT)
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