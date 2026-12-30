package com.nexusiam.identity;

import com.nexusiam.audit.AuditService;
import com.nexusiam.common.event.IdentityEventPublisher;
import com.nexusiam.identity.entity.UserEntity;
import com.nexusiam.identity.mapper.GroupMemberMapper;
import com.nexusiam.identity.mapper.OrgMapper;
import com.nexusiam.identity.mapper.UserMapper;
import com.nexusiam.identity.mapper.UserOrgMapper;
import com.nexusiam.identity.service.OrgService;
import com.nexusiam.identity.service.PasswordPolicyService;
import com.nexusiam.identity.service.PasswordService;
import com.nexusiam.identity.service.TenantService;
import com.nexusiam.identity.service.UserAttributeService;
import com.nexusiam.identity.service.UserService;
import com.nexusiam.identity.support.UserStatusFlow;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.springframework.transaction.PlatformTransactionManager;
import org.springframework.transaction.support.TransactionTemplate;

import java.time.LocalDateTime;

import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.Mockito.mock;
import com.nexusiam.authz.service.SubjectRoleService;
import com.nexusiam.authz.support.AuthzCache;
import com.nexusiam.authz.support.AuthzCacheInvalidator;

/**
 * 帐号锁定的两种语义（纯计算，无 Spring 上下文/DB）。
 *
 * <p>时限锁必须自动到期：{@code locked_until} 之后无需任何作业解锁，到达该时刻即可登录。
 * 若 {@code isLocked()} 只判断状态位、将 {@code LOCKED} 视为恒真，{@code recordLoginSuccess()} 中的
 * 自动解锁不会执行，且锁定会被判定为离职并级联到下游 SCIM 账号。
 *
 * <p>另一项约束同样必须保留：管理员手工设置的 {@code LOCKED} <b>不带</b> {@code locked_until}，
 * 表示需人工解锁，判定为「已过期」会使封禁可被自助绕过。</p>
 */
class UserServiceLockWindowTest {

    private UserService service;

    @BeforeEach
    void setUp() {
        // isLocked 只读入参，不碰任何依赖；这里构造出来只为拿到实例
        service = new UserService(mock(UserMapper.class), mock(UserOrgMapper.class), mock(OrgMapper.class),
                mock(GroupMemberMapper.class), mock(OrgService.class), mock(UserAttributeService.class),
                mock(PasswordService.class), mock(PasswordPolicyService.class), mock(TenantService.class),
                mock(AuditService.class), mock(IdentityEventPublisher.class),
                new TransactionTemplate(mock(PlatformTransactionManager.class)),
                mock(SubjectRoleService.class), new AuthzCacheInvalidator(mock(AuthzCache.class)));
    }

    @Test
    @DisplayName("连续失败锁定时限已过：必须放行，否则「时间一到自动可登」不成立")
    void expiredLockWindowIsNoLongerLocked() {
        UserEntity user = locked(UserStatusFlow.LOCKED, LocalDateTime.now().minusMinutes(1));

        assertFalse(service.isLocked(user), "locked_until 已过还是判定为锁，用户会永远登不进来");
    }

    @Test
    @DisplayName("连续失败锁定时限未过：仍然锁定")
    void openLockWindowIsLocked() {
        UserEntity user = locked(UserStatusFlow.LOCKED, LocalDateTime.now().plusMinutes(30));

        assertTrue(service.isLocked(user));
    }

    @Test
    @DisplayName("管理员手工锁（无 locked_until）：没有时限就一直有效，必须由管理员解锁")
    void manualLockWithoutWindowStaysLocked() {
        UserEntity user = locked(UserStatusFlow.LOCKED, null);

        assertTrue(service.isLocked(user), "把手工锁算成过期，等于让被封禁的人自己恢复访问");
    }

    @Test
    @DisplayName("状态仍是 ACTIVE 但失败计数窗口未过：也算锁定（停用账号上的失败计数同理）")
    void windowAloneIsEnoughToLock() {
        UserEntity user = locked(UserStatusFlow.ACTIVE, LocalDateTime.now().plusMinutes(5));

        assertTrue(service.isLocked(user));
    }

    @Test
    @DisplayName("没有用户行时按未锁定返回，由调用方 fail closed")
    void nullUserIsNotLocked() {
        assertFalse(service.isLocked(null));
    }

    private static UserEntity locked(String status, LocalDateTime lockedUntil) {
        UserEntity user = new UserEntity();
        user.setId(42L);
        user.setTenantId(1L);
        user.setUsername("zhangsan");
        user.setStatus(status);
        user.setLockedUntil(lockedUntil);
        return user;
    }
}
