package com.nexusiam.identity.service;

import com.nexusiam.audit.AuditService;
import com.nexusiam.authz.service.SubjectRoleService;
import com.nexusiam.authz.support.AuthzCache;
import com.nexusiam.authz.support.AuthzCacheInvalidator;
import com.nexusiam.common.api.BizException;
import com.nexusiam.common.api.ErrorCode;
import com.nexusiam.common.event.IdentityEventPublisher;
import com.nexusiam.common.tenant.TenantContext;
import com.nexusiam.identity.entity.UserGroupEntity;
import com.nexusiam.identity.mapper.GroupMemberMapper;
import com.nexusiam.identity.mapper.OrgMapper;
import com.nexusiam.identity.mapper.UserGroupMapper;
import com.nexusiam.identity.mapper.UserMapper;
import com.nexusiam.identity.support.DynamicGroupRuleEvaluator;
import com.nexusiam.mfa.impl.RedisKeys;
import com.nexusiam.session.impl.RedisLockSupport;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.springframework.security.core.context.SecurityContextHolder;

import java.time.Duration;
import java.util.ArrayList;
import java.util.List;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyBoolean;
import static org.mockito.ArgumentMatchers.anyLong;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.doAnswer;
import static org.mockito.Mockito.doReturn;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.spy;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

/**
 * 动态组定时重算的锁：取得的持有者标记必须原样交回。
 *
 * <p>不能使用 {@code setIfAbsent(key, 时间戳)} + {@code finally delete(key)}：值不是持有者标记，
 * 删除也不校验归属。GC 停顿使 TTL 到期、其它实例重新取得锁后，前一个持有者的 finally 会删除其它持有者的锁，
 * 两个实例同时重算同一个组，成员全量替换互相覆盖、权限缓存反复作废。因此必须使用
 * {@code RedisLockSupport} 的 Lua 先比对再删除。
 *
 * <p><b>锁名是对外契约，不得改动</b>：滚动发布期间新旧节点共存，键名不同会使两侧各自获取不同的锁，
 * 互斥失效。粒度必须是每个组一把而不是全局一把，否则本可并行的不同组会在所有节点上排队。</p>
 */
class DynamicGroupRefreshLockTest {

    private static final Long TENANT_A = 7L;
    private static final Long TENANT_B = 42L;
    private static final Long GROUP_A = 20L;
    private static final Long GROUP_B = 21L;
    private static final String LOCK_A = "dynamic-group:20";
    private static final String LOCK_B = "dynamic-group:21";
    private static final String TOKEN_A = "owner-token-a";
    private static final String TOKEN_B = "owner-token-b";
    private static final Duration LOCK_TTL = Duration.ofMinutes(10);

    private UserGroupMapper groupMapper;
    private RedisLockSupport lockSupport;
    private UserGroupService service;

    /** 重算时看到的生效租户，用来证明逐组 runAs 没被改掉。 */
    private final List<Long> tenantsSeen = new ArrayList<>();

    @BeforeEach
    void setUp() {
        groupMapper = mock(UserGroupMapper.class);
        lockSupport = mock(RedisLockSupport.class);
        service = spy(new UserGroupService(groupMapper, mock(GroupMemberMapper.class), mock(UserMapper.class),
                mock(OrgMapper.class), mock(DynamicGroupRuleEvaluator.class), lockSupport,
                mock(AuditService.class), mock(IdentityEventPublisher.class),
                new AuthzCacheInvalidator(mock(AuthzCache.class)), mock(SubjectRoleService.class)));
        when(groupMapper.selectDueDynamicGroups()).thenReturn(List.of(group(GROUP_A, TENANT_A), group(GROUP_B, TENANT_B)));
        when(lockSupport.tryLock(LOCK_A, LOCK_TTL)).thenReturn(TOKEN_A);
        when(lockSupport.tryLock(LOCK_B, LOCK_TTL)).thenReturn(TOKEN_B);
        // spy 的 stub 必须用 doReturn/doAnswer：when(spy.recompute(...)) 会先把真实方法跑一遍
        doAnswer(invocation -> {
            tenantsSeen.add(TenantContext.effectiveTenantId());
            return 3;
        }).when(service).recompute(anyLong(), anyLong(), anyBoolean());
    }

    @AfterEach
    void clearContexts() {
        SecurityContextHolder.clearContext();
        TenantContext.clear();
    }

    @Test
    @DisplayName("释放交回的是 tryLock 返回的标记，不是时间戳，也不是无条件 delete")
    void unlockCarriesTheOwnerToken() {
        service.refreshDueDynamicGroups();

        verify(lockSupport).unlock(LOCK_A, TOKEN_A);
        verify(lockSupport).unlock(LOCK_B, TOKEN_B);
        verify(service).recompute(TENANT_A, GROUP_A, false);
        verify(service).recompute(TENANT_B, GROUP_B, false);
    }

    @Test
    @DisplayName("锁名逐字节固定：滚动发布期间新旧节点必须抢同一把锁")
    void lockNameReproducesThePreviousRedisKey() {
        service.refreshDueDynamicGroups();

        verify(lockSupport).tryLock(LOCK_A, LOCK_TTL);
        assertEquals("nexusiam:lock:dynamic-group:20", RedisKeys.lock(LOCK_A));
        assertEquals("nexusiam:lock:dynamic-group:21", RedisKeys.lock(LOCK_B));
    }

    @Test
    @DisplayName("未取得锁的组整轮跳过：不重算，也不释放其它持有者的锁")
    void skippedGroupIsNeitherRecomputedNorUnlocked() {
        when(lockSupport.tryLock(LOCK_A, LOCK_TTL)).thenReturn(null);

        service.refreshDueDynamicGroups();

        verify(service, never()).recompute(eq(TENANT_A), eq(GROUP_A), anyBoolean());
        verify(lockSupport, never()).unlock(eq(LOCK_A), anyString());
        verify(service).recompute(TENANT_B, GROUP_B, false);
        verify(lockSupport).unlock(LOCK_B, TOKEN_B);
    }

    @Test
    @DisplayName("一个组重算失败：锁仍释放，后面的组仍跑")
    void failureReleasesTheLockAndKeepsTheLoopGoing() {
        doAnswer(invocation -> {
            if (GROUP_A.equals(invocation.getArgument(1))) {
                throw new BizException(ErrorCode.OPERATION_NOT_ALLOWED, "规则求值失败");
            }
            tenantsSeen.add(TenantContext.effectiveTenantId());
            return 3;
        }).when(service).recompute(anyLong(), anyLong(), anyBoolean());

        service.refreshDueDynamicGroups();

        verify(lockSupport).unlock(LOCK_A, TOKEN_A);
        verify(lockSupport).unlock(LOCK_B, TOKEN_B);
        verify(service).recompute(TENANT_B, GROUP_B, false);
    }

    @Test
    @DisplayName("逐组切到它自己的租户执行，跑完把上下文恢复原样")
    void eachGroupRunsInItsOwnTenant() {
        service.refreshDueDynamicGroups();

        assertEquals(List.of(TENANT_A, TENANT_B), tenantsSeen);
        assertNull(TenantContext.get(), "runAs 结束后必须恢复，泄漏会让后续任务跑在别人的租户上");
    }

    @Test
    @DisplayName("扫描本身失败：整轮静默退出，不获取任何锁")
    void scanFailureAcquiresNoLock() {
        when(groupMapper.selectDueDynamicGroups()).thenThrow(new IllegalStateException("db down"));

        service.refreshDueDynamicGroups();

        verify(lockSupport, never()).tryLock(anyString(), any(Duration.class));
        verify(service, never()).recompute(anyLong(), anyLong(), anyBoolean());
    }

    private static UserGroupEntity group(Long id, Long tenantId) {
        UserGroupEntity entity = new UserGroupEntity();
        entity.setId(id);
        entity.setTenantId(tenantId);
        entity.setCode("dyn-" + id);
        entity.setName("动态组 " + id);
        entity.setType(UserGroupService.TYPE_DYNAMIC);
        entity.setStatus("ACTIVE");
        return entity;
    }
}