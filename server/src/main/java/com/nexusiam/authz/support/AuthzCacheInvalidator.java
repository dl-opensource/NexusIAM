package com.nexusiam.authz.support;

import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.stereotype.Component;
import org.springframework.transaction.support.TransactionSynchronization;
import org.springframework.transaction.support.TransactionSynchronizationManager;

import java.util.Collection;
import java.util.List;
import java.util.Objects;

/**
 * 授权缓存失效器：把主体的权限码缓存按需作废。
 *
 * <p>调用方都是身份侧改归属的场景（组成员增减、用户换部门、组织移动）：
 * 这些动作一行 {@code nxi_subject_role} 都不写，却会改变主体的有效角色——
 * 组与组织本身也是授权主体，主体的有效角色 = 自身绑定 + 所属组绑定 + 所属组织（含祖先）绑定。
 * 缓存里那份展开结果因此过期，不作废就会按旧值继续放行。</p>
 *
 * <p><b>失效必须发生在事务提交之后。</b>事务内删缓存时，并发读会在提交前把旧值重新写回，
 * 提交后这份旧值还要再活一个 TTL，刚回收的权限仍可用一分钟。
 * 没有事务时（自调用、非事务方法）立即失效即可。</p>
 */
@Slf4j
@Component
@RequiredArgsConstructor
public class AuthzCacheInvalidator {

    private final AuthzCache authzCache;

    /** 作废一个目录账号（用户/服务账号/Agent）的权限缓存。 */
    public void evictDirectorySubject(Long tenantId, Long subjectId) {
        evictDirectorySubjects(tenantId, subjectId == null ? List.of() : List.of(subjectId));
    }

    /**
     * 作废一批目录账号的权限缓存。
     *
     * <p>组与组织也是授权主体，但它们自己不是登录主体，真正要作废的是因本次成员变更
     * 而换了有效角色的那些账号：组员的账号、该组织下（含子孙）的账号。</p>
     */
    public void evictDirectorySubjects(Long tenantId, Collection<Long> subjectIds) {
        if (subjectIds == null || subjectIds.isEmpty()) {
            return;
        }
        List<Long> targets = subjectIds.stream()
                .filter(Objects::nonNull)
                .distinct()
                .toList();
        if (targets.isEmpty()) {
            return;
        }
        evictAfterCommit(() -> targets.forEach(subjectId ->
                authzCache.evictSubject(tenantId, SubjectTypes.USER, subjectId)));
    }

    /**
     * 作废任意类型主体的权限缓存（用户/组/组织/服务账号/Agent）。
     *
     * <p>主体自身的绑定变了（授予、回收、主体被注销）时用它。绑定写在
     * {@code nxi_subject_role} 上，事务提交前数据库里看到的还是旧绑定，
     * 所以失效同样要等到提交之后再做。</p>
     */
    public void evictSubject(Long tenantId, String subjectType, Long subjectId) {
        if (subjectType == null || subjectId == null) {
            return;
        }
        evictAfterCommit(() -> authzCache.evictSubject(tenantId, subjectType, subjectId));
    }

    /** 有事务就等提交后再失效，没有事务就立刻失效。 */
    private void evictAfterCommit(Runnable evict) {
        if (!TransactionSynchronizationManager.isSynchronizationActive()) {
            evict.run();
            return;
        }
        TransactionSynchronizationManager.registerSynchronization(new TransactionSynchronization() {
            @Override
            public void afterCommit() {
                evict.run();
            }
        });
    }
}
