package com.nexusiam.identity.service;

import com.nexusiam.identity.spi.UserWritePort;
import lombok.RequiredArgsConstructor;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import java.util.List;
import java.util.Set;

/**
 * UserWritePort 实现，供身份源同步、审批流、访问审查、SCIM 供给等跨模块写操作使用。
 */
@Service
@RequiredArgsConstructor
public class UserWritePortImpl implements UserWritePort {

    private final UserService userService;
    private final OrgService orgService;
    private final PasswordService passwordService;

    @Override
    @Transactional(rollbackFor = Exception.class)
    public Long createOrUpdateUser(UserUpsertRequest request) {
        return userService.upsertFromSource(request);
    }

    @Override
    @Transactional(rollbackFor = Exception.class)
    public void changeStatus(Long tenantId, Long userId, String status, String reason, String operator) {
        userService.changeStatus(tenantId, userId, status, reason, operator);
    }

    @Override
    @Transactional(rollbackFor = Exception.class)
    public void softDelete(Long tenantId, Long userId, String reason, String operator) {
        userService.delete(tenantId, userId, true, reason == null ? "跨模块删除，操作人: " + operator : reason);
    }

    @Override
    @Transactional(rollbackFor = Exception.class)
    public void resetPassword(Long tenantId, Long userId, String rawPassword, boolean mustChange, String operator) {
        passwordService.adminResetPassword(tenantId, userId, rawPassword, mustChange, operator, "跨模块重置");
    }

    @Override
    @Transactional(rollbackFor = Exception.class)
    public void bindToOrg(Long tenantId, Long userId, Long orgId, boolean primary) {
        userService.bindOrg(tenantId, userId, orgId, primary);
    }

    @Override
    @Transactional(rollbackFor = Exception.class)
    public boolean bindOrgs(Long tenantId, Long userId, java.util.Collection<Long> orgIds, Long primaryOrgId,
                            String origin) {
        if (origin == null || origin.isBlank()) {
            return userService.bindOrgs(tenantId, userId, orgIds, primaryOrgId);
        }
        return userService.alignOrgsOfOrigin(tenantId, userId, orgIds, primaryOrgId, origin, true);
    }

    @Override
    @Transactional(rollbackFor = Exception.class)
    public Long createOrUpdateOrg(OrgUpsertRequest request) {
        return orgService.upsertFromSource(request);
    }

    /** 纯读，不加事务：跟着一条写的长事务里调用时不该多开一个事务边界。 */
    @Override
    public Long findRootOrgId(Long tenantId) {
        return orgService.rootOrgId(tenantId);
    }

    /**
     * 源侧消失组织的处置。刻意<b>不加</b> {@code @Transactional}：
     *
     * <p>逐个组织自己开一个小事务（{@code OrgService} 内部逐条写），一条失败不该回滚
     * 已经处理完的那几十条。整体包在一个大事务里还会把同步任务的长连接拖到收尾阶段，
     * 而这一步只是清理，失败重跑也安全。</p>
     */
    @Override
    public List<OrgMissingOutcome> sweepMissingOrgs(Long tenantId, Long idSourceId, Set<String> seenExternalIds,
                                                    Long protectedOrgId, String operator) {
        return orgService.sweepMissingOrgs(tenantId, idSourceId, seenExternalIds, protectedOrgId, operator);
    }

    @Override
    @Transactional(rollbackFor = Exception.class)
    public void markMissingInSource(Long tenantId, Long userId, Long idSourceId) {
        userService.markMissingInSource(tenantId, userId, idSourceId);
    }
}
