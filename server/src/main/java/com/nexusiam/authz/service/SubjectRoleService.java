package com.nexusiam.authz.service;

import com.baomidou.mybatisplus.core.conditions.query.LambdaQueryWrapper;
import com.baomidou.mybatisplus.core.conditions.update.LambdaUpdateWrapper;
import com.baomidou.mybatisplus.extension.plugins.pagination.Page;
import com.nexusiam.audit.AuditCategory;
import com.nexusiam.audit.AuditEvent;
import com.nexusiam.audit.AuditResult;
import com.nexusiam.audit.AuditService;
import com.nexusiam.authz.dto.SubjectRoleGrantRequest;
import com.nexusiam.authz.dto.SubjectRoleQuery;
import com.nexusiam.authz.entity.RoleEntity;
import com.nexusiam.authz.entity.SubjectRoleEntity;
import com.nexusiam.authz.mapper.SubjectRoleMapper;
import com.nexusiam.authz.support.AuthzCacheInvalidator;
import com.nexusiam.authz.support.SubjectScopeResolver;
import com.nexusiam.authz.support.SubjectTypes;
import com.nexusiam.authz.vo.SubjectRoleVO;
import com.nexusiam.common.api.BizException;
import com.nexusiam.common.api.ErrorCode;
import com.nexusiam.common.api.PageQuery;
import com.nexusiam.common.api.PageResult;
import com.nexusiam.common.event.IdentityEvent;
import com.nexusiam.common.event.IdentityEventPublisher;
import com.nexusiam.common.event.IdentityEvents;
import com.nexusiam.common.security.SecurityUtils;
import com.nexusiam.common.tenant.TenantContext;
import com.nexusiam.identity.spi.UserDirectoryPort;
import com.nexusiam.session.impl.RedisLockSupport;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.beans.factory.ObjectProvider;
import org.springframework.dao.DuplicateKeyException;
import org.springframework.scheduling.annotation.Scheduled;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import java.time.Duration;
import java.time.LocalDateTime;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;

/**
 * 主体-角色绑定服务：授予/回收、有效期管理、有效角色解析（含组与组织继承）与职责分离校验。
 *
 * <p>所有读路径都会过滤 {@code expire_at IS NULL OR expire_at > NOW()} 与 {@code effective_at <= NOW()}，
 * 过期或未生效的授权不会出现在任何查询结果与有效权限计算中。</p>
 */
@Slf4j
@Service
@RequiredArgsConstructor
public class SubjectRoleService {

    public static final String STATUS_ACTIVE = "ACTIVE";
    public static final String STATUS_REVOKED = "REVOKED";
    public static final String SOURCE_MANUAL = "MANUAL";

    private static final int MAX_REASON_LENGTH = 255;

    private static final String LOCK_EXPIRE_GRANTS = "authz:subject-role-expire";

    /**
     * 扫描不带 LIMIT，且每条回收都要同步发一次 ROLE_REVOKED 事件（Webhook 订阅方会在事件监听里
     * 真的出网），大批量到期时单轮可能跑很久，因此 TTL 比其它清扫任务给得更宽。
     */
    private static final Duration LOCK_TTL = Duration.ofMinutes(15);

    private final SubjectRoleMapper subjectRoleMapper;
    private final RoleService roleService;
    private final SubjectScopeResolver scopeResolver;
    private final AuthzCacheInvalidator authzCacheInvalidator;
    private final AuditService auditService;
    private final IdentityEventPublisher eventPublisher;
    private final ObjectProvider<UserDirectoryPort> userDirectoryPort;
    private final RedisLockSupport lockSupport;

    // ============================== 授予 / 回收 ==============================

    /**
     * 授予角色（HTTP 入口用的重载）。
     *
     * <p>{@code skipSodCheck} 来自请求体，不能直接采信：控制台只是对非平台管理员隐藏该开关，
     * 服务端若信任它，任何持 {@code role:grant} 的主体 POST 一个 {@code skipSodCheck=true}
     * 即可绕过职责分离，而 SoD 的作用正是阻止有授权权限的主体为自己或关联方授予互斥角色。
     * 因此这里再判一次身份，只有平台管理员的请求才跳过校验。</p>
     *
     * <p>审批链路不受影响：{@code GovActivationService} 的三处授权一律显式传 {@code false}，
     * 走的是下面那个十二参重载。</p>
     */
    @Transactional(rollbackFor = Exception.class)
    public Long grant(Long tenantId, SubjectRoleGrantRequest request, String operator) {
        return grant(tenantId,
                request.getSubjectType(),
                request.getSubjectId(),
                request.getRoleId(),
                request.getOrgId(),
                request.getSource(),
                request.getEffectiveAt(),
                request.getExpireAt(),
                request.getGrantTicketId(),
                request.getReason(),
                operator,
                Boolean.TRUE.equals(request.getSkipSodCheck()) && SecurityUtils.isPlatformAdmin());
    }

    /**
     * 授予角色。同一 (主体, 角色, 组织范围) 已存在绑定时改为续期/复活，避免唯一键冲突。
     */
    @Transactional(rollbackFor = Exception.class)
    public Long grant(Long tenantId, String subjectTypeRaw, Long subjectId, Long roleId, Long orgId,
                      String source, LocalDateTime effectiveAt, LocalDateTime expireAt, Long grantTicketId,
                      String reason, String operator, boolean skipSodCheck) {
        String subjectType = SubjectTypes.requireSubjectRoleType(subjectTypeRaw);
        if (subjectId == null) {
            throw new BizException(ErrorCode.BAD_REQUEST, "主体 ID 不能为空");
        }
        RoleEntity role = roleService.requireGrantableRole(tenantId, roleId);
        // 可见范围含平台目录（tenant_id = 0），所以租户管理员能拿到平台内置角色的 id。
        // 把 PLATFORM_ADMIN 授出去虽然不会写 is_platform_admin 标志，却会把它名下的全部权限点
        // 一起带过来；而「平台内置角色只能由平台定义、不可由租户变更」是本仓既有边界
        // （同 RoleService#requireOwned 的口径）。播种走的是租户自己的副本，不受影响。
        if (Long.valueOf(TenantContext.PLATFORM_TENANT_ID).equals(role.getTenantId())
                && !SecurityUtils.isPlatformAdmin()) {
            throw new BizException(ErrorCode.FORBIDDEN, "平台内置角色只能由平台管理员授予: " + role.getCode());
        }
        LocalDateTime now = LocalDateTime.now();
        LocalDateTime effective = effectiveAt == null ? now : effectiveAt;
        if (expireAt != null && !expireAt.isAfter(effective)) {
            throw new BizException(ErrorCode.BAD_REQUEST, "到期时间必须晚于生效时间");
        }
        if (!skipSodCheck) {
            List<String> conflicts = checkSeparationOfDuty(tenantId, subjectType, subjectId, role.getId());
            if (!conflicts.isEmpty()) {
                auditDenied(tenantId, subjectType, subjectId, role, conflicts);
                throw new BizException(ErrorCode.SEPARATION_OF_DUTY,
                        "违反职责分离约束，与角色 " + role.getCode() + " 互斥: " + conflicts);
            }
        }
        SubjectRoleEntity existing = findExisting(tenantId, subjectType, subjectId, role.getId(), orgId);
        if (existing != null && !canMutate(existing.getTenantId(), tenantId)) {
            throw new BizException(ErrorCode.TENANT_FORBIDDEN, "该绑定由平台下发，租户不可变更");
        }
        boolean activeBefore = existing != null && isActive(existing, now);
        if (!activeBefore) {
            enforceMaxMembers(tenantId, role);
        }
        String grantSource = source == null || source.isBlank() ? SOURCE_MANUAL : source.trim().toUpperCase();
        Long id;
        if (existing != null) {
            subjectRoleMapper.update(null, new LambdaUpdateWrapper<SubjectRoleEntity>()
                    .eq(SubjectRoleEntity::getId, existing.getId())
                    .set(SubjectRoleEntity::getStatus, STATUS_ACTIVE)
                    .set(SubjectRoleEntity::getSource, grantSource)
                    .set(SubjectRoleEntity::getEffectiveAt, effective)
                    .set(SubjectRoleEntity::getExpireAt, expireAt)
                    .set(SubjectRoleEntity::getGrantTicketId, grantTicketId)
                    .set(SubjectRoleEntity::getRevokedAt, null)
                    .set(SubjectRoleEntity::getRevokedBy, null)
                    .set(SubjectRoleEntity::getRevokeReason, null));
            id = existing.getId();
        } else {
            SubjectRoleEntity entity = SubjectRoleEntity.builder()
                    .tenantId(tenantId)
                    .subjectType(subjectType)
                    .subjectId(subjectId)
                    .roleId(role.getId())
                    .orgId(orgId)
                    .source(grantSource)
                    .grantTicketId(grantTicketId)
                    .effectiveAt(effective)
                    .expireAt(expireAt)
                    .status(STATUS_ACTIVE)
                    .createdBy(operator)
                    .build();
            try {
                subjectRoleMapper.insert(entity);
            } catch (DuplicateKeyException e) {
                throw new BizException(ErrorCode.CONFLICT, "该主体已绑定此角色: " + role.getCode());
            }
            id = entity.getId();
        }
        authzCacheInvalidator.evictSubject(tenantId, subjectType, subjectId);
        AuditEvent event = AuditEvent.builder()
                .tenantId(tenantId)
                .category(AuditCategory.AUTHORIZATION)
                .eventType("role.granted")
                .actorName(operator)
                .targetType("SUBJECT_ROLE")
                .targetId(String.valueOf(id))
                .targetName(role.getCode())
                .resource(subjectType + ":" + subjectId)
                .build();
        event.addDetail("subjectType", subjectType);
        event.addDetail("subjectId", subjectId);
        event.addDetail("roleId", role.getId());
        event.addDetail("roleCode", role.getCode());
        event.addDetail("orgId", orgId);
        event.addDetail("source", grantSource);
        event.addDetail("effectiveAt", effective.toString());
        event.addDetail("expireAt", expireAt == null ? "NEVER" : expireAt.toString());
        event.addDetail("reason", reason);
        auditService.record(event);
        eventPublisher.publish(IdentityEvent.of(IdentityEvents.ROLE_GRANTED, tenantId)
                .with("subjectType", subjectType)
                .with("subjectId", subjectId)
                .with("roleId", role.getId())
                .with("roleCode", role.getCode())
                .with("orgId", orgId)
                .with("expireAt", expireAt == null ? null : expireAt.toString())
                .with("source", grantSource));
        return id;
    }

    /**
     * 回收角色。orgId 为空表示回收该主体在此角色下的全部组织范围绑定。
     *
     * @return 实际回收的绑定条数
     */
    @Transactional(rollbackFor = Exception.class)
    public int revoke(Long tenantId, String subjectTypeRaw, Long subjectId, Long roleId, Long orgId,
                      String reason, String operator) {
        return revokeScoped(tenantId, subjectTypeRaw, subjectId, roleId, orgId, null, reason, operator);
    }

    /**
     * 只回收某张临时权限工单自己落地的那条绑定（{@code grant_ticket_id} 是归属凭据）。
     *
     * <p>不能用 {@link #revoke} 传 {@code orgId=null} 代替：那是「该主体在此角色下的全部组织范围」，
     * 而工单落地时 orgId 固定为 null（见 {@code GovActivationService#activateRole}）。
     * 用户同时持有研发部、测试部两个范围的永久绑定时，一张临时工单到期会把两份与它无关的
     * 永久权限一起收走，审计里只写「工单到期」，事后没人看得出收错了对象。</p>
     */
    @Transactional(rollbackFor = Exception.class)
    public int revokeByTicket(Long tenantId, String subjectTypeRaw, Long subjectId, Long roleId,
                              Long grantTicketId, String reason, String operator) {
        if (grantTicketId == null) {
            throw new BizException(ErrorCode.BAD_REQUEST, "工单 ID 不能为空");
        }
        return revokeScoped(tenantId, subjectTypeRaw, subjectId, roleId, null, grantTicketId, reason, operator);
    }

    private int revokeScoped(Long tenantId, String subjectTypeRaw, Long subjectId, Long roleId, Long orgId,
                             Long grantTicketId, String reason, String operator) {
        String subjectType = SubjectTypes.requireSubjectRoleType(subjectTypeRaw);
        if (subjectId == null || roleId == null) {
            throw new BizException(ErrorCode.BAD_REQUEST, "主体 ID 与角色 ID 不能为空");
        }
        LambdaUpdateWrapper<SubjectRoleEntity> update = new LambdaUpdateWrapper<SubjectRoleEntity>()
                .in(SubjectRoleEntity::getTenantId, mutationScope(tenantId))
                .eq(SubjectRoleEntity::getSubjectType, subjectType)
                .eq(SubjectRoleEntity::getSubjectId, subjectId)
                .eq(SubjectRoleEntity::getRoleId, roleId)
                .eq(SubjectRoleEntity::getStatus, STATUS_ACTIVE)
                .set(SubjectRoleEntity::getStatus, STATUS_REVOKED)
                .set(SubjectRoleEntity::getRevokedAt, LocalDateTime.now())
                .set(SubjectRoleEntity::getRevokedBy, operator)
                .set(SubjectRoleEntity::getRevokeReason, truncate(reason));
        if (orgId != null) {
            update.eq(SubjectRoleEntity::getOrgId, orgId);
        }
        if (grantTicketId != null) {
            update.eq(SubjectRoleEntity::getGrantTicketId, grantTicketId);
        }
        int rows = subjectRoleMapper.update(null, update);
        if (rows > 0) {
            authzCacheInvalidator.evictSubject(tenantId, subjectType, subjectId);
            String roleCode = roleCodeOf(tenantId, roleId);
            AuditEvent event = AuditEvent.builder()
                    .tenantId(tenantId)
                    .category(AuditCategory.AUTHORIZATION)
                    .eventType("role.revoked")
                    .actorName(operator)
                    .targetType("SUBJECT_ROLE")
                    .targetId(String.valueOf(roleId))
                    .targetName(roleCode)
                    .resource(subjectType + ":" + subjectId)
                    .build();
            event.addDetail("subjectType", subjectType);
            event.addDetail("subjectId", subjectId);
            event.addDetail("roleId", roleId);
            event.addDetail("orgId", orgId);
            event.addDetail("revoked", rows);
            event.addDetail("grantTicketId", grantTicketId);
            event.addDetail("reason", reason);
            auditService.record(event);
            eventPublisher.publish(IdentityEvent.of(IdentityEvents.ROLE_REVOKED, tenantId)
                    .with("subjectType", subjectType)
                    .with("subjectId", subjectId)
                    .with("roleId", roleId)
                    .with("roleCode", roleCode)
                    .with("reason", reason));
        }
        return rows;
    }

    /**
     * 回收某个主体的全部角色绑定（主体被删除时调用）。
     *
     * <p>主体删了、绑定还在，两个后果都摆在明面上：角色的成员数上限（{@code max_members}）
     * 被一条已经不存在的绑定占着，于是后来谁都加不进去，报的是「角色成员数已达上限」；
     * 角色的成员列表里还挂着一个查不到的人。</p>
     *
     * <p>走的是 REVOKED 而不是物理删除：回收原因、回收人、回收时间都留在行里，
     * 事后查「这个人离职时带走了哪些权限」查得到。</p>
     *
     * @return 实际回收的绑定条数
     */
    @Transactional(rollbackFor = Exception.class)
    public int revokeAll(Long tenantId, String subjectTypeRaw, Long subjectId, String reason, String operator) {
        String subjectType = SubjectTypes.requireSubjectRoleType(subjectTypeRaw);
        if (subjectId == null) {
            return 0;
        }
        int rows = subjectRoleMapper.update(null, new LambdaUpdateWrapper<SubjectRoleEntity>()
                .in(SubjectRoleEntity::getTenantId, mutationScope(tenantId))
                .eq(SubjectRoleEntity::getSubjectType, subjectType)
                .eq(SubjectRoleEntity::getSubjectId, subjectId)
                .eq(SubjectRoleEntity::getStatus, STATUS_ACTIVE)
                .set(SubjectRoleEntity::getStatus, STATUS_REVOKED)
                .set(SubjectRoleEntity::getRevokedAt, LocalDateTime.now())
                .set(SubjectRoleEntity::getRevokedBy, operator)
                .set(SubjectRoleEntity::getRevokeReason, truncate(reason)));
        if (rows > 0) {
            authzCacheInvalidator.evictSubject(tenantId, subjectType, subjectId);
            AuditEvent event = AuditEvent.builder()
                    .tenantId(tenantId)
                    .category(AuditCategory.AUTHORIZATION)
                    .eventType("role.revoked")
                    .actorName(operator)
                    .targetType("SUBJECT_ROLE")
                    .targetId(String.valueOf(subjectId))
                    .targetName(subjectType + ":" + subjectId)
                    .resource(subjectType + ":" + subjectId)
                    .build();
            event.addDetail("subjectType", subjectType);
            event.addDetail("subjectId", subjectId);
            event.addDetail("revoked", rows);
            event.addDetail("reason", reason);
            auditService.record(event);
            eventPublisher.publish(IdentityEvent.of(IdentityEvents.ROLE_REVOKED, tenantId)
                    .with("subjectType", subjectType)
                    .with("subjectId", subjectId)
                    .with("reason", reason));
        }
        return rows;
    }

    /**
     * 到期自动回收：把已过 expire_at 仍为 ACTIVE 的绑定置为 REVOKED。
     *
     * <p>{@code @Scheduled} 与 {@code @Transactional} 必须留在同一个方法上：锁若拆到一个外壳方法里
     * 再自调用本方法，走的就是 {@code this} 而不是代理，事务会静默失效。</p>
     */
    @Scheduled(fixedDelayString = "${nexusiam.authz.subject-role.expire-scan-ms:300000}", initialDelay = 60_000L)
    @Transactional(rollbackFor = Exception.class)
    public int revokeExpiredGrants() {
        Integer handled = lockSupport.callWithLock(LOCK_EXPIRE_GRANTS, LOCK_TTL, () -> {
            LocalDateTime now = LocalDateTime.now();
            List<SubjectRoleEntity> expired;
            try {
                expired = subjectRoleMapper.selectExpired(now);
            } catch (Exception e) {
                log.warn("scan expired subject roles failed: {}", e.getMessage());
                return 0;
            }
            int revoked = 0;
            for (SubjectRoleEntity binding : expired) {
                // 逐条切到绑定自己的租户：回收会发 ROLE_REVOKED，下游监听者按租户处理
                revoked += TenantContext.runAs(binding.getTenantId(), true, true, () -> {
                    int rows = subjectRoleMapper.update(null, new LambdaUpdateWrapper<SubjectRoleEntity>()
                            .eq(SubjectRoleEntity::getId, binding.getId())
                            .eq(SubjectRoleEntity::getStatus, STATUS_ACTIVE)
                            .set(SubjectRoleEntity::getStatus, STATUS_REVOKED)
                            .set(SubjectRoleEntity::getRevokedAt, now)
                            .set(SubjectRoleEntity::getRevokedBy, "system:scheduler")
                            .set(SubjectRoleEntity::getRevokeReason, "EXPIRED"));
                    if (rows > 0) {
                        authzCacheInvalidator.evictSubject(binding.getTenantId(), binding.getSubjectType(),
                                binding.getSubjectId());
                        eventPublisher.publish(IdentityEvent.of(IdentityEvents.ROLE_REVOKED, binding.getTenantId())
                                .with("subjectType", binding.getSubjectType())
                                .with("subjectId", binding.getSubjectId())
                                .with("roleId", binding.getRoleId())
                                .with("reason", "EXPIRED"));
                    }
                    return rows;
                });
            }
            if (revoked > 0) {
                log.info("auto revoked {} expired subject-role bindings", revoked);
            }
            return revoked;
        }, null);
        if (handled == null) {
            log.debug("其他节点正在回收到期的主体角色绑定，本次跳过");
            return 0;
        }
        return handled;
    }

    // ============================== 有效角色解析 ==============================

    /**
     * 主体的生效角色（含继承角色）：直接绑定 + 组继承 + 组织继承 + 平台级下发，去重后返回。
     */
    public List<RoleEntity> effectiveRoles(Long tenantId, String subjectTypeRaw, Long subjectId) {
        if (subjectId == null || subjectTypeRaw == null) {
            return List.of();
        }
        String subjectType = SubjectTypes.requireSubjectRoleType(subjectTypeRaw);
        LocalDateTime now = LocalDateTime.now();
        Set<Long> roleIds = new LinkedHashSet<>();
        for (SubjectRoleEntity binding : loadActiveBindings(tenantId, subjectType, subjectId)) {
            if (isActive(binding, now) && binding.getRoleId() != null) {
                roleIds.add(binding.getRoleId());
            }
        }
        return roleService.expandRoles(tenantId, roleIds);
    }

    public Set<Long> effectiveRoleIds(Long tenantId, String subjectType, Long subjectId) {
        Set<Long> ids = new LinkedHashSet<>();
        effectiveRoles(tenantId, subjectType, subjectId).forEach(role -> ids.add(role.getId()));
        return ids;
    }

    public Set<String> effectiveRoleCodes(Long tenantId, String subjectType, Long subjectId) {
        Set<String> codes = new LinkedHashSet<>();
        effectiveRoles(tenantId, subjectType, subjectId).forEach(role -> {
            if (role.getCode() != null) {
                codes.add(role.getCode());
            }
        });
        return codes;
    }

    /**
     * 职责分离校验：返回与目标角色互斥的、主体当前已持有的角色编码。
     * 互斥声明读取 {@code nxi_role.mutually_exclusive}（支持角色 ID 或编码），双向生效，
     * 并覆盖目标角色的继承链。
     */
    public List<String> checkSeparationOfDuty(Long tenantId, String subjectType, Long subjectId, Long roleId) {
        if (roleId == null || subjectId == null || subjectType == null) {
            return List.of();
        }
        List<RoleEntity> targetRoles = roleService.expandRoles(tenantId, List.of(roleId));
        if (targetRoles.isEmpty()) {
            return List.of();
        }
        Set<String> targetTokens = new LinkedHashSet<>();
        Set<String> declaredByTarget = new LinkedHashSet<>();
        for (RoleEntity target : targetRoles) {
            targetTokens.add(String.valueOf(target.getId()));
            if (target.getCode() != null) {
                targetTokens.add(target.getCode());
            }
            declaredByTarget.addAll(roleService.conflictTokens(target));
        }
        List<String> conflicts = new ArrayList<>();
        for (RoleEntity held : effectiveRoles(tenantId, subjectType, subjectId)) {
            Set<String> heldTokens = new LinkedHashSet<>();
            heldTokens.add(String.valueOf(held.getId()));
            if (held.getCode() != null) {
                heldTokens.add(held.getCode());
            }
            Set<String> declaredByHeld = roleService.conflictTokens(held);
            boolean conflict = intersects(declaredByHeld, targetTokens) || intersects(declaredByTarget, heldTokens);
            if (conflict && held.getCode() != null && !conflicts.contains(held.getCode())) {
                conflicts.add(held.getCode());
            }
        }
        return conflicts;
    }

    // ============================== 查询 ==============================

    public PageResult<SubjectRoleVO> pageBySubject(Long tenantId, SubjectRoleQuery query) {
        LambdaQueryWrapper<SubjectRoleEntity> wrapper = baseWrapper(tenantId, query)
                .eq(query.getSubjectType() != null && !query.getSubjectType().isBlank(),
                        SubjectRoleEntity::getSubjectType,
                        query.getSubjectType() == null ? null : query.getSubjectType().trim().toUpperCase())
                .eq(query.getSubjectId() != null, SubjectRoleEntity::getSubjectId, query.getSubjectId())
                .orderByDesc(SubjectRoleEntity::getId);
        return toPage(tenantId, subjectRoleMapper.selectPage(
                new Page<>(query.getPageNum(), query.getPageSize()), wrapper));
    }

    public PageResult<SubjectRoleVO> pageByRole(Long tenantId, Long roleId, SubjectRoleQuery query) {
        roleService.requireRole(tenantId, roleId);
        LambdaQueryWrapper<SubjectRoleEntity> wrapper = baseWrapper(tenantId, query)
                .eq(SubjectRoleEntity::getRoleId, roleId)
                .eq(query.getSubjectType() != null && !query.getSubjectType().isBlank(),
                        SubjectRoleEntity::getSubjectType,
                        query.getSubjectType() == null ? null : query.getSubjectType().trim().toUpperCase())
                .orderByDesc(SubjectRoleEntity::getId);
        return toPage(tenantId, subjectRoleMapper.selectPage(
                new Page<>(query.getPageNum(), query.getPageSize()), wrapper));
    }

    /** 到期预警：未来 days 天内到期的生效绑定。 */
    public PageResult<SubjectRoleVO> pageExpiringSoon(Long tenantId, int days, PageQuery query) {
        int window = days <= 0 ? 7 : Math.min(days, 365);
        LocalDateTime now = LocalDateTime.now();
        LambdaQueryWrapper<SubjectRoleEntity> wrapper = new LambdaQueryWrapper<SubjectRoleEntity>()
                .in(SubjectRoleEntity::getTenantId, tenantScope(tenantId))
                .eq(SubjectRoleEntity::getStatus, STATUS_ACTIVE)
                .isNotNull(SubjectRoleEntity::getExpireAt)
                .gt(SubjectRoleEntity::getExpireAt, now)
                .le(SubjectRoleEntity::getExpireAt, now.plusDays(window))
                .orderByAsc(SubjectRoleEntity::getExpireAt);
        return toPage(tenantId, subjectRoleMapper.selectPage(
                new Page<>(query.getPageNum(), query.getPageSize()), wrapper));
    }

    /** 主体当前生效的绑定明细（含角色编码），供门户与开放 API 使用。 */
    public List<SubjectRoleVO> listEffective(Long tenantId, String subjectType, Long subjectId) {
        LocalDateTime now = LocalDateTime.now();
        List<SubjectRoleEntity> bindings = loadActiveBindings(tenantId,
                        SubjectTypes.requireSubjectRoleType(subjectType), subjectId)
                .stream().filter(binding -> isActive(binding, now)).toList();
        return enrich(tenantId, bindings);
    }

    // ============================== 内部方法 ==============================

    private List<SubjectRoleEntity> loadActiveBindings(Long tenantId, String subjectType, Long subjectId) {
        Map<String, Set<Long>> keys = subjectKeys(tenantId, subjectType, subjectId);
        if (keys.isEmpty()) {
            return List.of();
        }
        LocalDateTime now = LocalDateTime.now();
        return subjectRoleMapper.selectList(new LambdaQueryWrapper<SubjectRoleEntity>()
                .in(SubjectRoleEntity::getTenantId, tenantScope(tenantId))
                .eq(SubjectRoleEntity::getStatus, STATUS_ACTIVE)
                .and(w -> w.isNull(SubjectRoleEntity::getExpireAt)
                        .or().gt(SubjectRoleEntity::getExpireAt, now))
                .le(SubjectRoleEntity::getEffectiveAt, now)
                .and(w -> appendKeyPredicates(w, keys))
                .orderByAsc(SubjectRoleEntity::getId));
    }

    /** 主体自身 + 所属组 + 所属组织（含祖先）三类绑定键。 */
    private Map<String, Set<Long>> subjectKeys(Long tenantId, String subjectType, Long subjectId) {
        Map<String, Set<Long>> keys = new LinkedHashMap<>();
        if (subjectId == null || subjectType == null) {
            return keys;
        }
        addKey(keys, subjectType, subjectId);
        SubjectScopeResolver.Scope scope = scopeResolver.resolve(tenantId, subjectType, subjectId);
        scope.getGroupIds().forEach(groupId -> addKey(keys, SubjectTypes.GROUP, groupId));
        scope.getOrgIds().forEach(orgId -> addKey(keys, SubjectTypes.ORG, orgId));
        keys.values().removeIf(Set::isEmpty);
        return keys;
    }

    private void addKey(Map<String, Set<Long>> keys, String subjectType, Long subjectId) {
        if (subjectType == null || subjectId == null) {
            return;
        }
        keys.computeIfAbsent(subjectType, k -> new LinkedHashSet<>()).add(subjectId);
    }

    private void appendKeyPredicates(LambdaQueryWrapper<SubjectRoleEntity> wrapper, Map<String, Set<Long>> keys) {
        int[] index = {0};
        keys.forEach((type, ids) -> {
            if (ids.isEmpty()) {
                return;
            }
            if (index[0]++ == 0) {
                wrapper.nested(n -> n.eq(SubjectRoleEntity::getSubjectType, type)
                        .in(SubjectRoleEntity::getSubjectId, ids));
            } else {
                wrapper.or(n -> n.eq(SubjectRoleEntity::getSubjectType, type)
                        .in(SubjectRoleEntity::getSubjectId, ids));
            }
        });
    }

    private boolean isActive(SubjectRoleEntity binding, LocalDateTime now) {
        if (binding == null || !STATUS_ACTIVE.equals(binding.getStatus())) {
            return false;
        }
        if (binding.getExpireAt() != null && !binding.getExpireAt().isAfter(now)) {
            return false;
        }
        return binding.getEffectiveAt() == null || !binding.getEffectiveAt().isAfter(now);
    }

    private SubjectRoleEntity findExisting(Long tenantId, String subjectType, Long subjectId, Long roleId, Long orgId) {
        LambdaQueryWrapper<SubjectRoleEntity> wrapper = new LambdaQueryWrapper<SubjectRoleEntity>()
                .in(SubjectRoleEntity::getTenantId, tenantScope(tenantId))
                .eq(SubjectRoleEntity::getSubjectType, subjectType)
                .eq(SubjectRoleEntity::getSubjectId, subjectId)
                .eq(SubjectRoleEntity::getRoleId, roleId);
        if (orgId == null) {
            wrapper.isNull(SubjectRoleEntity::getOrgId);
        } else {
            wrapper.eq(SubjectRoleEntity::getOrgId, orgId);
        }
        return subjectRoleMapper.selectOne(wrapper.orderByDesc(SubjectRoleEntity::getId).last("LIMIT 1"));
    }

    /** 上限只统计授予租户自身的绑定：平台角色被多个租户共用，全平台计数会使本租户配额被其他租户的用量占满。 */
    private void enforceMaxMembers(Long tenantId, RoleEntity role) {
        if (role.getMaxMembers() == null || role.getMaxMembers() <= 0) {
            return;
        }
        long members = roleService.countActiveMembersInTenant(tenantId, role.getId());
        if (members >= role.getMaxMembers()) {
            throw new BizException(ErrorCode.OPERATION_NOT_ALLOWED,
                    "角色 " + role.getCode() + " 成员数已达上限 " + role.getMaxMembers());
        }
    }

    private LambdaQueryWrapper<SubjectRoleEntity> baseWrapper(Long tenantId, SubjectRoleQuery query) {
        boolean includePlatform = !Boolean.FALSE.equals(query.getIncludePlatform());
        LambdaQueryWrapper<SubjectRoleEntity> wrapper = new LambdaQueryWrapper<SubjectRoleEntity>()
                .in(SubjectRoleEntity::getTenantId,
                        includePlatform ? tenantScope(tenantId) : List.of(nullToPlatform(tenantId)))
                .eq(query.getRoleId() != null, SubjectRoleEntity::getRoleId, query.getRoleId())
                .eq(query.getOrgId() != null, SubjectRoleEntity::getOrgId, query.getOrgId())
                .eq(trimToNull(query.getStatus()) != null, SubjectRoleEntity::getStatus, trimToNull(query.getStatus()))
                .eq(trimToNull(query.getSource()) != null, SubjectRoleEntity::getSource, trimToNull(query.getSource()))
                .le(query.getExpireBefore() != null, SubjectRoleEntity::getExpireAt, query.getExpireBefore());
        if (!Boolean.TRUE.equals(query.getIncludeExpired())) {
            LocalDateTime now = LocalDateTime.now();
            wrapper.and(w -> w.isNull(SubjectRoleEntity::getExpireAt)
                    .or().gt(SubjectRoleEntity::getExpireAt, now));
        }
        if (query.getKeyword() != null) {
            wrapper.and(w -> w.like(SubjectRoleEntity::getRevokeReason, query.getKeyword()).or()
                    .like(SubjectRoleEntity::getCreatedBy, query.getKeyword()));
        }
        return wrapper;
    }

    private PageResult<SubjectRoleVO> toPage(Long tenantId, Page<SubjectRoleEntity> page) {
        return PageResult.of(enrich(tenantId, page.getRecords()), page.getTotal(), page.getCurrent(), page.getSize());
    }

    private List<SubjectRoleVO> enrich(Long tenantId, List<SubjectRoleEntity> bindings) {
        if (bindings == null || bindings.isEmpty()) {
            return List.of();
        }
        Set<Long> roleIds = new LinkedHashSet<>();
        bindings.forEach(binding -> roleIds.add(binding.getRoleId()));
        Map<Long, RoleEntity> roles = new LinkedHashMap<>();
        roleService.rolesByIds(tenantId, roleIds).forEach(role -> roles.put(role.getId(), role));
        Map<String, String> subjectNames = new LinkedHashMap<>();
        List<SubjectRoleVO> vos = new ArrayList<>(bindings.size());
        for (SubjectRoleEntity binding : bindings) {
            RoleEntity role = roles.get(binding.getRoleId());
            SubjectRoleVO vo = SubjectRoleVO.from(binding,
                    role == null ? null : role.getCode(),
                    role == null ? null : role.getName());
            if (SubjectTypes.USER.equals(binding.getSubjectType())) {
                String cacheKey = binding.getTenantId() + ":" + binding.getSubjectId();
                vo.setSubjectName(subjectNames.computeIfAbsent(cacheKey,
                        k -> resolveUserName(binding.getTenantId(), binding.getSubjectId())));
            }
            vos.add(vo);
        }
        return vos;
    }

    /** 角色编码回填，角色已被删除时返回 null，不影响回收主流程。 */
    private String roleCodeOf(Long tenantId, Long roleId) {
        try {
            return roleService.requireRole(tenantId, roleId).getCode();
        } catch (BizException e) {
            return null;
        }
    }

    private String resolveUserName(Long tenantId, Long userId) {
        UserDirectoryPort port = directoryPort();
        if (port == null || userId == null) {
            return null;
        }
        try {
            return port.findById(tenantId, userId)
                    .map(user -> user.getDisplayName() != null && !user.getDisplayName().isBlank()
                            ? user.getDisplayName() : user.getUsername())
                    .orElse(null);
        } catch (Exception e) {
            log.debug("resolve user name failed for {}: {}", userId, e.getMessage());
            return null;
        }
    }

    private UserDirectoryPort directoryPort() {
        try {
            return userDirectoryPort.getIfAvailable();
        } catch (Exception e) {
            return null;
        }
    }

    private void auditDenied(Long tenantId, String subjectType, Long subjectId, RoleEntity role,
                             List<String> conflicts) {
        AuditEvent event = AuditEvent.builder()
                .tenantId(tenantId)
                .category(AuditCategory.AUTHORIZATION)
                .eventType("role.grant_denied")
                .result(AuditResult.DENIED)
                .targetType("ROLE")
                .targetId(String.valueOf(role.getId()))
                .targetName(role.getCode())
                .resource(subjectType + ":" + subjectId)
                .errorCode(ErrorCode.SEPARATION_OF_DUTY.name())
                .errorMessage("违反职责分离约束: " + conflicts)
                .build();
        event.addDetail("conflictRoles", conflicts);
        auditService.record(event);
    }

    private boolean canMutate(Long rowTenantId, Long tenantId) {
        if (rowTenantId == null || rowTenantId.equals(tenantId)) {
            return true;
        }
        return SecurityUtils.isPlatformAdmin() || TenantContext.isTenantBypass();
    }

    private List<Long> mutationScope(Long tenantId) {
        long tenant = nullToPlatform(tenantId);
        if (SecurityUtils.isPlatformAdmin() || TenantContext.isTenantBypass()) {
            return tenant == TenantContext.PLATFORM_TENANT_ID
                    ? List.of(TenantContext.PLATFORM_TENANT_ID)
                    : List.of(TenantContext.PLATFORM_TENANT_ID, tenant);
        }
        return List.of(tenant);
    }

    private List<Long> tenantScope(Long tenantId) {
        long tenant = nullToPlatform(tenantId);
        return tenant == TenantContext.PLATFORM_TENANT_ID
                ? List.of(TenantContext.PLATFORM_TENANT_ID)
                : List.of(TenantContext.PLATFORM_TENANT_ID, tenant);
    }

    private long nullToPlatform(Long tenantId) {
        return tenantId == null ? TenantContext.effectiveTenantId() : tenantId;
    }

    private boolean intersects(Set<String> a, Set<String> b) {
        if (a == null || b == null || a.isEmpty() || b.isEmpty()) {
            return false;
        }
        Set<String> small = a.size() <= b.size() ? a : b;
        Set<String> large = small == a ? b : a;
        for (String token : small) {
            if (large.contains(token)) {
                return true;
            }
        }
        return false;
    }

    private String truncate(String value) {
        if (value == null) {
            return null;
        }
        return value.length() <= MAX_REASON_LENGTH ? value : value.substring(0, MAX_REASON_LENGTH);
    }

    private String trimToNull(String value) {
        return value == null || value.isBlank() ? null : value.trim();
    }
}
