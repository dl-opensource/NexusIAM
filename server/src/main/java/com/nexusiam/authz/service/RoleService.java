package com.nexusiam.authz.service;

import com.baomidou.mybatisplus.core.conditions.query.LambdaQueryWrapper;
import com.baomidou.mybatisplus.extension.plugins.pagination.Page;
import com.nexusiam.audit.AuditCategory;
import com.nexusiam.audit.AuditEvent;
import com.nexusiam.audit.AuditService;
import com.nexusiam.authz.dto.RoleQuery;
import com.nexusiam.authz.dto.RoleSaveRequest;
import com.nexusiam.authz.entity.PermissionEntity;
import com.nexusiam.authz.entity.RoleEntity;
import com.nexusiam.authz.entity.RolePermissionEntity;
import com.nexusiam.authz.entity.SubjectRoleEntity;
import com.nexusiam.authz.mapper.PermissionMapper;
import com.nexusiam.authz.mapper.RoleMapper;
import com.nexusiam.authz.mapper.RolePermissionMapper;
import com.nexusiam.authz.mapper.SubjectRoleMapper;
import com.nexusiam.authz.spi.AuthorizationWritePort;
import com.nexusiam.authz.support.AppScopes;
import com.nexusiam.authz.support.AuthzCache;
import com.nexusiam.authz.support.SubjectTypes;
import com.nexusiam.authz.vo.PermissionVO;
import com.nexusiam.authz.vo.RoleVO;
import com.nexusiam.common.api.BizException;
import com.nexusiam.common.api.ErrorCode;
import com.nexusiam.common.api.PageResult;
import com.nexusiam.common.event.IdentityEvent;
import com.nexusiam.common.event.IdentityEventPublisher;
import com.nexusiam.common.event.IdentityEvents;
import com.nexusiam.common.security.SecurityUtils;
import com.nexusiam.common.tenant.TenantContext;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import java.time.LocalDateTime;
import java.util.ArrayList;
import java.util.Collection;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;

/**
 * 角色服务：CRUD、启停、权限绑定、角色继承展开与职责分离（SoD）元数据解析。
 *
 * <p>角色继承通过 {@code nxi_role.inherit_role_ids}（逗号分隔的角色 ID）实现，
 * 展开时带环检测，最大深度 10 层；互斥约束落在 {@code nxi_role.mutually_exclusive}，
 * 同样支持角色 ID 与角色编码两种写法。</p>
 */
@Slf4j
@Service
@RequiredArgsConstructor
public class RoleService {

    public static final String STATUS_ACTIVE = "ACTIVE";
    public static final String STATUS_DISABLED = "DISABLED";
    public static final String TYPE_SYSTEM = "SYSTEM";
    public static final String TYPE_CUSTOM = "CUSTOM";
    public static final String TYPE_APP = "APP";
    public static final String EFFECT_ALLOW = "ALLOW";

    /** 同步侧的编码字符集校验，正则直接取自保存请求的注解，避免两处定义漂移。 */
    private static final java.util.regex.Pattern ROLE_CODE_PATTERN =
            java.util.regex.Pattern.compile(RoleSaveRequest.CODE_PATTERN);

    /** 角色继承展开的最大深度，防止配置成环时无限递归。 */
    private static final int MAX_INHERIT_DEPTH = 10;

    private final RoleMapper roleMapper;
    private final RolePermissionMapper rolePermissionMapper;
    private final SubjectRoleMapper subjectRoleMapper;
    private final PermissionMapper permissionMapper;
    private final PermissionService permissionService;
    private final AuthzCache authzCache;
    private final AuditService auditService;
    private final IdentityEventPublisher eventPublisher;

    /** 权限绑定差异。 */
    public record BindingDiff(List<String> granted, List<String> revoked) {
        public boolean isEmpty() {
            return granted.isEmpty() && revoked.isEmpty();
        }
    }

    // ============================== CRUD ==============================

    @Transactional(rollbackFor = Exception.class)
    public Long create(Long tenantId, RoleSaveRequest request) {
        return create(tenantId, request, false);
    }

    /**
     * 创建角色。{@code builtin} 只由引导播种传 true：{@link RoleSaveRequest} 刻意不暴露该字段，
     * 管理员不能把自建角色标成系统内置，否则 {@code update} / {@code changeStatus} / {@code delete}
     * 里的三道内置守卫全部失效。
     */
    @Transactional(rollbackFor = Exception.class)
    public Long create(Long tenantId, RoleSaveRequest request, boolean builtin) {
        String type = blankToDefault(request.getType(), TYPE_CUSTOM);
        String scopeType = blankToDefault(request.getScopeType(), "TENANT");
        if (TYPE_APP.equals(type) || "APP".equals(scopeType)) {
            if (request.getAppId() == null) {
                throw new BizException(ErrorCode.BAD_REQUEST, "应用角色必须指定 appId");
            }
        }
        // app_id 是 NOT NULL DEFAULT 0：没指定归属就是 IAM 平台自身。uk_role_code 把 app_id 算进了唯一键，
        // 所以编码查重必须落在同一个应用命名空间里——否则 A 应用的角色会挡住 B 应用的同名角色，
        // 反过来平台角色也会挡住业务应用的同名角色。
        long appId = AppScopes.namespaceOf(request.getAppId());
        if (findByCode(tenantId, request.getCode(), appId).isPresent()) {
            throw new BizException(ErrorCode.CONFLICT, "角色编码已存在: " + request.getCode());
        }
        RoleEntity entity = RoleEntity.builder()
                .tenantId(tenantId)
                .code(request.getCode().trim())
                .name(request.getName().trim())
                .description(request.getDescription())
                .type(type)
                .scopeType(scopeType)
                .scopeId(request.getScopeId())
                .appId(appId)
                .inheritRoleIds(SubjectTypes.joinIds(validatedInheritIds(tenantId, null, request.getInheritRoleIds())))
                .mutuallyExclusive(SubjectTypes.joinCodes(request.getMutuallyExclusive()))
                .maxMembers(request.getMaxMembers() == null ? 0 : request.getMaxMembers())
                .riskLevel(blankToDefault(request.getRiskLevel(), "LOW"))
                .reviewIntervalDays(request.getReviewIntervalDays() == null ? 0 : request.getReviewIntervalDays())
                .systemBuiltin(builtin ? 1 : 0)
                .status(blankToDefault(request.getStatus(), STATUS_ACTIVE))
                .build();
        roleMapper.insert(entity);
        if (request.getPermissionIds() != null && !request.getPermissionIds().isEmpty()) {
            replaceBindings(tenantId, entity.getId(), appId, request.getPermissionIds());
        }
        audit(tenantId, "role.created", entity.getId(), entity.getCode(),
                Map.of("code", entity.getCode(), "type", entity.getType()));
        eventPublisher.publish(IdentityEvent.of("role.created", tenantId)
                .with("roleId", entity.getId()).with("code", entity.getCode()));
        return entity.getId();
    }

    @Transactional(rollbackFor = Exception.class)
    public void update(Long tenantId, Long id, RoleSaveRequest request) {
        RoleEntity entity = requireOwned(tenantId, id);
        boolean builtin = isBuiltin(entity);
        if (request.getCode() != null && !request.getCode().equals(entity.getCode())) {
            if (builtin) {
                throw new BizException(ErrorCode.OPERATION_NOT_ALLOWED, "系统内置角色编码不可修改: " + entity.getCode());
            }
            // 查重落在这一行更新之后的应用命名空间里：请求改了归属就按新归属查，没改就沿用行上的归属。
            long targetAppId = AppScopes.namespaceOf(
                    request.getAppId() != null ? request.getAppId() : entity.getAppId());
            if (findByCode(tenantId, request.getCode(), targetAppId).isPresent()) {
                throw new BizException(ErrorCode.CONFLICT, "角色编码已存在: " + request.getCode());
            }
        }
        if (builtin && request.getType() != null && !request.getType().equals(entity.getType())) {
            throw new BizException(ErrorCode.OPERATION_NOT_ALLOWED, "系统内置角色类型不可修改: " + entity.getCode());
        }
        // 编辑表单同样能写 status，不挡住就等于给 changeStatus 的内置守卫留了一条绕行路径。
        // 只拦「启用 → 停用」这一次跳变：恢复历史遗留的停用内置角色、以及原样提交状态都放行。
        if (builtin && STATUS_DISABLED.equalsIgnoreCase(trimToNull(request.getStatus()))
                && !STATUS_DISABLED.equalsIgnoreCase(entity.getStatus())) {
            throw new BizException(ErrorCode.OPERATION_NOT_ALLOWED, "系统内置角色不可停用: " + entity.getCode());
        }
        RoleEntity update = RoleEntity.builder()
                .id(id)
                .code(builtin ? null : trimToNull(request.getCode()))
                .name(trimToNull(request.getName()))
                .description(request.getDescription())
                .type(builtin ? null : trimToNull(request.getType()))
                .scopeType(trimToNull(request.getScopeType()))
                .scopeId(request.getScopeId())
                .appId(request.getAppId())
                .mutuallyExclusive(request.getMutuallyExclusive() == null ? null
                        : SubjectTypes.joinCodes(request.getMutuallyExclusive()))
                .maxMembers(request.getMaxMembers())
                .riskLevel(trimToNull(request.getRiskLevel()))
                .reviewIntervalDays(request.getReviewIntervalDays())
                .status(trimToNull(request.getStatus()))
                .build();
        if (request.getInheritRoleIds() != null) {
            update.setInheritRoleIds(SubjectTypes.joinIds(
                    validatedInheritIds(tenantId, id, request.getInheritRoleIds())));
        }
        roleMapper.updateById(update);
        boolean authzAffected = request.getInheritRoleIds() != null
                || (request.getStatus() != null && !request.getStatus().equals(entity.getStatus()));
        if (authzAffected) {
            evictRole(tenantId, id);
        }
        if (request.getPermissionIds() != null) {
            bindPermissions(tenantId, id, request.getPermissionIds());
        }
        audit(tenantId, "role.updated", id, entity.getCode(), Map.of("roleId", id));
        eventPublisher.publish(IdentityEvent.of("role.updated", tenantId).with("roleId", id));
    }

    @Transactional(rollbackFor = Exception.class)
    public void changeStatus(Long tenantId, Long id, String status) {
        RoleEntity entity = requireOwned(tenantId, id);
        String target = status == null ? null : status.trim().toUpperCase();
        if (!STATUS_ACTIVE.equals(target) && !STATUS_DISABLED.equals(target)) {
            throw new BizException(ErrorCode.BAD_REQUEST, "状态只允许 ACTIVE/DISABLED");
        }
        if (target.equals(entity.getStatus())) {
            return;
        }
        if (STATUS_DISABLED.equals(target) && isBuiltin(entity)) {
            // 生效角色解析按 status = ACTIVE 过滤，停用内置角色等于把租户管理员自己锁在门外，
            // 而且没人能再启用它，只能进库改数据。内置角色不需要停用——不分配即可。
            throw new BizException(ErrorCode.OPERATION_NOT_ALLOWED, "系统内置角色不可停用: " + entity.getCode());
        }
        RoleEntity update = RoleEntity.builder().id(id).status(target).build();
        roleMapper.updateById(update);
        evictRole(tenantId, id);
        String eventType = STATUS_ACTIVE.equals(target) ? "role.enabled" : "role.disabled";
        audit(tenantId, eventType, id, entity.getCode(),
                Map.of("roleId", id, "from", String.valueOf(entity.getStatus()), "to", target));
        eventPublisher.publish(IdentityEvent.of(eventType, tenantId)
                .with("roleId", id).with("code", entity.getCode()).with("status", target));
    }

    /**
     * 删除角色。系统内置角色拒绝删除；仍有主体绑定时需要 force=true，
     * 强制删除会一并解绑并发布 role.revoked 事件。
     */
    @Transactional(rollbackFor = Exception.class)
    public void delete(Long tenantId, Long id, boolean force) {
        RoleEntity entity = requireOwned(tenantId, id);
        if (isBuiltin(entity)) {
            throw new BizException(ErrorCode.OPERATION_NOT_ALLOWED, "系统内置角色不可删除: " + entity.getCode());
        }
        long inherited = roleMapper.countInheritReferences(tenantId, id);
        if (inherited > 0) {
            throw new BizException(ErrorCode.CONFLICT, "角色被 " + inherited + " 个角色继承，请先解除继承关系");
        }
        LocalDateTime now = LocalDateTime.now();
        List<SubjectRoleEntity> bindings = subjectRoleMapper.selectActiveByRoleId(id, now).stream()
                .filter(binding -> binding.getTenantId() != null && binding.getTenantId().equals(tenantId))
                .toList();
        if (!bindings.isEmpty() && !force) {
            throw new BizException(ErrorCode.CONFLICT,
                    "角色仍有 " + bindings.size() + " 个生效绑定，需 force=true 强制删除");
        }
        if (!bindings.isEmpty()) {
            subjectRoleMapper.delete(new LambdaQueryWrapper<SubjectRoleEntity>()
                    .eq(SubjectRoleEntity::getRoleId, id)
                    .eq(SubjectRoleEntity::getTenantId, tenantId));
            bindings.forEach(binding -> {
                authzCache.evictSubject(binding.getTenantId(), binding.getSubjectType(), binding.getSubjectId());
                eventPublisher.publish(IdentityEvent.of(IdentityEvents.ROLE_REVOKED, tenantId)
                        .with("roleId", id)
                        .with("roleCode", entity.getCode())
                        .with("subjectType", binding.getSubjectType())
                        .with("subjectId", binding.getSubjectId())
                        .with("reason", "role.deleted"));
            });
        }
        rolePermissionMapper.delete(new LambdaQueryWrapper<RolePermissionEntity>()
                .eq(RolePermissionEntity::getRoleId, id)
                .eq(RolePermissionEntity::getTenantId, tenantId));
        roleMapper.deleteById(id);
        authzCache.evictTenant(tenantId);
        audit(tenantId, "role.deleted", id, entity.getCode(),
                Map.of("roleId", id, "revokedBindings", bindings.size(), "force", force));
        eventPublisher.publish(IdentityEvent.of("role.deleted", tenantId)
                .with("roleId", id).with("code", entity.getCode()));
    }

    public RoleVO get(Long tenantId, Long id) {
        RoleEntity entity = requireRole(tenantId, id);
        RoleVO vo = RoleVO.from(entity);
        vo.setMemberCount(countActiveMembers(tenantId, id));
        return vo;
    }

    public PageResult<RoleVO> page(Long tenantId, RoleQuery query) {
        boolean includePlatform = !Boolean.FALSE.equals(query.getIncludePlatform());
        List<Long> scope = tenantScope(tenantId, includePlatform);
        Set<String> ownCodes = scope.size() > 1 ? ownCodes(tenantId) : Set.of();
        LambdaQueryWrapper<RoleEntity> wrapper = new LambdaQueryWrapper<RoleEntity>()
                .in(RoleEntity::getTenantId, scope)
                .eq(trimToNull(query.getType()) != null, RoleEntity::getType, trimToNull(query.getType()))
                .eq(trimToNull(query.getScopeType()) != null, RoleEntity::getScopeType, trimToNull(query.getScopeType()))
                .eq(query.getAppId() != null, RoleEntity::getAppId, query.getAppId())
                .eq(trimToNull(query.getRiskLevel()) != null, RoleEntity::getRiskLevel, trimToNull(query.getRiskLevel()))
                .eq(trimToNull(query.getStatus()) != null, RoleEntity::getStatus, trimToNull(query.getStatus()))
                .eq(query.getBuiltin() != null, RoleEntity::getSystemBuiltin,
                        Boolean.TRUE.equals(query.getBuiltin()) ? 1 : 0)
                .and(query.getKeyword() != null, w -> w
                        .like(RoleEntity::getCode, query.getKeyword()).or()
                        .like(RoleEntity::getName, query.getKeyword()).or()
                        .like(RoleEntity::getDescription, query.getKeyword()))
                .and(!ownCodes.isEmpty(), w -> w
                        .ne(RoleEntity::getTenantId, TenantContext.PLATFORM_TENANT_ID)
                        .or().notIn(RoleEntity::getCode, ownCodes))
                .orderByDesc(RoleEntity::getTenantId)
                .orderByAsc(RoleEntity::getCode);
        Page<RoleEntity> page = roleMapper.selectPage(new Page<>(query.getPageNum(), query.getPageSize()), wrapper);
        Map<Long, Long> memberCounts = new LinkedHashMap<>();
        page.getRecords().forEach(role -> memberCounts.put(role.getId(), countActiveMembers(tenantId, role.getId())));
        List<RoleVO> records = page.getRecords().stream().map(role -> {
            RoleVO vo = RoleVO.from(role);
            vo.setMemberCount(memberCounts.get(role.getId()));
            return vo;
        }).toList();
        return PageResult.of(records, page.getTotal(), page.getCurrent(), page.getSize());
    }

    // ============================== 权限绑定 ==============================

    /** 全量替换角色的权限绑定，返回差异用于事件发布。 */
    @Transactional(rollbackFor = Exception.class)
    public BindingDiff bindPermissions(Long tenantId, Long roleId, Collection<Long> permissionIds) {
        RoleEntity role = requireOwned(tenantId, roleId);
        // 这里重新读了一遍角色，所以「同一次请求里既改归属又改绑定」时，拿到的是改完之后的归属。
        BindingDiff diff = replaceBindings(tenantId, roleId, AppScopes.namespaceOf(role.getAppId()), permissionIds);
        if (diff.isEmpty()) {
            return diff;
        }
        evictRole(tenantId, roleId);
        AuditEvent event = AuditEvent.builder()
                .tenantId(tenantId)
                .category(AuditCategory.AUTHORIZATION)
                .eventType("role.permissions_bound")
                .targetType("ROLE")
                .targetId(String.valueOf(roleId))
                .targetName(role.getCode())
                .build();
        event.addDetail("granted", diff.granted());
        event.addDetail("revoked", diff.revoked());
        auditService.record(event);
        if (!diff.granted().isEmpty()) {
            eventPublisher.publish(IdentityEvent.of(IdentityEvents.PERMISSION_GRANTED, tenantId)
                    .with("roleId", roleId)
                    .with("roleCode", role.getCode())
                    .with("permissionCodes", diff.granted()));
        }
        if (!diff.revoked().isEmpty()) {
            eventPublisher.publish(IdentityEvent.of(IdentityEvents.PERMISSION_REVOKED, tenantId)
                    .with("roleId", roleId)
                    .with("roleCode", role.getCode())
                    .with("permissionCodes", diff.revoked()));
        }
        return diff;
    }

    /** 角色直接绑定的权限 ID（不含继承）。 */
    public List<Long> permissionIdsOf(Long tenantId, Long roleId) {
        requireRole(tenantId, roleId);
        return rolePermissionMapper.selectPermissionIdsByRoleIds(List.of(roleId));
    }

    /** 角色生效的权限点明细（含继承角色）。 */
    public List<PermissionVO> effectivePermissions(Long tenantId, Long roleId) {
        Set<Long> expanded = expandRoleIds(tenantId, List.of(roleId));
        if (expanded.isEmpty()) {
            return List.of();
        }
        List<PermissionEntity> permissions = permissionMapper.selectByRoleIds(tenantId, expanded);
        return permissions.stream().map(PermissionVO::from).toList();
    }

    /**
     * 角色集合展开后的权限编码（含继承角色，只取 ALLOW）。
     *
     * <p>恒定只取 IAM 平台自身这一档（{@code app_id = 0}）。唯一调用方是 NHI 委托范围收敛，
     * 那是 IAM 自己的授权判定；业务应用的权限码不参与，否则一条为应用同步进来的同名权限码
     * 就能改变委托主体的能力集合。</p>
     */
    public Set<String> permissionCodesOfRoles(Long tenantId, Collection<Long> roleIds) {
        Set<Long> expanded = expandRoleIds(tenantId, roleIds);
        if (expanded.isEmpty()) {
            return Set.of();
        }
        return new LinkedHashSet<>(permissionMapper.selectCodesByRoleIds(
                tenantId, expanded, AppScopes.PLATFORM_APP_ID));
    }

    /**
     * 全量替换角色的权限绑定。
     *
     * <p>{@code appId} 是角色自身的应用归属。控制台鉴权恒定只展开 {@code app_id = 0} 的权限码，
     * 因此把一条业务应用的权限点绑到平台角色上，界面会显示绑定成功而鉴权时永远不生效；
     * 反方向同样是一条无消费方的无效绑定。这属于「下拉框提供了一个后端会静默忽略的值」这一类缺陷，
     * 在绑定时显式拒绝优于让它静默无效。</p>
     */
    private BindingDiff replaceBindings(Long tenantId, Long roleId, long appId, Collection<Long> permissionIds) {
        Set<Long> target = new LinkedHashSet<>();
        if (permissionIds != null) {
            permissionIds.stream().filter(java.util.Objects::nonNull).forEach(target::add);
        }
        if (!target.isEmpty()) {
            List<PermissionEntity> found = permissionService.findByIds(tenantId, target);
            if (found.size() != target.size()) {
                Set<Long> known = new LinkedHashSet<>();
                found.forEach(permission -> known.add(permission.getId()));
                List<Long> missing = target.stream().filter(id -> !known.contains(id)).toList();
                throw new BizException(ErrorCode.NOT_FOUND, "权限点不存在: " + missing);
            }
            List<String> foreign = found.stream()
                    .filter(permission -> AppScopes.namespaceOf(permission.getAppId()) != appId)
                    .map(PermissionEntity::getCode)
                    .toList();
            if (!foreign.isEmpty()) {
                throw new BizException(ErrorCode.BAD_REQUEST, "权限点所属应用与角色不一致，无法绑定: " + foreign
                        + "（角色的应用归属为 " + appId + "，0 表示 IAM 平台自身）");
            }
            // findByIds 的读范围含平台目录，租户能拿到 oidc-token:reveal 这类平台专属权限点的 id。
            // 绑到租户自己的角色上就等于把平台能力发给了租户主体，与 requireOwned 的边界同口径。
            if (!SecurityUtils.isPlatformAdmin()) {
                List<String> platformOnly = found.stream()
                        .filter(permission -> isPlatformOwned(permission.getTenantId()))
                        .map(PermissionEntity::getCode)
                        .toList();
                if (!platformOnly.isEmpty()) {
                    throw new BizException(ErrorCode.TENANT_FORBIDDEN,
                            "平台权限点不可绑到租户角色上: " + platformOnly);
                }
            }
        }
        Set<Long> current = new LinkedHashSet<>(rolePermissionMapper.selectPermissionIdsByRoleIds(List.of(roleId)));
        Set<Long> toAdd = new LinkedHashSet<>(target);
        toAdd.removeAll(current);
        Set<Long> toRemove = new LinkedHashSet<>(current);
        toRemove.removeAll(target);

        for (Long permissionId : toAdd) {
            rolePermissionMapper.insert(RolePermissionEntity.builder()
                    .tenantId(tenantId)
                    .roleId(roleId)
                    .permissionId(permissionId)
                    .effect(EFFECT_ALLOW)
                    .build());
        }
        if (!toRemove.isEmpty()) {
            rolePermissionMapper.delete(new LambdaQueryWrapper<RolePermissionEntity>()
                    .eq(RolePermissionEntity::getTenantId, tenantId)
                    .eq(RolePermissionEntity::getRoleId, roleId)
                    .in(RolePermissionEntity::getPermissionId, toRemove));
        }
        Map<Long, String> codeById = new LinkedHashMap<>();
        permissionService.findByIds(tenantId, union(toAdd, toRemove))
                .forEach(permission -> codeById.put(permission.getId(), permission.getCode()));
        List<String> granted = toAdd.stream()
                .map(id -> codeById.getOrDefault(id, String.valueOf(id))).toList();
        List<String> revoked = toRemove.stream()
                .map(id -> codeById.getOrDefault(id, String.valueOf(id))).toList();
        return new BindingDiff(granted, revoked);
    }

    // ============================== 身份源同步 ==============================

    /**
     * 身份源同步入口：按 {@code (idSourceId, externalId)} → {@code (idSourceId, appId, code)}
     * 两级匹配后创建或更新，返回 {@code nxi_role.id}。
     *
     * <p>两级匹配都带 {@code idSourceId}，与 {@code OrgService.upsertFromSource} 同一口径：
     * code 级匹配若不带它，外部系统的 {@code dept_id = "100"} 会匹配到租户里内部
     * {@code code = "100"} 的组织并被<b>静默接管</b>。带上之后编码冲突是一次显式 CONFLICT。</p>
     *
     * <p>更新时刻意<b>不改 {@code appId}</b>。把一条角色移到另一个应用命名空间，会使它已有的权限绑定
     * 全部变成越界绑定，而 {@link #replaceBindings} 的跨档守卫随后会拒绝任何新绑定，
     * 使一个仍可用的角色变成无法维护的角色。管理员修改
     * {@code nxi_id_source.target_app_id} 时，已同步的角色留在原档，新角色落入新档，
     * 迁移由运维显式执行，不由一轮同步隐式完成。</p>
     */
    @Transactional(rollbackFor = Exception.class)
    public Long upsertFromSource(AuthorizationWritePort.RoleUpsertRequest request) {
        Long tenantId = request.getTenantId();
        if (request.getIdSourceId() == null) {
            // 两级匹配都以 idSourceId 为锚。少了它，code 级匹配会退化成「同租户同应用同码即命中」，
            // 那正是要避免的静默接管；而 MP 的 eq(column, null) 生成 "= null" 恒不命中，
            // 于是每一轮同步都变成一次 CONFLICT。两种都不是想要的行为，所以在入口直接拒绝。
            throw new BizException(ErrorCode.BAD_REQUEST, "同步角色必须带上身份源标识");
        }
        long appId = AppScopes.namespaceOf(request.getAppId());
        String code = request.getCode() == null ? null : request.getCode().trim();
        if (code == null || code.isEmpty()) {
            throw new BizException(ErrorCode.BAD_REQUEST, "角色编码不能为空");
        }
        if (!ROLE_CODE_PATTERN.matcher(code).matches()) {
            throw new BizException(ErrorCode.BAD_REQUEST,
                    "角色编码只允许字母、数字、下划线与中划线（当前值：" + code + "）");
        }
        RoleEntity existing = request.getExternalId() == null ? null
                : roleMapper.selectOne(new LambdaQueryWrapper<RoleEntity>()
                        .eq(RoleEntity::getTenantId, tenantId)
                        .eq(RoleEntity::getIdSourceId, request.getIdSourceId())
                        .eq(RoleEntity::getExternalId, request.getExternalId())
                        .last("LIMIT 1"));
        if (existing == null) {
            existing = roleMapper.selectOne(new LambdaQueryWrapper<RoleEntity>()
                    .eq(RoleEntity::getTenantId, tenantId)
                    .eq(RoleEntity::getIdSourceId, request.getIdSourceId())
                    .eq(RoleEntity::getAppId, appId)
                    .eq(RoleEntity::getCode, code)
                    .last("LIMIT 1"));
        }
        if (existing == null) {
            RoleSaveRequest create = new RoleSaveRequest();
            create.setCode(code);
            create.setName(blankToDefault(request.getName(), code));
            create.setDescription(request.getDescription());
            create.setType(request.getType());
            create.setRiskLevel(request.getRiskLevel());
            create.setStatus(request.getStatus());
            // 归属由身份源的 target_app_id 决定，不取角色行上的 type/scopeType：
            // create 里那条「type=APP 或 scopeType=APP 必须指定 appId」的守卫因此不会被绕过——
            // 上游给出 type=APP 而身份源未配置落地应用时显式失败，不得隐式落入平台档。
            create.setAppId(request.getAppId());
            Long id = create(tenantId, create, false);
            RoleEntity stamp = new RoleEntity();
            stamp.setId(id);
            stamp.setIdSourceId(request.getIdSourceId());
            stamp.setExternalId(request.getExternalId());
            roleMapper.updateById(stamp);
            return id;
        }
        if (isBuiltin(existing)) {
            throw new BizException(ErrorCode.OPERATION_NOT_ALLOWED,
                    "系统内置角色不可由同步覆盖: " + existing.getCode());
        }
        RoleEntity update = new RoleEntity();
        update.setId(existing.getId());
        update.setName(request.getName());
        update.setDescription(request.getDescription());
        update.setType(request.getType());
        update.setRiskLevel(request.getRiskLevel());
        update.setStatus(request.getStatus());
        update.setExternalId(request.getExternalId());
        roleMapper.updateById(update);
        evictRole(tenantId, existing.getId());
        audit(tenantId, "role.sync_updated", existing.getId(), existing.getCode(),
                Map.of("code", existing.getCode(), "appId", AppScopes.namespaceOf(existing.getAppId())));
        return existing.getId();
    }

    // ============================== 角色继承 ==============================

    /** 角色集合的传递闭包（含自身），只保留启用中的角色，最大深度 10 层且带环检测。 */
    public List<RoleEntity> expandRoles(Long tenantId, Collection<Long> roleIds) {
        if (roleIds == null || roleIds.isEmpty()) {
            return List.of();
        }
        Set<Long> seeds = new LinkedHashSet<>(roleIds);
        seeds.remove(null);
        if (seeds.isEmpty()) {
            return List.of();
        }
        List<Long> scope = tenantScope(tenantId, true);
        Map<Long, RoleEntity> resolved = new LinkedHashMap<>();
        Set<Long> visited = new LinkedHashSet<>();
        List<Long> frontier = new ArrayList<>(seeds);
        int depth = 0;
        while (!frontier.isEmpty() && depth < MAX_INHERIT_DEPTH) {
            Set<Long> batch = new LinkedHashSet<>();
            for (Long id : frontier) {
                if (id != null && visited.add(id)) {
                    batch.add(id);
                }
            }
            if (batch.isEmpty()) {
                break;
            }
            List<RoleEntity> roles = roleMapper.selectList(new LambdaQueryWrapper<RoleEntity>()
                    .in(RoleEntity::getId, batch)
                    .in(RoleEntity::getTenantId, scope));
            frontier = new ArrayList<>();
            for (RoleEntity role : roles) {
                if (!STATUS_ACTIVE.equals(role.getStatus())) {
                    continue;
                }
                resolved.put(role.getId(), role);
                SubjectTypes.splitIds(role.getInheritRoleIds()).stream()
                        .filter(parentId -> !visited.contains(parentId))
                        .forEach(frontier::add);
            }
            depth++;
        }
        if (!frontier.isEmpty()) {
            log.warn("role inheritance truncated at depth {} for tenant {}, remaining={}",
                    MAX_INHERIT_DEPTH, tenantId, frontier.size());
        }
        return new ArrayList<>(resolved.values());
    }

    public Set<Long> expandRoleIds(Long tenantId, Collection<Long> roleIds) {
        Set<Long> ids = new LinkedHashSet<>();
        expandRoles(tenantId, roleIds).forEach(role -> ids.add(role.getId()));
        return ids;
    }

    // ============================== 职责分离（SoD） ==============================

    /** 角色声明的互斥 token（可能是角色 ID，也可能是角色编码）。 */
    public Set<String> conflictTokens(RoleEntity role) {
        return role == null ? Set.of() : SubjectTypes.splitTokens(role.getMutuallyExclusive());
    }

    /** 解析某角色（含其继承链）声明的互斥角色编码。 */
    public Set<String> conflictRoleCodes(Long tenantId, Long roleId) {
        Set<String> codes = new LinkedHashSet<>();
        Set<String> tokens = new LinkedHashSet<>();
        expandRoles(tenantId, List.of(roleId)).forEach(role -> tokens.addAll(conflictTokens(role)));
        Set<Long> ids = new LinkedHashSet<>();
        for (String token : tokens) {
            Long id = SubjectTypes.parseId(token);
            if (id == null) {
                codes.add(token);
            } else {
                ids.add(id);
            }
        }
        if (!ids.isEmpty()) {
            roleMapper.selectList(new LambdaQueryWrapper<RoleEntity>()
                            .in(RoleEntity::getId, ids)
                            .in(RoleEntity::getTenantId, tenantScope(tenantId, true)))
                    .forEach(role -> codes.add(role.getCode()));
        }
        return codes;
    }

    // ============================== 查询辅助 ==============================

    public List<RoleEntity> rolesByIds(Long tenantId, Collection<Long> ids) {
        if (ids == null || ids.isEmpty()) {
            return List.of();
        }
        Set<Long> distinct = new LinkedHashSet<>(ids);
        distinct.remove(null);
        if (distinct.isEmpty()) {
            return List.of();
        }
        return roleMapper.selectList(new LambdaQueryWrapper<RoleEntity>()
                .in(RoleEntity::getId, distinct)
                .in(RoleEntity::getTenantId, tenantScope(tenantId, true)));
    }

    /**
     * 角色编码 → 角色，<b>只在 IAM 平台自身这一档（{@code app_id = 0}）里查找</b>。
     *
     * <p>{@code app_id} 进了 {@code uk_role_code}，因此「按编码查找角色」不再是全库唯一的。
     * 现有调用方无一例外需要 IAM 自身的角色：租户引导取 {@code TENANT_ADMIN}、
     * 治理激活取承载角色、审批流节点取 {@code SECURITY_ADMIN}、上游 IdP 取默认角色、
     * 引导播种取内置角色。因此两参形态保留原语义，限定平台档；
     * 业务应用的角色走 {@link #findByCode(Long, String, long)}。</p>
     */
    public Optional<RoleEntity> findByCode(Long tenantId, String code) {
        return findByCode(tenantId, code, AppScopes.PLATFORM_APP_ID);
    }

    /** 角色编码 → 角色，限定在指定的应用命名空间里（{@code appId = 0} 即 IAM 平台自身）。 */
    public Optional<RoleEntity> findByCode(Long tenantId, String code, long appId) {
        if (code == null || code.isBlank()) {
            return Optional.empty();
        }
        return Optional.ofNullable(roleMapper.selectByCode(tenantId, code.trim(), appId));
    }

    public Optional<Long> findRoleId(Long tenantId, String code) {
        return findByCode(tenantId, code).map(RoleEntity::getId);
    }

    /** 读取角色（含平台级下发），不存在时抛 NOT_FOUND。 */
    public RoleEntity requireRole(Long tenantId, Long id) {
        RoleEntity entity = id == null ? null : roleMapper.selectOne(new LambdaQueryWrapper<RoleEntity>()
                .eq(RoleEntity::getId, id)
                .in(RoleEntity::getTenantId, tenantScope(tenantId, true))
                .last("LIMIT 1"));
        if (entity == null) {
            throw new BizException(ErrorCode.NOT_FOUND, "角色不存在: " + id);
        }
        return entity;
    }

    /** 授予校验：角色必须存在且处于启用状态。 */
    public RoleEntity requireGrantableRole(Long tenantId, Long id) {
        RoleEntity entity = requireRole(tenantId, id);
        if (!STATUS_ACTIVE.equals(entity.getStatus())) {
            throw new BizException(ErrorCode.OPERATION_NOT_ALLOWED, "角色已停用，无法授予: " + entity.getCode());
        }
        return entity;
    }

    /**
     * 展示用成员数：租户口径只数本租户的绑定（角色读范围含平台目录，不带租户谓词任何租户都能读出
     * 平台内置角色在全平台的绑定规模），平台口径（{@code tenantId = 0}）数全平台；
     * 授予上限判定另走 {@link #countActiveMembersInTenant}。
     */
    public long countActiveMembers(Long tenantId, Long roleId) {
        long tenant = tenantId == null ? TenantContext.effectiveTenantId() : tenantId;
        return countMembers(roleId, tenant == TenantContext.PLATFORM_TENANT_ID ? null : Long.valueOf(tenant));
    }

    /** 授予上限口径：恒定只数授予租户自己的绑定，max_members 是租户内的容量而不是全平台配额。 */
    public long countActiveMembersInTenant(Long tenantId, Long roleId) {
        return countMembers(roleId, tenantId == null ? TenantContext.effectiveTenantId() : tenantId);
    }

    private long countMembers(Long roleId, Long tenantId) {
        Long count = subjectRoleMapper.selectCount(new LambdaQueryWrapper<SubjectRoleEntity>()
                .eq(SubjectRoleEntity::getRoleId, roleId)
                .eq(tenantId != null, SubjectRoleEntity::getTenantId, tenantId)
                .eq(SubjectRoleEntity::getStatus, STATUS_ACTIVE)
                .and(w -> w.isNull(SubjectRoleEntity::getExpireAt)
                        .or().gt(SubjectRoleEntity::getExpireAt, LocalDateTime.now())));
        return count == null ? 0L : count;
    }

    private RoleEntity requireOwned(Long tenantId, Long id) {
        RoleEntity entity = id == null ? null : roleMapper.selectOne(new LambdaQueryWrapper<RoleEntity>()
                .eq(RoleEntity::getId, id)
                .eq(RoleEntity::getTenantId, tenantId)
                .last("LIMIT 1"));
        if (entity == null) {
            RoleEntity visible = requireRole(tenantId, id);
            throw new BizException(ErrorCode.TENANT_FORBIDDEN, "平台内置角色不可由租户修改: " + visible.getCode());
        }
        return entity;
    }

    private Set<Long> validatedInheritIds(Long tenantId, Long selfId, Collection<Long> inheritRoleIds) {
        Set<Long> ids = new LinkedHashSet<>();
        if (inheritRoleIds == null) {
            return ids;
        }
        inheritRoleIds.stream().filter(java.util.Objects::nonNull).forEach(ids::add);
        if (selfId != null) {
            if (ids.remove(selfId)) {
                throw new BizException(ErrorCode.BAD_REQUEST, "角色不能继承自身");
            }
        }
        if (ids.isEmpty()) {
            return ids;
        }
        List<RoleEntity> found = roleMapper.selectList(new LambdaQueryWrapper<RoleEntity>()
                .in(RoleEntity::getId, ids)
                .in(RoleEntity::getTenantId, tenantScope(tenantId, true)));
        if (found.size() != ids.size()) {
            Set<Long> known = new LinkedHashSet<>();
            found.forEach(role -> known.add(role.getId()));
            List<Long> missing = ids.stream().filter(id -> !known.contains(id)).toList();
            throw new BizException(ErrorCode.NOT_FOUND, "被继承的角色不存在: " + missing);
        }
        // 读范围含平台目录，租户管理员拿得到 PLATFORM_ADMIN 的 id；继承它等于把平台全部权限点
        // 拉进自己角色的闭包（expandRoles 同样跨 tenant_id = 0），比直接授予那条路更隐蔽。
        // 口径与 SubjectRoleService#grant 的直接授予守卫完全一致：只挡平台归属，不挡 system_builtin。
        // 租户自有的内置副本（空库播种给引导租户建的那一份）本来就允许租户管理员直接授予，
        // 继承它不会多拿到任何权限；连它一起挡掉会让这些租户的存量角色再也保存不了。
        if (!SecurityUtils.isPlatformAdmin()) {
            List<String> forbidden = found.stream()
                    .filter(role -> isPlatformOwned(role.getTenantId()))
                    .map(RoleEntity::getCode)
                    .toList();
            if (!forbidden.isEmpty()) {
                throw new BizException(ErrorCode.TENANT_FORBIDDEN, "平台内置角色不可被租户角色继承: " + forbidden);
            }
        }
        // 环检测：被继承角色的闭包中不能出现自身
        if (selfId != null) {
            for (RoleEntity role : found) {
                if (expandRoleIds(tenantId, List.of(role.getId())).contains(selfId)) {
                    throw new BizException(ErrorCode.BAD_REQUEST,
                            "角色继承形成环: " + role.getCode() + " 已间接继承当前角色");
                }
            }
        }
        return ids;
    }

    /** 角色变更后的缓存失效：精准失效已绑定主体，再按租户兜底。 */
    private void evictRole(Long tenantId, Long roleId) {
        List<AuthzCache.SubjectRef> refs = new ArrayList<>();
        subjectRoleMapper.selectActiveByRoleId(roleId, LocalDateTime.now())
                .forEach(binding -> refs.add(new AuthzCache.SubjectRef(
                        binding.getTenantId(), binding.getSubjectType(), binding.getSubjectId())));
        authzCache.evictSubjects(refs);
        authzCache.evictTenant(tenantId);
    }

    private boolean isBuiltin(RoleEntity entity) {
        return entity.getSystemBuiltin() != null && entity.getSystemBuiltin() == 1;
    }

    private boolean isPlatformOwned(Long ownerTenantId) {
        return ownerTenantId != null && ownerTenantId == TenantContext.PLATFORM_TENANT_ID;
    }

    private List<Long> tenantScope(Long tenantId, boolean includePlatform) {
        long tenant = tenantId == null ? TenantContext.effectiveTenantId() : tenantId;
        if (!includePlatform || tenant == TenantContext.PLATFORM_TENANT_ID) {
            return List.of(tenant);
        }
        return List.of(TenantContext.PLATFORM_TENANT_ID, tenant);
    }

    /**
     * 本租户已有的角色编码集合，<b>只数 IAM 平台自身这一档（{@code app_id = 0}）</b>。
     *
     * <p>{@code uk_role_code} 把 {@code tenant_id} 与 {@code app_id} 都算进唯一键，所以平台目录行
     * （tenant_id = 0）与租户副本同码并存是合法的，列表里就会看到两行紧挨着。解析口径以
     * {@link RoleMapper#selectByCode} 为准——同一个应用命名空间内租户副本优先，列表也必须一致。
     * 租户一行副本都没有时（启动之后才创建的租户）返回空集，这时平台目录行要照常显示，
     * 不能一并收敛掉。</p>
     *
     * <p>加上 {@code app_id = 0} 这一条是必须的：租户为某个业务应用同步进来的同名角色
     * 并不遮蔽平台目录里的角色，两者是不同的权限。被遮蔽的只可能是平台目录行，
     * 而出厂目录恒在 {@code app_id = 0}，所以这个更窄的集合对每一条真会被遮蔽的行都是精确的。</p>
     */
    private Set<String> ownCodes(Long tenantId) {
        long tenant = tenantId == null ? TenantContext.effectiveTenantId() : tenantId;
        Set<String> codes = new LinkedHashSet<>();
        roleMapper.selectList(new LambdaQueryWrapper<RoleEntity>()
                        .select(RoleEntity::getCode)
                        .eq(RoleEntity::getTenantId, tenant)
                        .eq(RoleEntity::getAppId, AppScopes.PLATFORM_APP_ID))
                .forEach(role -> {
                    if (role.getCode() != null) {
                        codes.add(role.getCode());
                    }
                });
        return codes;
    }

    private Set<Long> union(Set<Long> a, Set<Long> b) {
        Set<Long> all = new LinkedHashSet<>(a);
        all.addAll(b);
        return all;
    }

    private void audit(Long tenantId, String eventType, Long targetId, String targetName,
                       Map<String, Object> detail) {
        AuditEvent event = AuditEvent.builder()
                .tenantId(tenantId)
                .category(AuditCategory.AUTHORIZATION)
                .eventType(eventType)
                .targetType("ROLE")
                .targetId(String.valueOf(targetId))
                .targetName(targetName)
                .build();
        if (detail != null) {
            detail.forEach(event::addDetail);
        }
        auditService.record(event);
    }

    private String blankToDefault(String value, String defaultValue) {
        return value == null || value.isBlank() ? defaultValue : value.trim();
    }

    private String trimToNull(String value) {
        return value == null || value.isBlank() ? null : value.trim();
    }
}
