package com.nexusiam.authz.service;

import com.baomidou.mybatisplus.core.conditions.query.LambdaQueryWrapper;
import com.baomidou.mybatisplus.extension.plugins.pagination.Page;
import com.nexusiam.audit.AuditCategory;
import com.nexusiam.audit.AuditEvent;
import com.nexusiam.audit.AuditService;
import com.nexusiam.authz.dto.PermissionQuery;
import com.nexusiam.authz.dto.PermissionSaveRequest;
import com.nexusiam.authz.entity.PermissionEntity;
import com.nexusiam.authz.mapper.PermissionMapper;
import com.nexusiam.authz.mapper.RolePermissionMapper;
import com.nexusiam.authz.spi.AuthorizationWritePort;
import com.nexusiam.authz.support.AppScopes;
import com.nexusiam.authz.support.AuthzCache;
import com.nexusiam.authz.support.PermissionDefinition;
import com.nexusiam.authz.vo.PermissionTreeVO;
import com.nexusiam.authz.vo.PermissionVO;
import com.nexusiam.common.api.BizException;
import com.nexusiam.common.api.ErrorCode;
import com.nexusiam.common.api.PageResult;
import com.nexusiam.common.event.IdentityEvent;
import com.nexusiam.common.event.IdentityEventPublisher;
import com.nexusiam.common.tenant.TenantContext;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import java.util.ArrayList;
import java.util.Collection;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;

/**
 * 权限点服务：CRUD、树形视图与内置权限播种。
 *
 * <p>租户隔离在查询中显式声明；平台级（tenant_id = 0）权限点对所有租户可见但不可改写。</p>
 *
 * <p>权限点还有第二个隔离维度：所属应用（{@code app_id}，见 {@link AppScopes}）。
 * {@code app_id = 0} 是 IAM 平台自身，出厂目录全在这一档；业务应用的权限点由同步器写入各自的档。
 * 编码只在单个应用内唯一，所以任何按编码的查重与查找都必须带上应用维度，
 * 而控制台鉴权（{@code PermissionMapper#selectCodesByRoleIds}）恒定只展开平台档。</p>
 */
@Slf4j
@Service
@RequiredArgsConstructor
public class PermissionService {

    public static final String STATUS_ACTIVE = "ACTIVE";
    public static final String STATUS_DISABLED = "DISABLED";
    public static final String DEFAULT_MODULE = "GENERAL";
    public static final String DEFAULT_RESOURCE = "GENERIC";

    /** 同步侧的编码字符集校验，正则直接取自保存请求的注解，避免两处定义漂移。 */
    private static final java.util.regex.Pattern PERMISSION_CODE_PATTERN =
            java.util.regex.Pattern.compile(PermissionSaveRequest.CODE_PATTERN);

    private final PermissionMapper permissionMapper;
    private final RolePermissionMapper rolePermissionMapper;
    private final AuthzCache authzCache;
    private final AuditService auditService;
    private final IdentityEventPublisher eventPublisher;

    // ============================== CRUD ==============================

    @Transactional(rollbackFor = Exception.class)
    public Long create(Long tenantId, PermissionSaveRequest request) {
        // app_id 是 NOT NULL DEFAULT 0：没指定归属就是 IAM 平台自身。uk_perm_code 把 app_id 算进了唯一键，
        // 所以编码查重必须落在同一个应用命名空间里——否则平台权限点会挡住业务应用的同名权限点，反之亦然。
        long appId = AppScopes.namespaceOf(request.getAppId());
        if (existsByCode(tenantId, request.getCode(), appId, null)) {
            throw new BizException(ErrorCode.CONFLICT, "权限编码已存在: " + request.getCode());
        }
        PermissionEntity entity = PermissionEntity.builder()
                .tenantId(tenantId)
                .appId(appId)
                .code(request.getCode().trim())
                .name(request.getName().trim())
                .description(request.getDescription())
                .resourceType(blankToDefault(request.getResourceType(), DEFAULT_RESOURCE))
                .resourcePattern(request.getResourcePattern())
                .action(blankToDefault(request.getAction(), "*"))
                .category(blankToDefault(request.getCategory(), DEFAULT_MODULE))
                .riskLevel(blankToDefault(request.getRiskLevel(), "LOW"))
                .systemBuiltin(0)
                .status(blankToDefault(request.getStatus(), STATUS_ACTIVE))
                .build();
        permissionMapper.insert(entity);
        evict(tenantId);
        audit(tenantId, "permission.created", entity.getId(), entity.getCode(),
                Map.of("code", entity.getCode(), "riskLevel", entity.getRiskLevel(), "appId", appId));
        eventPublisher.publish(IdentityEvent.of("permission.created", tenantId)
                .with("permissionId", entity.getId()).with("code", entity.getCode()));
        return entity.getId();
    }

    @Transactional(rollbackFor = Exception.class)
    public void update(Long tenantId, Long id, PermissionSaveRequest request) {
        PermissionEntity entity = requireOwned(tenantId, id);
        if (isBuiltin(entity)) {
            throw new BizException(ErrorCode.OPERATION_NOT_ALLOWED, "系统内置权限点不可修改: " + entity.getCode());
        }
        // 查重落在这一行更新之后的应用命名空间里：请求改了归属就按新归属查，没改就沿用行上的归属。
        long targetAppId = AppScopes.namespaceOf(
                request.getAppId() != null ? request.getAppId() : entity.getAppId());
        if (request.getCode() != null && !request.getCode().equals(entity.getCode())
                && existsByCode(tenantId, request.getCode(), targetAppId, id)) {
            throw new BizException(ErrorCode.CONFLICT, "权限编码已存在: " + request.getCode());
        }
        PermissionEntity update = PermissionEntity.builder()
                .id(id)
                .appId(request.getAppId())
                .code(request.getCode() == null ? null : request.getCode().trim())
                .name(request.getName() == null ? null : request.getName().trim())
                .description(request.getDescription())
                .resourceType(request.getResourceType())
                .resourcePattern(request.getResourcePattern())
                .action(request.getAction())
                .category(request.getCategory())
                .riskLevel(request.getRiskLevel())
                .status(request.getStatus())
                .build();
        permissionMapper.updateById(update);
        evict(tenantId);
        audit(tenantId, "permission.updated", id, entity.getCode(),
                Map.of("before", entity.getCode(), "after", update.getCode() == null ? entity.getCode() : update.getCode()));
        eventPublisher.publish(IdentityEvent.of("permission.updated", tenantId).with("permissionId", id));
    }

    @Transactional(rollbackFor = Exception.class)
    public void delete(Long tenantId, Long id) {
        PermissionEntity entity = requireOwned(tenantId, id);
        if (isBuiltin(entity)) {
            throw new BizException(ErrorCode.OPERATION_NOT_ALLOWED, "系统内置权限点不可删除: " + entity.getCode());
        }
        long bound = rolePermissionMapper.countByPermissionId(id);
        if (bound > 0) {
            throw new BizException(ErrorCode.CONFLICT, "权限点已被 " + bound + " 个角色引用，请先解绑");
        }
        permissionMapper.deleteById(id);
        evict(tenantId);
        audit(tenantId, "permission.deleted", id, entity.getCode(), Map.of("code", entity.getCode()));
        eventPublisher.publish(IdentityEvent.of("permission.deleted", tenantId)
                .with("permissionId", id).with("code", entity.getCode()));
    }

    public PermissionVO get(Long tenantId, Long id) {
        return PermissionVO.from(requireVisible(tenantId, id));
    }

    // ============================== 查询 ==============================

    public PageResult<PermissionVO> page(Long tenantId, PermissionQuery query) {
        boolean includePlatform = !Boolean.FALSE.equals(query.getIncludePlatform());
        List<Long> scope = tenantScope(tenantId, includePlatform);
        Set<String> ownCodes = scope.size() > 1 ? ownCodes(tenantId) : Set.of();
        LambdaQueryWrapper<PermissionEntity> wrapper = new LambdaQueryWrapper<PermissionEntity>()
                .in(PermissionEntity::getTenantId, scope)
                .eq(query.getAppId() != null, PermissionEntity::getAppId, query.getAppId())
                .eq(query.getCategory() != null && !query.getCategory().isBlank(),
                        PermissionEntity::getCategory, trimToNull(query.getCategory()))
                .eq(query.getResourceType() != null && !query.getResourceType().isBlank(),
                        PermissionEntity::getResourceType, trimToNull(query.getResourceType()))
                .eq(query.getAction() != null && !query.getAction().isBlank(),
                        PermissionEntity::getAction, trimToNull(query.getAction()))
                .eq(query.getRiskLevel() != null && !query.getRiskLevel().isBlank(),
                        PermissionEntity::getRiskLevel, trimToNull(query.getRiskLevel()))
                .eq(query.getStatus() != null && !query.getStatus().isBlank(),
                        PermissionEntity::getStatus, trimToNull(query.getStatus()))
                .eq(query.getBuiltin() != null, PermissionEntity::getSystemBuiltin,
                        Boolean.TRUE.equals(query.getBuiltin()) ? 1 : 0)
                .and(query.getKeyword() != null, w -> w
                        .like(PermissionEntity::getCode, query.getKeyword()).or()
                        .like(PermissionEntity::getName, query.getKeyword()).or()
                        .like(PermissionEntity::getDescription, query.getKeyword()))
                .and(!ownCodes.isEmpty(), w -> w
                        .ne(PermissionEntity::getTenantId, TenantContext.PLATFORM_TENANT_ID)
                        .or().notIn(PermissionEntity::getCode, ownCodes))
                .orderByAsc(PermissionEntity::getCategory)
                .orderByAsc(PermissionEntity::getCode);
        Page<PermissionEntity> page = permissionMapper.selectPage(
                new Page<>(query.getPageNum(), query.getPageSize()), wrapper);
        return PageResult.of(page.getRecords().stream().map(PermissionVO::from).toList(),
                page.getTotal(), page.getCurrent(), page.getSize());
    }

    /** 权限树：模块（category）→ 资源（resource_type）→ 权限点。 */
    public List<PermissionTreeVO> tree(Long tenantId) {
        return tree(tenantId, null);
    }

    /**
     * 权限树，可选按应用命名空间收窄。
     *
     * <p>{@code appId} 为 null 表示不收窄，返回本租户可见的全部权限点 —— 模块筛选下拉要的就是这个。
     * 给了值就只返回 {@code nxi_permission.app_id} 等于该档的行：角色配权限点时必须用这一档，
     * 因为 {@link RoleService#bindPermissions} 会指名拒绝跨命名空间的绑定
     * （{@code RoleService.replaceBindings}），把全租户的权限点摆出来等于让管理员勾一批
     * 保存时注定被拒的选项。</p>
     *
     * <p>{@code appId} 经 {@link AppScopes#namespaceOf} 归一，null 与 0 都指 IAM 平台自身。</p>
     */
    public List<PermissionTreeVO> tree(Long tenantId, Long appId) {
        List<Long> scope = tenantScope(tenantId, true);
        Set<String> ownCodes = scope.size() > 1 ? ownCodes(tenantId) : Set.of();
        boolean scoped = appId != null;
        long namespace = AppScopes.namespaceOf(appId);
        List<PermissionEntity> all = permissionMapper.selectList(new LambdaQueryWrapper<PermissionEntity>()
                .in(PermissionEntity::getTenantId, scope)
                .eq(scoped, PermissionEntity::getAppId, namespace)
                .and(!ownCodes.isEmpty(), w -> w
                        .ne(PermissionEntity::getTenantId, TenantContext.PLATFORM_TENANT_ID)
                        .or().notIn(PermissionEntity::getCode, ownCodes))
                .orderByAsc(PermissionEntity::getCategory)
                .orderByAsc(PermissionEntity::getResourceType)
                .orderByAsc(PermissionEntity::getCode));
        Map<String, Map<String, List<PermissionVO>>> grouped = new LinkedHashMap<>();
        for (PermissionEntity entity : all) {
            String module = blankToDefault(entity.getCategory(), DEFAULT_MODULE);
            String resource = blankToDefault(entity.getResourceType(), DEFAULT_RESOURCE);
            grouped.computeIfAbsent(module, k -> new LinkedHashMap<>())
                    .computeIfAbsent(resource, k -> new ArrayList<>())
                    .add(PermissionVO.from(entity));
        }
        List<PermissionTreeVO> tree = new ArrayList<>();
        grouped.forEach((module, resources) -> {
            PermissionTreeVO node = new PermissionTreeVO();
            node.setModule(module);
            List<PermissionTreeVO.ResourceNode> resourceNodes = new ArrayList<>();
            int total = 0;
            for (Map.Entry<String, List<PermissionVO>> entry : resources.entrySet()) {
                PermissionTreeVO.ResourceNode resourceNode = new PermissionTreeVO.ResourceNode();
                resourceNode.setResource(entry.getKey());
                resourceNode.setPermissions(entry.getValue());
                resourceNode.setTotal(entry.getValue().size());
                total += entry.getValue().size();
                resourceNodes.add(resourceNode);
            }
            node.setResources(resourceNodes);
            node.setTotal(total);
            tree.add(node);
        });
        return tree;
    }

    public List<PermissionEntity> findByIds(Long tenantId, Collection<Long> ids) {
        if (ids == null || ids.isEmpty()) {
            return List.of();
        }
        Set<Long> distinct = new LinkedHashSet<>(ids);
        distinct.remove(null);
        if (distinct.isEmpty()) {
            return List.of();
        }
        return permissionMapper.selectList(new LambdaQueryWrapper<PermissionEntity>()
                .in(PermissionEntity::getId, distinct)
                .in(PermissionEntity::getTenantId, tenantScope(tenantId, true)));
    }

    /**
     * 按编码批量查权限点，<b>必须指定应用命名空间</b>。
     *
     * <p>{@code app_id} 进了 {@code uk_perm_code} 之后，编码不再全局唯一：同一个编码可以在
     * IAM 平台自身与每个业务应用里各有一行。少了这一维，按编码查到的可能是别的应用的权限点。
     * 刻意用原始类型 {@code long}：漏传就是编译错误，而不是一个静默的 null。</p>
     */
    public List<PermissionEntity> findByCodes(Long tenantId, Collection<String> codes, long appId) {
        if (codes == null || codes.isEmpty()) {
            return List.of();
        }
        Set<String> distinct = new LinkedHashSet<>();
        codes.forEach(code -> {
            if (code != null && !code.isBlank()) {
                distinct.add(code.trim());
            }
        });
        if (distinct.isEmpty()) {
            return List.of();
        }
        return permissionMapper.selectList(new LambdaQueryWrapper<PermissionEntity>()
                .in(PermissionEntity::getCode, distinct)
                .eq(PermissionEntity::getAppId, appId)
                .in(PermissionEntity::getTenantId, tenantScope(tenantId, true)));
    }

    public List<String> codesByIds(Long tenantId, Collection<Long> ids) {
        return findByIds(tenantId, ids).stream().map(PermissionEntity::getCode).toList();
    }

    public PermissionEntity requireVisible(Long tenantId, Long id) {
        PermissionEntity entity = id == null ? null : permissionMapper.selectOne(
                new LambdaQueryWrapper<PermissionEntity>()
                        .eq(PermissionEntity::getId, id)
                        .in(PermissionEntity::getTenantId, tenantScope(tenantId, true))
                        .last("LIMIT 1"));
        if (entity == null) {
            throw new BizException(ErrorCode.NOT_FOUND, "权限点不存在: " + id);
        }
        return entity;
    }

    // ============================== 内置权限播种 ==============================

    /**
     * 幂等播种内置权限点：已存在的编码跳过，缺失的补齐。引导组件在租户初始化时调用。
     *
     * <p>播种恒定落在 IAM 平台自身这一档（{@code app_id = 0}），<b>查重也必须带上这一条</b>：
     * 否则租户为某个业务应用同步进来的同名权限码会被当成「已经播种过了」，
     * 平台内置权限点就此被静默跳过——而控制台鉴权只展开 {@code app_id = 0}，
     * 结果是这个租户彻底失去那个权限点，且没有任何报错。</p>
     *
     * @return 实际新增的数量
     */
    @Transactional(rollbackFor = Exception.class)
    public int ensureBuiltInPermissions(Long tenantId, List<PermissionDefinition> definitions) {
        if (definitions == null || definitions.isEmpty()) {
            return 0;
        }
        long tenant = tenantId == null ? TenantContext.PLATFORM_TENANT_ID : tenantId;
        Set<String> codes = new LinkedHashSet<>();
        definitions.forEach(definition -> {
            if (definition != null && definition.code() != null && !definition.code().isBlank()) {
                codes.add(definition.code().trim());
            }
        });
        Set<String> existing = new LinkedHashSet<>();
        if (codes.isEmpty()) {
            return 0;
        }
        permissionMapper.selectList(new LambdaQueryWrapper<PermissionEntity>()
                        .eq(PermissionEntity::getTenantId, tenant)
                        .eq(PermissionEntity::getAppId, AppScopes.PLATFORM_APP_ID)
                        .in(PermissionEntity::getCode, codes)
                        .select(PermissionEntity::getCode))
                .forEach(entity -> existing.add(entity.getCode()));

        List<String> created = new ArrayList<>();
        for (PermissionDefinition definition : definitions) {
            if (definition == null || definition.code() == null || definition.code().isBlank()) {
                continue;
            }
            String code = definition.code().trim();
            if (existing.contains(code)) {
                continue;
            }
            PermissionEntity entity = PermissionEntity.builder()
                    .tenantId(tenant)
                    // 列的默认值就是 0，这里仍然显式写出来：内置目录属于哪一档应该在读代码时看得见
                    .appId(AppScopes.PLATFORM_APP_ID)
                    .code(code)
                    .name(definition.name() == null || definition.name().isBlank() ? code : definition.name())
                    .description(definition.description())
                    .resourceType(definition.safeResource())
                    .action(definition.safeAction())
                    .category(definition.safeModule())
                    .riskLevel("LOW")
                    .systemBuiltin(definition.builtin() ? 1 : 0)
                    .status(STATUS_ACTIVE)
                    .build();
            try {
                permissionMapper.insert(entity);
                existing.add(code);
                created.add(code);
            } catch (org.springframework.dao.DuplicateKeyException e) {
                log.debug("builtin permission {} already exists for tenant {}", code, tenant);
            }
        }
        if (!created.isEmpty()) {
            evict(tenant);
            AuditEvent event = AuditEvent.builder()
                    .tenantId(tenant)
                    .category(AuditCategory.AUTHORIZATION)
                    .eventType("permission.builtin_seeded")
                    .targetType("PERMISSION")
                    .targetId(String.valueOf(tenant))
                    .targetName("内置权限点播种")
                    .build();
            event.addDetail("created", created);
            event.addDetail("count", created.size());
            auditService.record(event);
        }
        return created.size();
    }

    // ============================== 身份源同步 ==============================

    /**
     * 身份源同步入口：按 {@code (idSourceId, externalId)} → {@code (idSourceId, appId, code)}
     * 两级匹配后创建或更新，返回 {@code nxi_permission.id}。
     *
     * <p>两级匹配都带 {@code idSourceId}，与 {@code OrgService.upsertFromSource} 同一口径：
     * code 级匹配若不带它，外部系统的 {@code dept_id = "100"} 会匹配到租户里内部
     * {@code code = "100"} 的组织并被<b>静默接管</b>（改名、写入外部身份标记，
     * 审计只留一条 {@code org.sync_updated}）。带上之后编码冲突是一次显式 CONFLICT，
     * 由运维决定合并还是改名。</p>
     *
     * <p>更新走 {@code updateById}，MyBatis-Plus 全局的 NOT_NULL 策略会跳过 null 字段，
     * 因此「源里这个值是空的」与「源未提供这个字段」在这里都表现为保留原值。刻意不引入
     * {@code UserWritePort.governedFields} 那一层：授权目录里没有「保留旧值会把验证码投递到其他主体手机号」
     * 这类字段，一次全量拉取覆盖即可。</p>
     */
    @Transactional(rollbackFor = Exception.class)
    public Long upsertFromSource(AuthorizationWritePort.PermissionUpsertRequest request) {
        Long tenantId = request.getTenantId();
        if (request.getIdSourceId() == null) {
            // 两级匹配都以 idSourceId 为锚。少了它，code 级匹配会退化成「同租户同应用同码即命中」，
            // 那正是上面注释里要避免的静默接管；而 MP 的 eq(column, null) 会生成 "= null" 恒不命中，
            // 于是每一轮同步都变成一次 CONFLICT。两种都不是想要的行为，所以在入口直接拒绝。
            throw new BizException(ErrorCode.BAD_REQUEST, "同步权限点必须带上身份源标识");
        }
        long appId = AppScopes.namespaceOf(request.getAppId());
        String code = trimToNull(request.getCode());
        if (code == null) {
            throw new BizException(ErrorCode.BAD_REQUEST, "权限编码不能为空");
        }
        if (!PERMISSION_CODE_PATTERN.matcher(code).matches()) {
            throw new BizException(ErrorCode.BAD_REQUEST,
                    "权限编码只允许字母、数字、冒号、点、下划线、中划线与 *（当前值：" + code + "）");
        }
        PermissionEntity existing = request.getExternalId() == null ? null
                : permissionMapper.selectOne(new LambdaQueryWrapper<PermissionEntity>()
                        .eq(PermissionEntity::getTenantId, tenantId)
                        .eq(PermissionEntity::getIdSourceId, request.getIdSourceId())
                        .eq(PermissionEntity::getExternalId, request.getExternalId())
                        .last("LIMIT 1"));
        if (existing == null) {
            existing = permissionMapper.selectOne(new LambdaQueryWrapper<PermissionEntity>()
                    .eq(PermissionEntity::getTenantId, tenantId)
                    .eq(PermissionEntity::getIdSourceId, request.getIdSourceId())
                    .eq(PermissionEntity::getAppId, appId)
                    .eq(PermissionEntity::getCode, code)
                    .last("LIMIT 1"));
        }
        if (existing == null) {
            PermissionSaveRequest create = new PermissionSaveRequest();
            create.setCode(code);
            create.setName(blankToDefault(request.getName(), code));
            create.setDescription(request.getDescription());
            create.setAppId(appId);
            create.setResourceType(request.getResourceType());
            create.setResourcePattern(request.getResourcePattern());
            create.setAction(request.getAction());
            create.setCategory(request.getCategory());
            create.setRiskLevel(request.getRiskLevel());
            create.setStatus(request.getStatus());
            Long id = create(tenantId, create);
            PermissionEntity stamp = new PermissionEntity();
            stamp.setId(id);
            stamp.setIdSourceId(request.getIdSourceId());
            stamp.setExternalId(request.getExternalId());
            permissionMapper.updateById(stamp);
            return id;
        }
        if (isBuiltin(existing)) {
            // 出厂目录 system_builtin = 1，两级匹配本来也命中不了它（内置行的 idSourceId 恒为 null）。
            // 这一道守卫防的是另一种情况：管理员先手工建了一条同码权限点、又把它标成了内置。
            throw new BizException(ErrorCode.OPERATION_NOT_ALLOWED,
                    "系统内置权限点不可由同步覆盖: " + existing.getCode());
        }
        PermissionEntity update = new PermissionEntity();
        update.setId(existing.getId());
        update.setName(request.getName());
        update.setDescription(request.getDescription());
        update.setResourceType(request.getResourceType());
        update.setResourcePattern(request.getResourcePattern());
        update.setAction(request.getAction());
        update.setCategory(request.getCategory());
        update.setRiskLevel(request.getRiskLevel());
        update.setStatus(request.getStatus());
        update.setExternalId(request.getExternalId());
        permissionMapper.updateById(update);
        evict(tenantId);
        audit(tenantId, "permission.sync_updated", existing.getId(), existing.getCode(),
                Map.of("code", existing.getCode(), "appId", appId));
        return existing.getId();
    }

    // ============================== 内部方法 ==============================

    private PermissionEntity requireOwned(Long tenantId, Long id) {
        PermissionEntity entity = id == null ? null : permissionMapper.selectOne(
                new LambdaQueryWrapper<PermissionEntity>()
                        .eq(PermissionEntity::getId, id)
                        .eq(PermissionEntity::getTenantId, tenantId)
                        .last("LIMIT 1"));
        if (entity == null) {
            PermissionEntity platform = requireVisible(tenantId, id);
            throw new BizException(ErrorCode.TENANT_FORBIDDEN, "平台内置权限点不可由租户修改: " + platform.getCode());
        }
        return entity;
    }

    /** 编码查重必须带应用维度：{@code uk_perm_code} 是 (tenant_id, app_id, code)，编码只在单个应用内唯一。 */
    private boolean existsByCode(Long tenantId, String code, long appId, Long excludeId) {
        Long count = permissionMapper.selectCount(new LambdaQueryWrapper<PermissionEntity>()
                .eq(PermissionEntity::getTenantId, tenantId)
                .eq(PermissionEntity::getAppId, appId)
                .eq(PermissionEntity::getCode, code)
                .ne(excludeId != null, PermissionEntity::getId, excludeId));
        return count != null && count > 0;
    }

    private boolean isBuiltin(PermissionEntity entity) {
        return entity.getSystemBuiltin() != null && entity.getSystemBuiltin() == 1;
    }

    private List<Long> tenantScope(Long tenantId, boolean includePlatform) {
        long tenant = tenantId == null ? TenantContext.effectiveTenantId() : tenantId;
        if (!includePlatform || tenant == TenantContext.PLATFORM_TENANT_ID) {
            return List.of(tenant);
        }
        return List.of(TenantContext.PLATFORM_TENANT_ID, tenant);
    }

    /**
     * 本租户已有的权限编码集合，<b>只数 IAM 平台自身这一档（{@code app_id = 0}）</b>。
     *
     * <p>出厂权限点会同时播种到平台（tenant_id = 0）与引导租户，而 {@code uk_perm_code} 把
     * {@code tenant_id} 与 {@code app_id} 都算进唯一键，所以同码并存合法，列表与权限树里就会出现两行。
     * 收敛口径与角色的 {@code RoleMapper#selectByCode} 一致：同一个应用命名空间内租户副本优先。
     * 只在租户范围真的跨了平台时才调用——启动之后新建的租户一行副本都没有，这时平台目录行必须照常显示。</p>
     *
     * <p>加上 {@code app_id = 0} 这一条是必须的：租户为某个业务应用同步进来的同名权限码
     * 并不遮蔽平台目录里的权限点，两者是不同的权限。被遮蔽的只可能是平台目录行，
     * 而出厂目录恒在 {@code app_id = 0}，所以这个更窄的集合对每一条真会被遮蔽的行都是精确的。</p>
     */
    private Set<String> ownCodes(Long tenantId) {
        long tenant = tenantId == null ? TenantContext.effectiveTenantId() : tenantId;
        Set<String> codes = new LinkedHashSet<>();
        permissionMapper.selectList(new LambdaQueryWrapper<PermissionEntity>()
                        .select(PermissionEntity::getCode)
                        .eq(PermissionEntity::getTenantId, tenant)
                        .eq(PermissionEntity::getAppId, AppScopes.PLATFORM_APP_ID))
                .forEach(permission -> {
                    if (permission.getCode() != null) {
                        codes.add(permission.getCode());
                    }
                });
        return codes;
    }

    private void evict(Long tenantId) {
        authzCache.evictTenant(tenantId);
    }

    private void audit(Long tenantId, String eventType, Long targetId, String targetName,
                       Map<String, Object> detail) {
        AuditEvent event = AuditEvent.builder()
                .tenantId(tenantId)
                .category(AuditCategory.AUTHORIZATION)
                .eventType(eventType)
                .targetType("PERMISSION")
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
