package com.nexusiam.authz.service;

import com.baomidou.mybatisplus.core.conditions.query.LambdaQueryWrapper;
import com.baomidou.mybatisplus.extension.plugins.pagination.Page;
import com.nexusiam.app.entity.AppEntity;
import com.nexusiam.app.mapper.AppMapper;
import com.nexusiam.audit.AuditCategory;
import com.nexusiam.audit.AuditEvent;
import com.nexusiam.audit.AuditService;
import com.nexusiam.authz.dto.AppGrantQuery;
import com.nexusiam.authz.dto.AppGrantSaveRequest;
import com.nexusiam.authz.entity.AppGrantEntity;
import com.nexusiam.authz.mapper.AppGrantMapper;
import com.nexusiam.authz.support.SubjectScopeResolver;
import com.nexusiam.authz.support.SubjectTypes;
import com.nexusiam.authz.vo.AppGrantVO;
import com.nexusiam.common.api.BizException;
import com.nexusiam.common.api.ErrorCode;
import com.nexusiam.common.api.PageQuery;
import com.nexusiam.common.api.PageResult;
import com.nexusiam.common.event.IdentityEvent;
import com.nexusiam.common.event.IdentityEventPublisher;
import com.nexusiam.common.security.SecurityUtils;
import com.nexusiam.common.tenant.TenantContext;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.dao.DuplicateKeyException;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import java.time.LocalDateTime;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;

/**
 * 应用授权服务：谁可以 SSO 到哪个应用，以及在应用内映射成什么角色。
 *
 * <p>授权主体支持 USER / GROUP / ROLE / ORG，读取时会把用户所属组、组织（含祖先链）
 * 与用户生效角色上的授权一并合并；已过期的授权不会出现在任何读路径中。</p>
 */
@Slf4j
@Service
@RequiredArgsConstructor
public class AppGrantService {

    private final AppGrantMapper appGrantMapper;
    private final SubjectRoleService subjectRoleService;
    private final SubjectScopeResolver scopeResolver;
    private final AuditService auditService;
    private final IdentityEventPublisher eventPublisher;
    private final AppMapper appMapper;

    // ============================== 授权 / 回收 ==============================

    @Transactional(rollbackFor = Exception.class)
    public Long grant(Long tenantId, AppGrantSaveRequest request, String operator) {
        String subjectType = SubjectTypes.requireAppGrantType(request.getSubjectType());
        if (request.getAppId() == null || request.getSubjectId() == null) {
            throw new BizException(ErrorCode.BAD_REQUEST, "应用 ID 与主体 ID 不能为空");
        }
        if (request.getExpireAt() != null && request.getExpireAt().isBefore(LocalDateTime.now())) {
            throw new BizException(ErrorCode.BAD_REQUEST, "到期时间必须晚于当前时间");
        }
        requireGrantableApp(tenantId, request.getAppId());
        AppGrantEntity existing = findExisting(tenantId, request.getAppId(), subjectType, request.getSubjectId());
        if (existing != null && !canMutate(existing.getTenantId(), tenantId)) {
            throw new BizException(ErrorCode.TENANT_FORBIDDEN, "该应用授权由平台下发，租户不可变更");
        }
        Long id;
        if (existing != null) {
            AppGrantEntity update = AppGrantEntity.builder()
                    .id(existing.getId())
                    .appRole(request.getAppRole())
                    .expireAt(request.getExpireAt())
                    .build();
            appGrantMapper.updateById(update);
            id = existing.getId();
        } else {
            AppGrantEntity entity = AppGrantEntity.builder()
                    .tenantId(tenantId)
                    .appId(request.getAppId())
                    .subjectType(subjectType)
                    .subjectId(request.getSubjectId())
                    .appRole(request.getAppRole())
                    .expireAt(request.getExpireAt())
                    .createdBy(operator)
                    .build();
            try {
                appGrantMapper.insert(entity);
            } catch (DuplicateKeyException e) {
                throw new BizException(ErrorCode.CONFLICT, "该主体已被授权访问此应用");
            }
            id = entity.getId();
        }
        AuditEvent event = AuditEvent.builder()
                .tenantId(tenantId)
                .category(AuditCategory.AUTHORIZATION)
                .eventType("app_grant.granted")
                .actorName(operator)
                .targetType("APP_GRANT")
                .targetId(String.valueOf(id))
                .targetName(subjectType + ":" + request.getSubjectId())
                .appId(request.getAppId())
                .build();
        event.addDetail("appId", request.getAppId());
        event.addDetail("subjectType", subjectType);
        event.addDetail("subjectId", request.getSubjectId());
        event.addDetail("appRole", request.getAppRole());
        event.addDetail("expireAt", request.getExpireAt() == null ? "NEVER" : request.getExpireAt().toString());
        auditService.record(event);
        eventPublisher.publish(IdentityEvent.of("app_grant.granted", tenantId)
                .with("appId", request.getAppId())
                .with("subjectType", subjectType)
                .with("subjectId", request.getSubjectId())
                .with("appRole", request.getAppRole()));
        return id;
    }

    /**
     * 授权行指向的应用必须存在，且（平台下发之外）必须属于写这一行的租户。
     *
     * <p>为什么必须拦：读侧是按<b>应用自己的租户</b>查的（{@code tenantScope(appTenant)} = [0, 应用租户]），
     * 因此一行「A 租户 + B 租户的应用」写进去后，在两个租户的读路径上都不会被命中：
     * 页面显示已授权，实际谁都登不进去。</p>
     *
     * <p>平台下发（{@code tenantId = 0}）例外：那是平台给任何租户的应用下发的授权行，
     * 读侧的 {@code tenantScope} 本来就包含 0。</p>
     */
    private void requireGrantableApp(Long tenantId, Long appId) {
        // 直接读 Mapper 而不是 AppService#findById：AppService 依赖 OidcClientRegistrar，
        // 后者需要 PasswordEncoder，SecurityConfig 又依赖 TokenClaimService → AuthzQueryService → 本服务。
        // 再补一条「本服务 → AppService」的边会让上下文启动时因 Bean 循环依赖失败，
        // 而不装配上下文的单元测试覆盖不到这一层。
        // 语义与 AppService#findById 一致：同为 appMapper.selectById，不做租户断言。
        AppEntity app = appMapper.selectById(appId);
        if (app == null) {
            throw new BizException(ErrorCode.APP_NOT_FOUND, "应用 id=" + appId + " 不存在，无法为它授权");
        }
        if (tenantId == null || tenantId == TenantContext.PLATFORM_TENANT_ID) {
            return;
        }
        if (!tenantId.equals(app.getTenantId())) {
            throw new BizException(ErrorCode.TENANT_FORBIDDEN, "应用 " + app.getCode()
                    + " 不属于当前租户，不能为它创建应用授权");
        }
    }

    @Transactional(rollbackFor = Exception.class)
    public void revoke(Long tenantId, Long id, String reason, String operator) {
        AppGrantEntity entity = requireOwned(tenantId, id);
        appGrantMapper.deleteById(id);
        AuditEvent event = AuditEvent.builder()
                .tenantId(tenantId)
                .category(AuditCategory.AUTHORIZATION)
                .eventType("app_grant.revoked")
                .actorName(operator)
                .targetType("APP_GRANT")
                .targetId(String.valueOf(id))
                .targetName(entity.getSubjectType() + ":" + entity.getSubjectId())
                .appId(entity.getAppId())
                .build();
        event.addDetail("appId", entity.getAppId());
        event.addDetail("subjectType", entity.getSubjectType());
        event.addDetail("subjectId", entity.getSubjectId());
        event.addDetail("reason", reason);
        auditService.record(event);
        eventPublisher.publish(IdentityEvent.of("app_grant.revoked", tenantId)
                .with("appId", entity.getAppId())
                .with("subjectType", entity.getSubjectType())
                .with("subjectId", entity.getSubjectId())
                .with("reason", reason));
    }

    // ============================== 查询 ==============================

    public PageResult<AppGrantVO> page(Long tenantId, AppGrantQuery query) {
        LambdaQueryWrapper<AppGrantEntity> wrapper = new LambdaQueryWrapper<AppGrantEntity>()
                .in(AppGrantEntity::getTenantId, scope(tenantId, query.getIncludePlatform()))
                .eq(query.getAppId() != null, AppGrantEntity::getAppId, query.getAppId())
                .eq(trimToNull(query.getSubjectType()) != null, AppGrantEntity::getSubjectType,
                        trimToNull(query.getSubjectType()) == null ? null : query.getSubjectType().trim().toUpperCase())
                .eq(query.getSubjectId() != null, AppGrantEntity::getSubjectId, query.getSubjectId())
                .eq(trimToNull(query.getAppRole()) != null, AppGrantEntity::getAppRole, trimToNull(query.getAppRole()))
                .orderByDesc(AppGrantEntity::getId);
        applyExpiry(wrapper, query.getIncludeExpired());
        if (query.getKeyword() != null) {
            wrapper.and(w -> w.like(AppGrantEntity::getAppRole, query.getKeyword()).or()
                    .like(AppGrantEntity::getCreatedBy, query.getKeyword()));
        }
        Page<AppGrantEntity> page = appGrantMapper.selectPage(
                new Page<>(query.getPageNum(), query.getPageSize()), wrapper);
        return PageResult.of(page.getRecords().stream().map(AppGrantVO::from).toList(),
                page.getTotal(), page.getCurrent(), page.getSize());
    }

    public PageResult<AppGrantVO> pageByApp(Long tenantId, Long appId, AppGrantQuery query) {
        query.setAppId(appId);
        return page(tenantId, query);
    }

    /** 主体可见的应用授权（含组/组织/角色继承）。 */
    public PageResult<AppGrantVO> pageBySubject(Long tenantId, String subjectType, Long subjectId,
                                                boolean includeExpired, PageQuery query) {
        Map<String, Set<Long>> keys = subjectKeys(tenantId, subjectType, subjectId);
        if (keys.isEmpty()) {
            return PageResult.empty(query.getPageNum(), query.getPageSize());
        }
        LambdaQueryWrapper<AppGrantEntity> wrapper = new LambdaQueryWrapper<AppGrantEntity>()
                .in(AppGrantEntity::getTenantId, tenantScope(tenantId))
                .and(w -> appendKeyPredicates(w, keys))
                .orderByDesc(AppGrantEntity::getId);
        applyExpiry(wrapper, includeExpired);
        Page<AppGrantEntity> page = appGrantMapper.selectPage(
                new Page<>(query.getPageNum(), query.getPageSize()), wrapper);
        return PageResult.of(page.getRecords().stream().map(AppGrantVO::from).toList(),
                page.getTotal(), page.getCurrent(), page.getSize());
    }

    /** 主体可 SSO 的应用 ID 集合（直接授权 + 组/组织/角色继承，已排除过期）。 */
    public Set<Long> grantedAppIds(Long tenantId, String subjectTypeRaw, Long subjectId) {
        Map<String, Set<Long>> keys = subjectKeys(tenantId, subjectTypeRaw, subjectId);
        Set<Long> appIds = new LinkedHashSet<>();
        if (keys.isEmpty()) {
            return appIds;
        }
        LocalDateTime now = LocalDateTime.now();
        List<AppGrantEntity> grants = appGrantMapper.selectList(new LambdaQueryWrapper<AppGrantEntity>()
                .select(AppGrantEntity::getAppId)
                .in(AppGrantEntity::getTenantId, tenantScope(tenantId))
                .and(w -> w.isNull(AppGrantEntity::getExpireAt).or().gt(AppGrantEntity::getExpireAt, now))
                .and(w -> appendKeyPredicates(w, keys)));
        grants.forEach(grant -> {
            if (grant.getAppId() != null) {
                appIds.add(grant.getAppId());
            }
        });
        return appIds;
    }

    public Set<Long> grantedAppIdsOfUser(Long tenantId, Long userId) {
        return grantedAppIds(tenantId, SubjectTypes.USER, userId);
    }

    /**
     * 用户在某应用授权行上的 {@code app_role} 标签——接入方自己约定取值的自由文本，
     * 与 {@code nxi_role} 的角色编码不是同一套词表。
     *
     * <p>没有生产调用方。OIDC 的 {@code roles} 声明由
     * {@code AuthzQueryService.appRoleCodesOf} 按 {@code nxi_role.app_id} 收窄产出，不走这里。</p>
     */
    public List<String> appRolesOf(Long tenantId, Long userId, Long appId) {
        Set<String> roles = new LinkedHashSet<>();
        if (userId == null || appId == null) {
            return new ArrayList<>(roles);
        }
        LocalDateTime now = LocalDateTime.now();
        Map<String, Set<Long>> keys = subjectKeys(tenantId, SubjectTypes.USER, userId);
        if (keys.isEmpty()) {
            return new ArrayList<>(roles);
        }
        List<AppGrantEntity> grants = appGrantMapper.selectList(new LambdaQueryWrapper<AppGrantEntity>()
                .in(AppGrantEntity::getTenantId, tenantScope(tenantId))
                .eq(AppGrantEntity::getAppId, appId)
                .and(w -> w.isNull(AppGrantEntity::getExpireAt).or().gt(AppGrantEntity::getExpireAt, now))
                .and(w -> appendKeyPredicates(w, keys)));
        grants.forEach(grant -> {
            if (grant.getAppRole() != null && !grant.getAppRole().isBlank()) {
                roles.add(grant.getAppRole().trim());
            }
        });
        return new ArrayList<>(roles);
    }

    public boolean isGranted(Long tenantId, String subjectType, Long subjectId, Long appId) {
        if (appId == null) {
            return false;
        }
        return grantedAppIds(tenantId, subjectType, subjectId).contains(appId);
    }

    public List<AppGrantVO> listBySubject(Long tenantId, String subjectType, Long subjectId) {
        Map<String, Set<Long>> keys = subjectKeys(tenantId, subjectType, subjectId);
        if (keys.isEmpty()) {
            return List.of();
        }
        LocalDateTime now = LocalDateTime.now();
        return appGrantMapper.selectList(new LambdaQueryWrapper<AppGrantEntity>()
                        .in(AppGrantEntity::getTenantId, tenantScope(tenantId))
                        .and(w -> w.isNull(AppGrantEntity::getExpireAt).or().gt(AppGrantEntity::getExpireAt, now))
                        .and(w -> appendKeyPredicates(w, keys))
                        .orderByDesc(AppGrantEntity::getId))
                .stream().map(AppGrantVO::from).toList();
    }

    // ============================== 内部方法 ==============================

    /**
     * 授权主体键：自身 + 所属组 + 所属组织（含祖先）+ 生效角色（角色同样可以被授予应用访问权）。
     */
    private Map<String, Set<Long>> subjectKeys(Long tenantId, String subjectTypeRaw, Long subjectId) {
        Map<String, Set<Long>> keys = new LinkedHashMap<>();
        if (subjectId == null || subjectTypeRaw == null) {
            return keys;
        }
        String subjectType = SubjectTypes.normalize(subjectTypeRaw);
        addKey(keys, subjectType, subjectId);
        SubjectScopeResolver.Scope scope = scopeResolver.resolve(tenantId, subjectType, subjectId);
        scope.getGroupIds().forEach(groupId -> addKey(keys, SubjectTypes.GROUP, groupId));
        scope.getOrgIds().forEach(orgId -> addKey(keys, SubjectTypes.ORG, orgId));
        if (SubjectTypes.isDirectoryBacked(subjectType)) {
            try {
                subjectRoleService.effectiveRoleIds(tenantId, subjectType, subjectId)
                        .forEach(roleId -> addKey(keys, SubjectTypes.ROLE, roleId));
            } catch (Exception e) {
                log.debug("resolve effective roles for app grant failed, subject={}:{} - {}",
                        subjectType, subjectId, e.getMessage());
            }
        }
        keys.values().removeIf(Set::isEmpty);
        return keys;
    }

    private void addKey(Map<String, Set<Long>> keys, String subjectType, Long subjectId) {
        if (subjectType == null || subjectId == null) {
            return;
        }
        keys.computeIfAbsent(subjectType, k -> new LinkedHashSet<>()).add(subjectId);
    }

    private void appendKeyPredicates(LambdaQueryWrapper<AppGrantEntity> wrapper, Map<String, Set<Long>> keys) {
        int[] index = {0};
        keys.forEach((type, ids) -> {
            if (ids.isEmpty()) {
                return;
            }
            if (index[0]++ == 0) {
                wrapper.nested(n -> n.eq(AppGrantEntity::getSubjectType, type)
                        .in(AppGrantEntity::getSubjectId, ids));
            } else {
                wrapper.or(n -> n.eq(AppGrantEntity::getSubjectType, type)
                        .in(AppGrantEntity::getSubjectId, ids));
            }
        });
    }

    private void applyExpiry(LambdaQueryWrapper<AppGrantEntity> wrapper, Boolean includeExpired) {
        if (Boolean.TRUE.equals(includeExpired)) {
            return;
        }
        LocalDateTime now = LocalDateTime.now();
        wrapper.and(w -> w.isNull(AppGrantEntity::getExpireAt).or().gt(AppGrantEntity::getExpireAt, now));
    }

    private AppGrantEntity findExisting(Long tenantId, Long appId, String subjectType, Long subjectId) {
        return appGrantMapper.selectOne(new LambdaQueryWrapper<AppGrantEntity>()
                .in(AppGrantEntity::getTenantId, tenantScope(tenantId))
                .eq(AppGrantEntity::getAppId, appId)
                .eq(AppGrantEntity::getSubjectType, subjectType)
                .eq(AppGrantEntity::getSubjectId, subjectId)
                .orderByDesc(AppGrantEntity::getId)
                .last("LIMIT 1"));
    }

    private AppGrantEntity requireOwned(Long tenantId, Long id) {
        AppGrantEntity entity = id == null ? null : appGrantMapper.selectOne(new LambdaQueryWrapper<AppGrantEntity>()
                .eq(AppGrantEntity::getId, id)
                .eq(AppGrantEntity::getTenantId, tenantId)
                .last("LIMIT 1"));
        if (entity == null) {
            AppGrantEntity any = appGrantMapper.selectById(id);
            if (any != null) {
                throw new BizException(ErrorCode.TENANT_FORBIDDEN, "无权操作其他租户的应用授权");
            }
            throw new BizException(ErrorCode.NOT_FOUND, "应用授权不存在: " + id);
        }
        return entity;
    }

    private boolean canMutate(Long rowTenantId, Long tenantId) {
        if (rowTenantId == null || rowTenantId.equals(tenantId)) {
            return true;
        }
        return SecurityUtils.isPlatformAdmin() || TenantContext.isTenantBypass();
    }

    private List<Long> scope(Long tenantId, Boolean includePlatform) {
        if (Boolean.FALSE.equals(includePlatform)) {
            return List.of(nullToPlatform(tenantId));
        }
        return tenantScope(tenantId);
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

    private String trimToNull(String value) {
        return value == null || value.isBlank() ? null : value.trim();
    }
}
