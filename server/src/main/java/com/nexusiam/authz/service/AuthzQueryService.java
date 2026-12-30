package com.nexusiam.authz.service;

import com.nexusiam.authz.entity.RoleEntity;
import com.nexusiam.authz.mapper.PermissionMapper;
import com.nexusiam.authz.support.AppScopes;
import com.nexusiam.authz.support.AuthzCache;
import com.nexusiam.authz.support.PermissionCodeMatcher;
import com.nexusiam.authz.support.SubjectScopeResolver;
import com.nexusiam.authz.support.SubjectTypes;
import com.nexusiam.authz.spi.AuthorizationQueryPort;
import com.nexusiam.common.tenant.TenantContext;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.stereotype.Service;

import java.time.LocalDateTime;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Optional;
import java.util.Set;

/**
 * {@link AuthorizationQueryPort} 的实现：身份模块构建主体、协议模块校验应用访问权、
 * 策略引擎补齐主体属性，都经由此处读取 RBAC 结果。
 *
 * <p>控制台鉴权那一路的权限编码集合按主体缓存在 Redis（键
 * {@code nxi:authz:perm:{tenantId}:{subjectType}:{subjectId}}，TTL 60 秒），
 * 任何授予/回收/绑定变更都会精准失效；Redis 不可用时自动回落数据库直读。
 * 按应用展开的那两路（{@link #appPermissionCodesOf} 与 {@link #appRoleCodesOf}）刻意不缓存，
 * 因为令牌签发要求每次都取最新的权限码与角色。</p>
 */
@Slf4j
@Service
@RequiredArgsConstructor
public class AuthzQueryService implements AuthorizationQueryPort {

    private final SubjectRoleService subjectRoleService;
    private final RoleService roleService;
    private final AppGrantService appGrantService;
    private final SubjectScopeResolver scopeResolver;
    private final PermissionMapper permissionMapper;
    private final AuthzCache authzCache;

    @Override
    public Set<String> roleCodesOf(Long tenantId, String subjectType, Long subjectId) {
        return subjectRoleService.effectiveRoleCodes(tenantId, normalizeType(subjectType), subjectId);
    }

    /**
     * 控制台自身的鉴权结果，恒定只展开 IAM 平台自身这一档（{@code app_id = 0}）。
     *
     * <p>也正因如此，{@code nxi:authz:perm:{tenantId}:{subjectType}:{subjectId}} 这个缓存键
     * <b>没有应用维度</b>——缓存的永远是平台档；按应用展开的那一路
     * （{@link #appPermissionCodesOf}）既不能读也不能写这个键。</p>
     */
    @Override
    public Set<String> permissionCodesOf(Long tenantId, String subjectType, Long subjectId) {
        String type = normalizeType(subjectType);
        if (subjectId == null) {
            return Set.of();
        }
        Set<String> cached = readCache(tenantId, type, subjectId);
        if (cached != null) {
            return cached;
        }
        Set<String> codes = expandPermissionCodes(tenantId, type, subjectId, AppScopes.PLATFORM_APP_ID);
        writeCache(tenantId, type, subjectId, codes);
        return codes;
    }

    @Override
    public Set<String> groupCodesOf(Long tenantId, Long userId) {
        return scopeResolver.groupCodesOf(tenantId, userId);
    }

    @Override
    public boolean hasPermission(Long tenantId, String subjectType, Long subjectId, String permissionCode) {
        if (permissionCode == null || permissionCode.isBlank()) {
            return false;
        }
        return matches(permissionCodesOf(tenantId, subjectType, subjectId), permissionCode.trim());
    }

    @Override
    public Set<Long> grantedAppIdsOf(Long tenantId, Long userId) {
        return appGrantService.grantedAppIdsOfUser(tenantId, userId);
    }

    @Override
    public List<String> appRolesOf(Long tenantId, Long userId, Long appId) {
        return appGrantService.appRolesOf(tenantId, userId, appId);
    }

    @Override
    public Set<String> appPermissionCodesOf(Long tenantId, String subjectType, Long subjectId, Long appId) {
        if (subjectId == null) {
            return Set.of();
        }
        // 不读也不写 authzCache：那个键没有应用维度，缓存的永远是平台档，
        // 在这里读写等于把两个命名空间的权限码互相污染
        return expandPermissionCodes(tenantId, normalizeType(subjectType), subjectId,
                AppScopes.namespaceOf(appId));
    }

    /**
     * 有效角色按 {@code nxi_role.app_id} 过一遍，只留请求方那个命名空间的。
     *
     * <p>刻意复用 {@code effectiveRoles} 而不是另写一条 SQL：直接绑定、组继承、组织继承、
     * 平台级下发、生效期与停用状态这五件事它已经全做了，再写一份就是第二套会漂移的口径。
     * {@code RoleEntity.appId} 本来就在那次查询的结果里，过滤在内存里做，一次额外查询都不加。</p>
     *
     * <p>{@code appId} 传 null 归到平台档（{@link AppScopes#namespaceOf}），
     * 这正是内置控制台客户端的情形——它不是 {@code OidcClientRegistrar} 写下的，
     * 身上没有归属标记，而那 10 个内置角色全在 {@code app_id = 0} 这一档。</p>
     */
    @Override
    public Set<String> appRoleCodesOf(Long tenantId, String subjectType, Long subjectId, Long appId) {
        if (subjectId == null) {
            return Set.of();
        }
        long namespace = AppScopes.namespaceOf(appId);
        try {
            Set<String> codes = new LinkedHashSet<>();
            for (RoleEntity role : subjectRoleService.effectiveRoles(tenantId, normalizeType(subjectType), subjectId)) {
                if (role == null || role.getCode() == null || role.getCode().isBlank()) {
                    continue;
                }
                if (AppScopes.namespaceOf(role.getAppId()) == namespace) {
                    codes.add(role.getCode().trim());
                }
            }
            return codes;
        } catch (Exception e) {
            // 与 expandPermissionCodes 同一个口径：这条跑在令牌签发里，
            // 抛出等于整条登录失败，而少一个角色声明只是令牌里少个字段。
            // 只记应用与原因，不记角色码——那是一份完整的授权清单
            log.error("expand app role codes failed, tenant={} subject={}:{} app={} - {}",
                    tenantId, subjectType, subjectId, appId, e.getMessage());
            return Set.of();
        }
    }

    @Override
    public Optional<Long> findRoleId(Long tenantId, String roleCode) {
        return roleService.findRoleId(tenantId, roleCode);
    }

    @Override
    public void grantRole(Long tenantId, String subjectType, Long subjectId, Long roleId,
                          LocalDateTime expireAt, String source, String operator) {
        subjectRoleService.grant(tenantId, normalizeType(subjectType), subjectId, roleId, null,
                source == null ? SubjectRoleService.SOURCE_MANUAL : source,
                null, expireAt, null, null, operator, false);
    }

    @Override
    public void revokeRole(Long tenantId, String subjectType, Long subjectId, Long roleId,
                           String reason, String operator) {
        subjectRoleService.revoke(tenantId, normalizeType(subjectType), subjectId, roleId, null, reason, operator);
    }

    @Override
    public List<String> checkSeparationOfDuty(Long tenantId, String subjectType, Long subjectId, Long roleId) {
        return subjectRoleService.checkSeparationOfDuty(tenantId, normalizeType(subjectType), subjectId, roleId);
    }

    // ============================== 内部方法 ==============================

    /**
     * 角色 → 权限编码展开：有效角色闭包经 nxi_role_permission 关联到 nxi_permission.code。
     *
     * <p>{@code appId} 是命名空间过滤条件，不是可选的收窄：一个租户给某业务应用同步进来的
     * 同名权限码绝不能参与控制台鉴权，反之控制台自己的 {@code role:write} 这类管理权限码
     * 也绝不能发给业务应用。</p>
     *
     * <p>展开失败一律返回空集合而不是抛出：调用方要么在做接口鉴权（空集合 = 拒绝，倒向安全侧），
     * 要么在签发令牌（空集合 = 少下发一个声明，倒向可用性侧），两个方向都比整条链路失败好。</p>
     */
    private Set<String> expandPermissionCodes(Long tenantId, String subjectType, Long subjectId, long appId) {
        Set<Long> roleIds = subjectRoleService.effectiveRoleIds(tenantId, subjectType, subjectId);
        if (roleIds.isEmpty()) {
            return Set.of();
        }
        try {
            List<String> codes = permissionMapper.selectCodesByRoleIds(tenantId, roleIds, appId);
            Set<String> result = new LinkedHashSet<>();
            if (codes != null) {
                codes.stream().filter(code -> code != null && !code.isBlank()).forEach(result::add);
            }
            return result;
        } catch (Exception e) {
            log.error("expand permission codes failed, tenant={} subject={}:{} app={} - {}",
                    tenantId, subjectType, subjectId, appId, e.getMessage());
            return Set.of();
        }
    }

    /** 支持精确匹配、全通配 {@code *} 与前缀通配 {@code app:*}。口径与会话快照那条路共用一份实现。 */
    private boolean matches(Set<String> granted, String required) {
        return PermissionCodeMatcher.matches(granted, required);
    }

    private Set<String> readCache(Long tenantId, String subjectType, Long subjectId) {
        try {
            return authzCache.getPermissionCodes(tenantId, subjectType, subjectId);
        } catch (Exception e) {
            log.debug("authz cache read failed, fallback to db: {}", e.getMessage());
            return null;
        }
    }

    private void writeCache(Long tenantId, String subjectType, Long subjectId, Set<String> codes) {
        try {
            authzCache.putPermissionCodes(tenantId, subjectType, subjectId, codes);
        } catch (Exception e) {
            log.debug("authz cache write failed: {}", e.getMessage());
        }
    }

    private String normalizeType(String subjectType) {
        return subjectType == null || subjectType.isBlank() ? SubjectTypes.USER : subjectType.trim().toUpperCase();
    }

    /** 供其他模块主动刷新某主体的权限缓存。 */
    public void refreshCache(Long tenantId, String subjectType, Long subjectId) {
        authzCache.evictSubject(tenantId == null ? TenantContext.effectiveTenantId() : tenantId,
                normalizeType(subjectType), subjectId);
    }
}
