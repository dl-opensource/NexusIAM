package com.nexusiam.nhi.service;

import com.baomidou.mybatisplus.core.conditions.query.LambdaQueryWrapper;
import com.nexusiam.authz.entity.RoleEntity;
import com.nexusiam.authz.mapper.RoleMapper;
import com.nexusiam.authz.service.RoleService;
import com.nexusiam.authz.spi.AuthorizationQueryPort;
import com.nexusiam.authz.support.SubjectTypes;
import com.nexusiam.common.api.BizException;
import com.nexusiam.identity.principal.UserPrincipal;
import com.nexusiam.identity.service.TenantService;
import com.nexusiam.identity.spi.UserDirectoryPort;
import com.nexusiam.nhi.entity.NhiAgentEntity;
import com.nexusiam.nhi.entity.NhiApiKeyEntity;
import com.nexusiam.nhi.entity.NhiDelegationEntity;
import com.nexusiam.nhi.entity.NhiServiceAccountEntity;
import com.nexusiam.nhi.mapper.NhiAgentMapper;
import com.nexusiam.nhi.mapper.NhiServiceAccountMapper;
import com.nexusiam.nhi.support.NhiConstants;
import com.nexusiam.nhi.support.NhiScopeMatcher;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.beans.factory.ObjectProvider;
import org.springframework.stereotype.Component;

import java.util.ArrayList;
import java.util.Collection;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;

/**
 * 机器主体装配器：把服务账号 / Agent / API Key 行翻译成 {@link UserPrincipal}。
 *
 * <p>单独成类的原因有三点：</p>
 * <ol>
 *   <li>认证路径（{@code NhiMachineCredentialValidator}）与管理路径（各 Service 的详情接口）
 *       必须产出完全一致的主体，分别实现会漂移；</li>
 *   <li>{@code UserPrincipal} 随 SecurityContext 序列化进 Redis，Spring Security 的 Jackson
 *       白名单只放行 {@code ArrayList} / {@code LinkedHashMap} 这类具体类型，
 *       {@code List.of()} 反序列化会失败，因此装配动作必须集中收口；</li>
 *   <li>「凭证不能越过属主」的收窄规则是安全语义，写在装配器里供所有调用方共享。</li>
 * </ol>
 */
@Slf4j
@Component
@RequiredArgsConstructor
public class NhiPrincipalAssembler {

    private final AuthorizationQueryPort authorizationQueryPort;
    private final RoleService roleService;
    private final RoleMapper roleMapper;
    private final TenantService tenantService;
    private final NhiServiceAccountMapper serviceAccountMapper;
    private final NhiAgentMapper agentMapper;
    private final ObjectProvider<UserDirectoryPort> userDirectoryPortProvider;

    // ============================== 服务账号 ==============================

    public UserPrincipal ofServiceAccount(NhiServiceAccountEntity sa, String credentialKind) {
        return ofServiceAccount(sa, credentialKind, null);
    }

    /**
     * 装配服务账号主体。主体 ID 用服务账号自身主键，由 {@code principalType} 与自然人区分：
     * 这是平台的统一主体模型（{@code UserPrincipal} 只有一个 id 字段），
     * 审计侧靠 {@code actor_type} 落到 SERVICE_ACCOUNT。
     */
    public UserPrincipal ofServiceAccount(NhiServiceAccountEntity sa, String credentialKind,
                                          Map<String, Object> extraAttributes) {
        Long tenantId = sa.getTenantId();
        List<Long> orgIds = new ArrayList<>();
        if (sa.getOwnerOrgId() != null) {
            orgIds.add(sa.getOwnerOrgId());
        }
        Map<String, Object> attributes = new LinkedHashMap<>();
        attributes.put(NhiConstants.ATTR_CREDENTIAL_KIND, credentialKind);
        attributes.put(NhiConstants.ATTR_SERVICE_ACCOUNT_PK, sa.getId());
        attributes.put(NhiConstants.ATTR_SERVICE_ACCOUNT_CLIENT_ID, sa.getClientId());
        putAll(attributes, extraAttributes);

        return UserPrincipal.builder()
                .id(sa.getId())
                .tenantId(tenantId)
                .tenantCode(tenantCode(tenantId))
                .username(sa.getClientId())
                .displayName(sa.getName())
                .principalType(UserPrincipal.TYPE_SERVICE_ACCOUNT)
                .status(sa.getStatus())
                .primaryOrgId(sa.getOwnerOrgId())
                .orgIds(orgIds)
                .groupCodes(new ArrayList<>())
                .roleCodes(mutable(roleCodesOf(tenantId, SubjectTypes.SERVICE_ACCOUNT, sa.getId())))
                .permissionCodes(mutable(permissionCodesOf(tenantId, SubjectTypes.SERVICE_ACCOUNT, sa.getId())))
                .scopes(NhiScopeMatcher.splitToList(sa.getScopes()))
                .attributes(attributes)
                .platformAdmin(false)
                .tenantAdmin(false)
                .mfaEnabled(false)
                .mfaCompleted(false)
                .mustChangePassword(false)
                .passwordExpired(false)
                .riskScore(0)
                .lastLoginAt(sa.getLastUsedAt())
                .build();
    }

    // ============================== Agent ==============================

    public UserPrincipal ofAgent(NhiAgentEntity agent, String credentialKind) {
        return ofAgent(agent, credentialKind, null);
    }

    /**
     * 装配 Agent 主体。Agent 的 {@code status} 与 {@code lifecycleStage} 是两个维度：
     * status 是账号启停，lifecycleStage 是治理生命周期。这里把非 ACTIVE 阶段折算成
     * DISABLED 交给 {@link UserPrincipal#isEnabled()} 判定，避免过滤器还要理解生命周期状态机。
     */
    public UserPrincipal ofAgent(NhiAgentEntity agent, String credentialKind,
                                 Map<String, Object> extraAttributes) {
        Long tenantId = agent.getTenantId();
        List<Long> orgIds = new ArrayList<>();
        if (agent.getOwnerOrgId() != null) {
            orgIds.add(agent.getOwnerOrgId());
        }
        Map<String, Object> attributes = new LinkedHashMap<>();
        attributes.put(NhiConstants.ATTR_CREDENTIAL_KIND, credentialKind);
        attributes.put(NhiConstants.ATTR_AGENT_PK, agent.getId());
        attributes.put(NhiConstants.ATTR_AGENT_REF, agent.getAgentId());
        attributes.put("nhiTrustLevel", agent.getTrustLevel());
        attributes.put("nhiSandboxMode", agent.getSandboxMode() != null && agent.getSandboxMode() == 1);
        attributes.put("nhiLifecycleStage", agent.getLifecycleStage());
        putAll(attributes, extraAttributes);

        boolean stageActive = NhiConstants.STAGE_ACTIVE.equals(agent.getLifecycleStage());
        String effectiveStatus = stageActive ? agent.getStatus() : NhiConstants.STATUS_DISABLED;

        return UserPrincipal.builder()
                .id(agent.getId())
                .tenantId(tenantId)
                .tenantCode(tenantCode(tenantId))
                .username(agent.getAgentId())
                .displayName(agent.getName())
                .principalType(UserPrincipal.TYPE_AGENT)
                .status(effectiveStatus)
                .primaryOrgId(agent.getOwnerOrgId())
                .orgIds(orgIds)
                .groupCodes(new ArrayList<>())
                .roleCodes(mutable(roleCodesOf(tenantId, SubjectTypes.AGENT, agent.getId())))
                .permissionCodes(mutable(permissionCodesOf(tenantId, SubjectTypes.AGENT, agent.getId())))
                .scopes(NhiScopeMatcher.splitToList(agent.getAllowedToolPatterns()))
                .attributes(attributes)
                .platformAdmin(false)
                .tenantAdmin(false)
                .mfaEnabled(false)
                .mfaCompleted(false)
                .mustChangePassword(false)
                .passwordExpired(false)
                .riskScore(0)
                .lastLoginAt(agent.getLastActiveAt())
                .build();
    }

    // ============================== API Key ==============================

    /**
     * 装配 API Key 主体：先取属主主体作为基准，再按 Key 自身的范围收窄。
     *
     * <p>Key 上的 {@code permission_codes} / {@code role_ids} / {@code scopes} 一律是
     * <b>只减不增</b>的白名单。允许 Key 授予属主没有的权限会把窃取低权限账号的 Key 变成提权路径；
     * 收窄后为空集即该 Key 无权限，这是可审计且安全的结果。</p>
     *
     * @return 属主已不存在（用户被删、服务账号被清理）时返回 empty，调用方按认证失败处理
     */
    public Optional<UserPrincipal> ofApiKey(NhiApiKeyEntity key) {
        Optional<UserPrincipal> owner = ownerPrincipal(key);
        if (owner.isEmpty()) {
            log.warn("API Key {} 的属主已不存在，拒绝装配主体: ownerType={} ownerId={}",
                    key.getKeyId(), key.getOwnerType(), key.getOwnerId());
            return Optional.empty();
        }
        UserPrincipal principal = owner.get();
        narrowByApiKey(principal, key);

        Map<String, Object> attributes = new LinkedHashMap<>(principal.safeAttributes());
        attributes.put(NhiConstants.ATTR_CREDENTIAL_KIND, NhiConstants.CREDENTIAL_KIND_API_KEY);
        attributes.put(NhiConstants.ATTR_API_KEY_PK, key.getId());
        attributes.put(NhiConstants.ATTR_API_KEY_REF, key.getKeyId());
        principal.setAttributes(attributes);
        return Optional.of(principal);
    }

    /** 解析 Key 的属主主体。属主类型决定主体形态，Key 只是它的一把凭证。 */
    private Optional<UserPrincipal> ownerPrincipal(NhiApiKeyEntity key) {
        Long tenantId = key.getTenantId();
        Long ownerId = key.getOwnerId();
        if (ownerId == null) {
            return Optional.empty();
        }
        String ownerType = key.getOwnerType() == null ? NhiConstants.OWNER_TYPE_USER : key.getOwnerType();
        return switch (ownerType) {
            case NhiConstants.OWNER_TYPE_SERVICE_ACCOUNT -> Optional
                    .ofNullable(serviceAccountMapper.selectOne(new LambdaQueryWrapper<NhiServiceAccountEntity>()
                            .eq(NhiServiceAccountEntity::getId, ownerId)
                            .eq(NhiServiceAccountEntity::getTenantId, tenantId)
                            .last("LIMIT 1")))
                    .map(sa -> ofServiceAccount(sa, NhiConstants.CREDENTIAL_KIND_API_KEY));
            case NhiConstants.OWNER_TYPE_AGENT -> Optional
                    .ofNullable(agentMapper.selectOne(new LambdaQueryWrapper<NhiAgentEntity>()
                            .eq(NhiAgentEntity::getId, ownerId)
                            .eq(NhiAgentEntity::getTenantId, tenantId)
                            .last("LIMIT 1")))
                    .map(agent -> ofAgent(agent, NhiConstants.CREDENTIAL_KIND_API_KEY));
            default -> userDirectoryPort()
                    .map(port -> {
                        try {
                            return port.loadFullPrincipal(tenantId, ownerId);
                        } catch (BizException e) {
                            log.warn("API Key {} 的属主用户不可用: {}", key.getKeyId(), e.getMessage());
                            return null;
                        }
                    });
        };
    }

    /**
     * 按 Key 自身配置收窄属主主体。
     *
     * <p>{@code role_ids} 取「限制」语义而非「授予」语义：Key 只能使用属主已持有且列在 role_ids
     * 里的角色。若允许 Key 直接授予角色，给无角色的服务账号签发 role_ids=[租户管理员] 的 Key
     * 即成提权路径。正确顺序是先把角色授予属主，再用 role_ids 圈定这把 Key 能用哪几个。</p>
     */
    private void narrowByApiKey(UserPrincipal principal, NhiApiKeyEntity key) {
        Set<String> keyPermissions = NhiScopeMatcher.split(key.getPermissionCodes());
        List<Long> keyRoleIds = NhiScopeMatcher.parseIds(key.getRoleIds());
        Set<String> keyScopes = NhiScopeMatcher.split(key.getScopes());

        // 属主是平台/租户管理员时必须移除通配标记：UserPrincipal.hasPermission 对 platformAdmin
        // 直接短路，ScimGuard.requirePermission 对 tenantAdmin 直接放行，不移除则下面的收窄结果
        // 全部失效，给管理员签发的「只读」Key 仍持有管理员全部权限。
        // 三个范围都为空时按 ApiKeyIssueRequest 的约定是完全继承属主权限，
        // 那种 Key 等价于属主，通配保留。
        if (!keyPermissions.isEmpty() || !keyRoleIds.isEmpty() || !keyScopes.isEmpty()) {
            principal.setPlatformAdmin(false);
            principal.setTenantAdmin(false);
        }

        Set<String> permissions = new LinkedHashSet<>(principal.safePermissionCodes());
        if (!keyPermissions.isEmpty()) {
            permissions = NhiScopeMatcher.retainCovered(keyPermissions, permissions);
        }

        if (!keyRoleIds.isEmpty()) {
            Set<String> allowedRoleCodes = roleCodes(key.getTenantId(), keyRoleIds);
            principal.setRoleCodes(mutable(
                    NhiScopeMatcher.retainCovered(allowedRoleCodes, principal.safeRoleCodes())));
            Set<String> rolePermissions = roleService.permissionCodesOfRoles(key.getTenantId(), keyRoleIds);
            permissions = NhiScopeMatcher.retainCovered(rolePermissions, permissions);
        }
        principal.setPermissionCodes(mutable(permissions));

        if (!keyScopes.isEmpty()) {
            List<String> ownerScopes = principal.getScopes();
            principal.setScopes(ownerScopes == null || ownerScopes.isEmpty()
                    ? NhiScopeMatcher.splitToList(key.getScopes())
                    : mutable(NhiScopeMatcher.retainCovered(keyScopes, ownerScopes)));
        }
    }

    /** 角色 ID → 生效角色编码（跨租户下发的内置角色 tenant_id = 0 也算数）。 */
    private Set<String> roleCodes(Long tenantId, Collection<Long> roleIds) {
        Set<String> codes = new LinkedHashSet<>();
        List<RoleEntity> roles = roleMapper.selectByIds(roleIds);
        for (RoleEntity role : roles) {
            if (role == null || !RoleService.STATUS_ACTIVE.equals(role.getStatus())) {
                continue;
            }
            if (role.getTenantId() != null
                    && role.getTenantId() != 0L
                    && !role.getTenantId().equals(tenantId)) {
                continue;
            }
            codes.add(role.getCode());
        }
        return codes;
    }

    // ============================== 委派 ==============================

    /**
     * 在受托方主体上叠加委派上下文，产出 RFC 8693 {@code act} 声明所需的
     * {@code onBehalfOfUserId} + {@code delegationId}。
     *
     * <p>权限集合按委派的生效范围收窄：委派授予的是代表某人行使某一子集，
     * 不是把受托方与授权方的权限取并集。</p>
     *
     * @param base       受托方（通常是 Agent）主体，方法会就地修改并返回它
     * @param delegation 已通过可用性校验的委派
     */
    public UserPrincipal applyDelegation(UserPrincipal base, NhiDelegationEntity delegation) {
        base.setOnBehalfOfUserId(delegation.getDelegatorId());
        base.setDelegationId(delegation.getDelegationId());

        List<String> effective = readStringArray(delegation.getEffectiveScope());
        if (!effective.isEmpty()) {
            String scopeType = delegation.getScopeType();
            if (NhiConstants.SCOPE_ROLE.equals(scopeType)) {
                base.setRoleCodes(mutable(NhiScopeMatcher.retainCovered(effective, base.safeRoleCodes())));
            } else {
                base.setPermissionCodes(mutable(
                        NhiScopeMatcher.retainCovered(effective, base.safePermissionCodes())));
            }
        }

        Map<String, Object> attributes = new LinkedHashMap<>(base.safeAttributes());
        attributes.put(NhiConstants.ATTR_CREDENTIAL_KIND, NhiConstants.CREDENTIAL_KIND_DELEGATION);
        attributes.put(NhiConstants.ATTR_DELEGATION_ID, delegation.getDelegationId());
        attributes.put(NhiConstants.ATTR_ON_BEHALF_OF, delegation.getDelegatorId());
        attributes.put("nhiDelegationScopeType", delegation.getScopeType());
        base.setAttributes(attributes);
        return base;
    }

    // ============================== 查询辅助 ==============================

    public Set<String> permissionCodesOf(Long tenantId, String subjectType, Long subjectId) {
        if (tenantId == null || subjectId == null) {
            return new LinkedHashSet<>();
        }
        Set<String> codes = authorizationQueryPort.permissionCodesOf(tenantId, subjectType, subjectId);
        return codes == null ? new LinkedHashSet<>() : codes;
    }

    public Set<String> roleCodesOf(Long tenantId, String subjectType, Long subjectId) {
        if (tenantId == null || subjectId == null) {
            return new LinkedHashSet<>();
        }
        Set<String> codes = authorizationQueryPort.roleCodesOf(tenantId, subjectType, subjectId);
        return codes == null ? new LinkedHashSet<>() : codes;
    }

    /**
     * 责任人是否存在。非人类身份必须可追溯到人，创建/修改责任人时挡掉非法 userId，
     * 否则出问题时无从追责。
     */
    public boolean userExists(Long tenantId, Long userId) {
        if (userId == null) {
            return false;
        }
        return userDirectoryPort()
                .flatMap(port -> port.findById(tenantId, userId))
                .isPresent();
    }

    /** 责任人显示名，用于列表与详情 VO；查不到时回落成 ID 字符串，不留空白。 */
    public String resolveUserName(Long tenantId, Long userId) {
        if (userId == null) {
            return null;
        }
        return userDirectoryPort()
                .flatMap(port -> port.findById(tenantId, userId))
                .map(p -> p.getDisplayName() == null ? p.getUsername() : p.getDisplayName())
                .orElseGet(() -> "#" + userId);
    }

    private Optional<UserDirectoryPort> userDirectoryPort() {
        return Optional.ofNullable(userDirectoryPortProvider.getIfAvailable());
    }

    private String tenantCode(Long tenantId) {
        if (tenantId == null) {
            return null;
        }
        if (tenantId == 0L) {
            return "platform";
        }
        try {
            return tenantService.requireTenant(tenantId).getCode();
        } catch (BizException e) {
            // 租户行被归档删除后机器身份仍可能持旧凭证认证，此处降级为 null 而非让认证抛异常
            log.debug("解析租户编码失败 tenantId={}: {}", tenantId, e.getMessage());
            return null;
        }
    }

    private static List<String> readStringArray(String json) {
        if (json == null || json.isBlank()) {
            return new ArrayList<>();
        }
        try {
            List<String> parsed = com.nexusiam.common.util.JsonUtils.parse(json,
                    new com.fasterxml.jackson.core.type.TypeReference<List<String>>() {
                    });
            return parsed == null ? new ArrayList<>() : new ArrayList<>(parsed);
        } catch (RuntimeException e) {
            log.debug("委派范围 JSON 解析失败，按空范围处理: {}", e.getMessage());
            return new ArrayList<>();
        }
    }

    private static <T> List<T> mutable(Collection<T> source) {
        return source == null ? new ArrayList<>() : new ArrayList<>(source);
    }

    private static void putAll(Map<String, Object> target, Map<String, Object> extra) {
        if (extra != null) {
            extra.forEach((k, v) -> {
                if (k != null && v != null) {
                    target.put(k, v);
                }
            });
        }
    }
}
