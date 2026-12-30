package com.nexusiam.sync.outbound;

import com.baomidou.mybatisplus.core.conditions.query.LambdaQueryWrapper;
import com.baomidou.mybatisplus.extension.plugins.pagination.Page;
import com.nexusiam.authz.entity.PermissionEntity;
import com.nexusiam.authz.entity.RoleEntity;
import com.nexusiam.authz.entity.RolePermissionEntity;
import com.nexusiam.authz.mapper.PermissionMapper;
import com.nexusiam.authz.mapper.RoleMapper;
import com.nexusiam.authz.mapper.RolePermissionMapper;
import com.nexusiam.authz.support.AppScopes;
import com.nexusiam.identity.entity.OrgEntity;
import com.nexusiam.identity.entity.UserEntity;
import com.nexusiam.identity.entity.UserOrgEntity;
import com.nexusiam.identity.mapper.OrgMapper;
import com.nexusiam.identity.mapper.UserMapper;
import com.nexusiam.identity.mapper.UserOrgMapper;
import com.nexusiam.sync.SyncConstants;
import com.nexusiam.sync.connector.OutboundUser;
import com.nexusiam.sync.connector.SourceConfig;
import com.nexusiam.sync.entity.IdSourceEntity;
import com.nexusiam.sync.entity.UserLinkEntity;
import com.nexusiam.sync.mapper.UserLinkMapper;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.stereotype.Component;

import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Objects;
import java.util.Set;
import java.util.function.Function;

/**
 * 把 IAM 存储里的五类非用户对象装配成连接器可下发的 {@link OutboundObject} 载荷。
 *
 * <p>与 {@link OutboundUserAssembler} 的分工：那一份产出有固定字段的 {@link OutboundUser} DTO，
 * 五个连接器共用；本类产出「字段名 → 值」的表，字段名取自 {@link OutboundFields} 的词表，
 * 因此连接器不需要认识 {@code nxi_org} / {@code nxi_role} / {@code nxi_permission} 的实体，
 * 新增一类对象只改装配侧。</p>
 *
 * <p><b>应用隔离</b>：角色、权限点与角色权限关系一律按
 * {@code AppScopes.namespaceOf(source.targetAppId)} 收窄。这不是可选的过滤条件——
 * 一个租户里可能同时存在 IAM 平台自身（{@code app_id = 0}）与多个业务应用的角色，
 * 身份源只描述了其中一个命名空间，推送全部角色等于在客户方的库里额外生成另一套权限模型。
 * 口径与 {@code RoleService#replaceBindings} 一致：那里也拒绝把角色绑到别的命名空间的权限点上，
 * 所以「角色的命名空间 == 其权限点的命名空间」是一条既有不变量，关系装配可以依赖它。</p>
 *
 * <p><b>externalId 的取值规则</b>与 {@link OutboundUserAssembler#resolveExternalId} 同口径：
 * 只认 {@code id_source_id} 等于本身份源的那一行的 {@code external_id}，否则推空。
 * 组织 / 角色 / 权限点都没有 {@code nxi_user_link} 那样的绑定表，因此 IAM 自建的行
 * 一律没有外部标识——这正是词表里把 {@code code} 标成「通常作为自然键」的原因：
 * 推 IAM 自建对象时，主键列要映射到 {@code code} 而不是 {@code externalId}。</p>
 *
 * <p><b>容量</b>：每一类都有单次上限（{@code reversePushConfig.maxObjects}，
 * 缺省 {@value #DEFAULT_MAX_PUSH_OBJECTS}）。关系表在大租户下可能有几十万行，
 * 一次性 {@code selectList} 会超出堆容量；触到上限时 {@link Assembled#truncated()} 为真，
 * 由引擎写一条 SKIP 明细，绝不静默截断。</p>
 */
@Slf4j
@Component
@RequiredArgsConstructor
public class OutboundObjectAssembler {

    /** 单类对象一次推送作业的行数上限。可在 {@code reverse_push_config.maxObjects} 调小。 */
    public static final int DEFAULT_MAX_PUSH_OBJECTS = 50_000;

    /** 批量 IN 查询的分片大小，与 {@code OutboundUserSelector.PAGE_SIZE} 对齐。 */
    private static final int CHUNK = 500;

    private final OrgMapper orgMapper;
    private final UserMapper userMapper;
    private final UserOrgMapper userOrgMapper;
    private final RoleMapper roleMapper;
    private final PermissionMapper permissionMapper;
    private final RolePermissionMapper rolePermissionMapper;
    private final UserLinkMapper userLinkMapper;

    /**
     * 一类对象的装配结果。
     *
     * @param objectType {@code SyncConstants.OBJECT_*} 之一（不含 USER，用户走 {@link OutboundUserAssembler}）
     * @param objects    待推送的载荷，顺序稳定（按 IAM 自增 ID 升序），便于按批切分与复现问题
     * @param truncated  命中 {@code maxObjects} 上限被截断
     * @param skipped    装配阶段就被丢掉的源行数（关系表两端解析不出对象），引擎据此写明细
     */
    public record Assembled(String objectType, List<OutboundObject> objects, boolean truncated, int skipped) {

        public int size() {
            return objects.size();
        }
    }

    /**
     * 按对象类型装配。USER 与未知类型一律抛 {@link IllegalArgumentException}——
     * 引擎只会把 {@code connector.pushableObjectTypes(cfg)} 里的类型传进来，
     * 走到这两个分支说明调用方与连接器的口径不一致，那是代码缺陷不是配置问题。
     *
     * @param userIds 用户推送范围命中的用户 ID，<b>只有 USER_ORG 用得上</b>：
     *                关系行必须跟着用户范围走，否则一个只推了部分用户的身份源
     *                会把全租户的部门归属写进客户方的表
     */
    public Assembled assemble(IdSourceEntity source, SourceConfig cfg, String objectType, List<Long> userIds) {
        int max = Math.max(1, cfg.pushInt("maxObjects", DEFAULT_MAX_PUSH_OBJECTS));
        return switch (objectType == null ? "" : objectType) {
            case SyncConstants.OBJECT_ORG -> orgs(source, max);
            case SyncConstants.OBJECT_USER_ORG -> userOrgs(source, max, userIds);
            case SyncConstants.OBJECT_ROLE -> roles(source, max);
            case SyncConstants.OBJECT_PERMISSION -> permissions(source, max);
            case SyncConstants.OBJECT_ROLE_PERMISSION -> rolePermissions(source, max);
            default -> throw new IllegalArgumentException("出站装配不支持的对象类型: " + objectType
                    + "（用户请走 OutboundUserAssembler）");
        };
    }

    // ============================== 组织 ==============================

    /**
     * 组织推送范围是<b>本租户全部组织</b>，不按落地组织子树收窄。
     *
     * <p>理由是幂等：目标表按主键列 UPSERT，同一棵树推两遍结果一样，而入站→出站的往返
     * 本来就会把源里的组织再写回去一次。按子树收窄有风险：{@code nxi_org.path} 的具体格式
     * （分隔符、是否含自身）是内部口径，用它做前缀匹配一旦推断错误就会漏推整棵子树，且不会报错。</p>
     *
     * <p>{@code parentId} 有值但父组织查不出来（已软删、跨租户脏数据）的行计入
     * {@link Assembled#skipped()} 而不下发：这类孤儿组织的 {@code parentCode} 与「本身就是根」
     * 在连接器侧形态完全相同，下发会被当成根挂到厂商根部门下，破坏客户方的组织树，
     * 且下一轮入站还会把错误挂载的父子关系同步回来。</p>
     */
    private Assembled orgs(IdSourceEntity source, int max) {
        Page<OrgEntity> page = orgMapper.selectPage(new Page<>(1, max),
                new LambdaQueryWrapper<OrgEntity>()
                        .eq(OrgEntity::getTenantId, source.getTenantId())
                        .orderByAsc(OrgEntity::getId));
        List<OrgEntity> records = recordsOf(page);
        Map<Long, OrgEntity> parents = parentsOf(source.getTenantId(), records);
        Map<Long, String> leaderUsernames = usernamesOf(source.getTenantId(),
                records.stream().map(OrgEntity::getLeaderUserId));

        List<OutboundObject> objects = new ArrayList<>(records.size());
        int skipped = 0;
        for (OrgEntity org : records) {
            OrgEntity parent = org.getParentId() == null ? null : parents.get(org.getParentId());
            if (org.getParentId() != null && parent == null) {
                skipped++;
                continue;
            }
            Map<String, Object> values = new LinkedHashMap<>();
            values.put("id", org.getId());
            values.put("externalId", externalIdOf(source, org.getIdSourceId(), org.getExternalId()));
            values.put("code", org.getCode());
            values.put("name", org.getName());
            values.put("parentCode", parent == null ? null : parent.getCode());
            values.put("parentExternalId", parent == null
                    ? null
                    : externalIdOf(source, parent.getIdSourceId(), parent.getExternalId()));
            values.put("type", org.getType());
            values.put("path", org.getPath());
            values.put("level", org.getLevel());
            values.put("sortNo", org.getSortNo());
            values.put("leaderUsername", org.getLeaderUserId() == null
                    ? null
                    : leaderUsernames.get(org.getLeaderUserId()));
            values.put("phone", org.getPhone());
            values.put("email", org.getEmail());
            values.put("status", org.getStatus());
            objects.add(new OutboundObject(SyncConstants.OBJECT_ORG, values));
        }
        return new Assembled(SyncConstants.OBJECT_ORG, objects, truncated(page, max), skipped);
    }

    /** 本页之外的上级组织。父组织可能排在后面一页，所以补一次按 ID 的批量查询。 */
    private Map<Long, OrgEntity> parentsOf(Long tenantId, List<OrgEntity> records) {
        Set<Long> present = new LinkedHashSet<>();
        Set<Long> wanted = new LinkedHashSet<>();
        for (OrgEntity org : records) {
            if (org.getId() != null) {
                present.add(org.getId());
            }
            if (org.getParentId() != null) {
                wanted.add(org.getParentId());
            }
        }
        wanted.removeAll(present);
        if (wanted.isEmpty()) {
            return Map.of();
        }
        Map<Long, OrgEntity> parents = new LinkedHashMap<>();
        for (OrgEntity parent : selectInChunks(new ArrayList<>(wanted), chunk -> orgMapper.selectList(
                new LambdaQueryWrapper<OrgEntity>()
                        .eq(OrgEntity::getTenantId, tenantId)
                        .in(OrgEntity::getId, chunk)
                        .select(OrgEntity::getId, OrgEntity::getCode, OrgEntity::getExternalId,
                                OrgEntity::getIdSourceId)))) {
            if (parent.getId() != null) {
                parents.put(parent.getId(), parent);
            }
        }
        return parents;
    }

    // ============================== 用户组织关系 ==============================

    /**
     * 关系行跟着用户推送范围走；范围外用户的关系一律不推。
     *
     * <p>范围可能上万个用户 ID，因此按 {@value #CHUNK} 分片查关系表，累计到上限就停 ——
     * 一条 {@code IN (五万个 ID)} 的语句会先被驱动的报文长度限制打回来。</p>
     */
    private Assembled userOrgs(IdSourceEntity source, int max, List<Long> userIds) {
        if (userIds == null || userIds.isEmpty()) {
            return new Assembled(SyncConstants.OBJECT_USER_ORG, List.of(), false, 0);
        }
        Long tenantId = source.getTenantId();
        List<UserOrgEntity> relations = new ArrayList<>();
        boolean truncated = false;
        for (int from = 0; from < userIds.size(); from += CHUNK) {
            List<Long> chunk = userIds.subList(from, Math.min(from + CHUNK, userIds.size()));
            relations.addAll(userOrgMapper.selectList(new LambdaQueryWrapper<UserOrgEntity>()
                    .eq(UserOrgEntity::getTenantId, tenantId)
                    .in(UserOrgEntity::getUserId, chunk)
                    .orderByAsc(UserOrgEntity::getId)));
            if (relations.size() >= max) {
                truncated = true;
                break;
            }
        }
        if (relations.size() > max) {
            relations = new ArrayList<>(relations.subList(0, max));
        }

        Map<Long, UserEntity> users = usersOf(tenantId, relations.stream().map(UserOrgEntity::getUserId));
        Map<Long, String> openIds = openIdOf(source, users.keySet());
        Map<Long, OrgEntity> orgs = orgsOf(tenantId, relations.stream().map(UserOrgEntity::getOrgId));

        List<OutboundObject> objects = new ArrayList<>(relations.size());
        int skipped = 0;
        for (UserOrgEntity relation : relations) {
            UserEntity user = users.get(relation.getUserId());
            OrgEntity org = orgs.get(relation.getOrgId());
            // 两端任一侧在 IAM 里已经不存在（软删或跨租户脏数据）时这一行没有意义，
            // 推过去只会在客户方的表里留一条指向空气的关系
            if (user == null || org == null) {
                skipped++;
                continue;
            }
            Map<String, Object> values = new LinkedHashMap<>();
            values.put("userExternalId", resolveUserExternalId(source, user, openIds.get(user.getId())));
            values.put("userUuid", user.getUuid());
            values.put("username", user.getUsername());
            values.put("orgExternalId", externalIdOf(source, org.getIdSourceId(), org.getExternalId()));
            values.put("orgCode", org.getCode());
            values.put("orgName", org.getName());
            values.put("primaryFlag", isPrimary(relation.getPrimaryFlag()) ? 1 : 0);
            values.put("jobTitle", relation.getJobTitle());
            values.put("sortNo", relation.getSortNo());
            objects.add(new OutboundObject(SyncConstants.OBJECT_USER_ORG, values));
        }
        return new Assembled(SyncConstants.OBJECT_USER_ORG, objects, truncated, skipped);
    }

    /** 主组织标记。{@code primaryFlag} 为 null 时按兼职处理，与 {@code nxi_user_org} 的默认值一致。 */
    private boolean isPrimary(Integer primaryFlag) {
        return primaryFlag != null && primaryFlag != 0;
    }

    // ============================== 角色 / 权限点 / 角色权限关系 ==============================

    private Assembled roles(IdSourceEntity source, int max) {
        Page<RoleEntity> page = roleMapper.selectPage(new Page<>(1, max),
                roleWrapper(source, AppScopes.namespaceOf(source.getTargetAppId())));
        List<OutboundObject> objects = new ArrayList<>(recordsOf(page).size());
        for (RoleEntity role : recordsOf(page)) {
            Map<String, Object> values = new LinkedHashMap<>();
            values.put("id", role.getId());
            values.put("externalId", externalIdOf(source, role.getIdSourceId(), role.getExternalId()));
            values.put("code", role.getCode());
            values.put("name", role.getName());
            values.put("description", role.getDescription());
            values.put("type", role.getType());
            values.put("riskLevel", role.getRiskLevel());
            values.put("status", role.getStatus());
            values.put("maxMembers", role.getMaxMembers());
            values.put("reviewIntervalDays", role.getReviewIntervalDays());
            objects.add(new OutboundObject(SyncConstants.OBJECT_ROLE, values));
        }
        return new Assembled(SyncConstants.OBJECT_ROLE, objects, truncated(page, max), 0);
    }

    private Assembled permissions(IdSourceEntity source, int max) {
        Page<PermissionEntity> page = permissionMapper.selectPage(new Page<>(1, max),
                new LambdaQueryWrapper<PermissionEntity>()
                        .eq(PermissionEntity::getTenantId, source.getTenantId())
                        .eq(PermissionEntity::getAppId, AppScopes.namespaceOf(source.getTargetAppId()))
                        .orderByAsc(PermissionEntity::getId));
        List<OutboundObject> objects = new ArrayList<>(recordsOf(page).size());
        for (PermissionEntity permission : recordsOf(page)) {
            Map<String, Object> values = new LinkedHashMap<>();
            values.put("id", permission.getId());
            values.put("externalId",
                    externalIdOf(source, permission.getIdSourceId(), permission.getExternalId()));
            values.put("code", permission.getCode());
            values.put("name", permission.getName());
            values.put("description", permission.getDescription());
            values.put("resourceType", permission.getResourceType());
            values.put("resourcePattern", permission.getResourcePattern());
            values.put("action", permission.getAction());
            values.put("category", permission.getCategory());
            values.put("riskLevel", permission.getRiskLevel());
            values.put("status", permission.getStatus());
            objects.add(new OutboundObject(SyncConstants.OBJECT_PERMISSION, values));
        }
        return new Assembled(SyncConstants.OBJECT_PERMISSION, objects, truncated(page, max), 0);
    }

    /**
     * 角色权限关系。两端都要解析成外部库认得的自然键，因此先把本命名空间的角色与权限点
     * 各自读成一张 ID → (externalId, code) 的表，再逐行拼装。
     *
     * <p>解析不出来的行计入 {@link Assembled#skipped()} 而不是失败：{@code nxi_role_permission}
     * 没有外键约束，历史数据里可能留着已删角色或跨命名空间的授权行，
     * 把它们判成 FAILED 会让一次本来成功的推送显示成 PARTIAL，管理员却无从下手。</p>
     */
    private Assembled rolePermissions(IdSourceEntity source, int max) {
        long namespace = AppScopes.namespaceOf(source.getTargetAppId());
        Map<Long, RoleEntity> roles = roleIdMap(source, namespace, max);
        if (roles.isEmpty()) {
            return new Assembled(SyncConstants.OBJECT_ROLE_PERMISSION, List.of(), false, 0);
        }
        Map<Long, PermissionEntity> permissions = permissionIdMap(source, namespace, max);

        List<RolePermissionEntity> relations = new ArrayList<>();
        List<Long> roleIds = new ArrayList<>(roles.keySet());
        boolean truncated = false;
        for (int from = 0; from < roleIds.size(); from += CHUNK) {
            List<Long> chunk = roleIds.subList(from, Math.min(from + CHUNK, roleIds.size()));
            relations.addAll(rolePermissionMapper.selectList(new LambdaQueryWrapper<RolePermissionEntity>()
                    .eq(RolePermissionEntity::getTenantId, source.getTenantId())
                    .in(RolePermissionEntity::getRoleId, chunk)
                    .orderByAsc(RolePermissionEntity::getId)));
            if (relations.size() >= max) {
                truncated = true;
                break;
            }
        }
        if (relations.size() > max) {
            relations = new ArrayList<>(relations.subList(0, max));
        }

        List<OutboundObject> objects = new ArrayList<>(relations.size());
        int skipped = 0;
        for (RolePermissionEntity relation : relations) {
            RoleEntity role = roles.get(relation.getRoleId());
            PermissionEntity permission = permissions.get(relation.getPermissionId());
            if (role == null || permission == null) {
                skipped++;
                continue;
            }
            Map<String, Object> values = new LinkedHashMap<>();
            values.put("roleExternalId", externalIdOf(source, role.getIdSourceId(), role.getExternalId()));
            values.put("roleCode", role.getCode());
            values.put("permissionExternalId",
                    externalIdOf(source, permission.getIdSourceId(), permission.getExternalId()));
            values.put("permissionCode", permission.getCode());
            // nxi_role_permission.effect 允许为空，空即 ALLOW（与 AuthzQueryService 展开权限码时的口径一致）
            values.put("effect", relation.getEffect() == null || relation.getEffect().isBlank()
                    ? SyncConstants.EFFECT_ALLOW
                    : relation.getEffect());
            objects.add(new OutboundObject(SyncConstants.OBJECT_ROLE_PERMISSION, values));
        }
        return new Assembled(SyncConstants.OBJECT_ROLE_PERMISSION, objects, truncated, skipped);
    }

    private LambdaQueryWrapper<RoleEntity> roleWrapper(IdSourceEntity source, long namespace) {
        return new LambdaQueryWrapper<RoleEntity>()
                .eq(RoleEntity::getTenantId, source.getTenantId())
                .eq(RoleEntity::getAppId, namespace)
                .orderByAsc(RoleEntity::getId);
    }

    private Map<Long, RoleEntity> roleIdMap(IdSourceEntity source, long namespace, int max) {
        Map<Long, RoleEntity> roles = new LinkedHashMap<>();
        roleMapper.selectPage(new Page<>(1, max), roleWrapper(source, namespace)
                        .select(RoleEntity::getId, RoleEntity::getCode, RoleEntity::getExternalId,
                                RoleEntity::getIdSourceId))
                .getRecords()
                .forEach(role -> {
                    if (role.getId() != null) {
                        roles.put(role.getId(), role);
                    }
                });
        return roles;
    }

    private Map<Long, PermissionEntity> permissionIdMap(IdSourceEntity source, long namespace, int max) {
        Map<Long, PermissionEntity> permissions = new LinkedHashMap<>();
        permissionMapper.selectPage(new Page<>(1, max),
                        new LambdaQueryWrapper<PermissionEntity>()
                                .eq(PermissionEntity::getTenantId, source.getTenantId())
                                .eq(PermissionEntity::getAppId, namespace)
                                .select(PermissionEntity::getId, PermissionEntity::getCode,
                                        PermissionEntity::getExternalId, PermissionEntity::getIdSourceId)
                                .orderByAsc(PermissionEntity::getId))
                .getRecords()
                .forEach(permission -> {
                    if (permission.getId() != null) {
                        permissions.put(permission.getId(), permission);
                    }
                });
        return permissions;
    }

    // ============================== 共用取值 ==============================

    /**
     * 外部标识：只认本身份源写进去的那一个。
     *
     * <p>不加这个同源判定，一条从 LDAP 同步进来的组织被推到 DATABASE 目标表时，
     * 会带着 LDAP 的组织 ID 当作 DATABASE 侧的主键——UPSERT 于是永远匹配不上，
     * 每轮同步都在客户方的表里插一条新行。</p>
     */
    private String externalIdOf(IdSourceEntity source, Long idSourceId, String externalId) {
        if (externalId == null || externalId.isBlank() || !Objects.equals(idSourceId, source.getId())) {
            return null;
        }
        return externalId.trim();
    }

    /** 用户侧的外部标识：绑定优先，其次同源的 {@code external_id}，都没有就留空。见类注释。 */
    private String resolveUserExternalId(IdSourceEntity source, UserEntity user, String openId) {
        if (openId != null && !openId.isBlank()) {
            return openId.trim();
        }
        return externalIdOf(source, user.getIdSourceId(), user.getExternalId());
    }

    private Map<Long, String> openIdOf(IdSourceEntity source, Set<Long> userIds) {
        if (userIds.isEmpty()) {
            return Map.of();
        }
        String providerType = source.getType() == null ? null : source.getType().toUpperCase(Locale.ROOT);
        Map<Long, String> openIds = new LinkedHashMap<>();
        for (UserLinkEntity link : selectInChunks(new ArrayList<>(userIds), chunk -> userLinkMapper.selectList(
                new LambdaQueryWrapper<UserLinkEntity>()
                        .eq(UserLinkEntity::getTenantId, source.getTenantId())
                        .eq(UserLinkEntity::getProviderKind, UserLinkEntity.KIND_ID_SOURCE)
                        .eq(UserLinkEntity::getProviderType, providerType)
                        .eq(UserLinkEntity::getProviderId, source.getId())
                        .in(UserLinkEntity::getUserId, chunk)))) {
            if (link.getUserId() == null || link.getOpenId() == null || link.getOpenId().isBlank()) {
                continue;
            }
            // 同一用户在同一源上只应有一条绑定；真的有多条时留第一条，与 OutboundUserAssembler 同口径
            openIds.putIfAbsent(link.getUserId(), link.getOpenId().trim());
        }
        return openIds;
    }

    private Map<Long, UserEntity> usersOf(Long tenantId, java.util.stream.Stream<Long> ids) {
        Map<Long, UserEntity> users = new LinkedHashMap<>();
        for (UserEntity user : selectInChunks(distinct(ids), chunk -> userMapper.selectList(
                new LambdaQueryWrapper<UserEntity>()
                        .eq(UserEntity::getTenantId, tenantId)
                        .in(UserEntity::getId, chunk)
                        .select(UserEntity::getId, UserEntity::getUuid, UserEntity::getUsername,
                                UserEntity::getExternalId, UserEntity::getIdSourceId)))) {
            if (user.getId() != null) {
                users.put(user.getId(), user);
            }
        }
        return users;
    }

    private Map<Long, OrgEntity> orgsOf(Long tenantId, java.util.stream.Stream<Long> ids) {
        Map<Long, OrgEntity> orgs = new LinkedHashMap<>();
        for (OrgEntity org : selectInChunks(distinct(ids), chunk -> orgMapper.selectList(
                new LambdaQueryWrapper<OrgEntity>()
                        .eq(OrgEntity::getTenantId, tenantId)
                        .in(OrgEntity::getId, chunk)
                        .select(OrgEntity::getId, OrgEntity::getCode, OrgEntity::getName,
                                OrgEntity::getExternalId, OrgEntity::getIdSourceId)))) {
            if (org.getId() != null) {
                orgs.put(org.getId(), org);
            }
        }
        return orgs;
    }

    private Map<Long, String> usernamesOf(Long tenantId, java.util.stream.Stream<Long> ids) {
        Map<Long, String> usernames = new LinkedHashMap<>();
        usersOf(tenantId, ids).forEach((id, user) -> usernames.put(id, user.getUsername()));
        return usernames;
    }

    /**
     * 按 {@value #CHUNK} 分片跑同一条 IN 查询。
     *
     * <p>MyBatis-Plus 的 {@code in(column, 空集合)} 会拼出非法的 {@code IN ()}，
     * 因此空输入直接返回空表，不进循环。</p>
     */
    private <T> List<T> selectInChunks(List<Long> ids, Function<List<Long>, List<T>> query) {
        if (ids.isEmpty()) {
            return List.of();
        }
        List<T> result = new ArrayList<>(ids.size());
        for (int from = 0; from < ids.size(); from += CHUNK) {
            List<T> part = query.apply(ids.subList(from, Math.min(from + CHUNK, ids.size())));
            if (part != null) {
                result.addAll(part);
            }
        }
        return result;
    }

    private List<Long> distinct(java.util.stream.Stream<Long> ids) {
        return ids.filter(Objects::nonNull).distinct().toList();
    }

    private <T> List<T> recordsOf(Page<T> page) {
        List<T> records = page.getRecords();
        return records == null ? List.of() : records;
    }

    /**
     * 是否触到上限。
     *
     * <p>用 {@code Page#getTotal()}（COUNT 的结果）而不是 {@code records.size() == max}：
     * 命中数正好等于上限时后者会误报截断，让管理员以为还有数据没推。</p>
     */
    private boolean truncated(Page<?> page, int max) {
        return page.getTotal() > max;
    }
}
