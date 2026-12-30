package com.nexusiam.sync.outbound;

import com.baomidou.mybatisplus.core.conditions.query.LambdaQueryWrapper;
import com.nexusiam.common.util.JsonUtils;
import com.nexusiam.identity.entity.OrgEntity;
import com.nexusiam.identity.entity.UserEntity;
import com.nexusiam.identity.entity.UserOrgEntity;
import com.nexusiam.identity.mapper.OrgMapper;
import com.nexusiam.identity.mapper.UserMapper;
import com.nexusiam.identity.mapper.UserOrgMapper;
import com.nexusiam.sync.connector.OutboundUser;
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

/**
 * 把 IAM 存储里的用户装配成连接器可下发的 {@link OutboundUser} 载荷。
 *
 * <p>连接器（DATABASE / SCIM / 企微 / 飞书 / 钉钉）只认 {@link OutboundUser}，不认
 * {@code nxi_user}；入站方向上这件事由 {@code FieldMapper} 反过来做（源 → IAM）。
 * 出站没有映射器可用：IAM 侧字段名是固定的，客户方需要的列由
 * {@code reverse_push_config.columnMapping} 决定，那一步在连接器内部完成，
 * 这里只负责把 IAM 侧的字段备齐。</p>
 *
 * <p>装配一律批量：一批用户四条查询（用户、绑定、用户-组织、组织），
 * 不做 N+1。组织部分沿用 {@code ScimUserRenderer#loadRelations} 的做法，
 * 包括「主组织列在关系表里没有对应行时补一条」的历史数据兜底。</p>
 *
 * <p>{@code externalId} 是推送的定位键（DATABASE 侧就是 UPSERT 的主键列值），
 * 取错会把 A 的数据写进 B 的行，因此只认两个来源，且第二个必须同源：</p>
 * <ol>
 *   <li>本源在 {@code nxi_user_link} 里的 {@code open_id}——入站同步时由
 *       {@code SyncEngine#upsertUserLink} 写入，就是源系统里的那个标识；</li>
 *   <li>{@code nxi_user.external_id}，且仅当 {@code nxi_user.id_source_id} 等于本身份源。
 *       不加这个同源判定的话，一个从 LDAP 同步进来的用户被 ORG / TENANT 范围选中时，
 *       会带着 LDAP 的 externalId 被写进 DATABASE 目标的表。</li>
 * </ol>
 *
 * <p>两者都没有时留空，<b>不回落到 username</b>：HTTP 连接器拿 username 当新建标识是合理的，
 * 但 UPSERT 拿它当主键会在客户方的表里造出一批 IAM 用户名当 ID 的行，
 * 而这些行下次同步再也匹配不上。留空由连接器判成失败并写进明细，比默默写脏数据安全。</p>
 */
@Slf4j
@Component
@RequiredArgsConstructor
public class OutboundUserAssembler {

    /** 批量推送的触发原因，落进 {@code nxi_sync_log.reason} 与连接器的操作说明。 */
    public static final String REASON_SYNC_OUTBOUND = "SYNC_OUTBOUND";

    private final UserMapper userMapper;
    private final UserOrgMapper userOrgMapper;
    private final OrgMapper orgMapper;
    private final UserLinkMapper userLinkMapper;

    /**
     * 按 {@code userIds} 的顺序装配载荷；已被删除的用户不在返回里。
     *
     * @param userIds 一批用户 ID，非空（空集合会让 {@code in} 拼出非法的 {@code IN ()}）
     */
    public List<OutboundUser> assemble(IdSourceEntity source, List<Long> userIds) {
        if (userIds == null || userIds.isEmpty()) {
            return List.of();
        }
        List<Long> ids = userIds.stream().filter(Objects::nonNull).distinct().toList();
        if (ids.isEmpty()) {
            return List.of();
        }
        Long tenantId = source.getTenantId();
        // selectBatchIds 不带租户条件，这里必须显式 eq(tenantId)
        Map<Long, UserEntity> users = new LinkedHashMap<>();
        userMapper.selectList(new LambdaQueryWrapper<UserEntity>()
                        .eq(UserEntity::getTenantId, tenantId)
                        .in(UserEntity::getId, ids))
                .forEach(user -> {
                    if (user.getId() != null) {
                        users.put(user.getId(), user);
                    }
                });
        if (users.isEmpty()) {
            return List.of();
        }
        List<Long> found = new ArrayList<>(users.keySet());
        Map<Long, String> openIds = openIdOf(source, found);
        Relations relations = loadRelations(tenantId, users.values());

        List<OutboundUser> payload = new ArrayList<>(found.size());
        for (Long id : ids) {
            UserEntity user = users.get(id);
            if (user == null) {
                continue;
            }
            payload.add(toOutbound(source, user, openIds.get(id), relations));
        }
        return payload;
    }

    private OutboundUser toOutbound(IdSourceEntity source, UserEntity user, String openId, Relations relations) {
        List<Long> orgIds = relations.orgIds().getOrDefault(user.getId(), List.of());
        return OutboundUser.builder()
                .userId(user.getId())
                .uuid(user.getUuid())
                .externalId(resolveExternalId(source, user, openId))
                .username(user.getUsername())
                .displayName(user.getDisplayName())
                .nickname(user.getNickname())
                .realName(user.getRealName())
                .email(user.getEmail())
                .mobile(user.getMobile())
                .status(user.getStatus())
                .employeeNo(user.getEmployeeNo())
                .jobTitle(user.getJobTitle())
                .avatar(user.getAvatar())
                .primaryOrgId(user.getPrimaryOrgId())
                .orgIds(orgIds)
                .orgExternalIds(relations.externalIdsOf(orgIds))
                .attributes(JsonUtils.toMap(user.getAttributes()))
                .reason(REASON_SYNC_OUTBOUND)
                .build();
    }

    /** 见类注释：绑定优先，其次同源的 {@code external_id}，都没有就留空。 */
    private String resolveExternalId(IdSourceEntity source, UserEntity user, String openId) {
        if (openId != null && !openId.isBlank()) {
            return openId.trim();
        }
        String externalId = user.getExternalId();
        if (externalId != null && !externalId.isBlank()
                && Objects.equals(user.getIdSourceId(), source.getId())) {
            return externalId.trim();
        }
        return null;
    }

    private Map<Long, String> openIdOf(IdSourceEntity source, List<Long> userIds) {
        String providerType = source.getType() == null ? null : source.getType().toUpperCase(Locale.ROOT);
        Map<Long, String> openIds = new LinkedHashMap<>();
        userLinkMapper.selectList(new LambdaQueryWrapper<UserLinkEntity>()
                        .eq(UserLinkEntity::getTenantId, source.getTenantId())
                        .eq(UserLinkEntity::getProviderKind, UserLinkEntity.KIND_ID_SOURCE)
                        .eq(UserLinkEntity::getProviderType, providerType)
                        .eq(UserLinkEntity::getProviderId, source.getId())
                        .in(UserLinkEntity::getUserId, userIds))
                .forEach(link -> {
                    if (link.getUserId() == null || link.getOpenId() == null || link.getOpenId().isBlank()) {
                        return;
                    }
                    // 同一用户在同一源上只应有一条绑定；真的有多条时留第一条，不覆盖
                    openIds.putIfAbsent(link.getUserId(), link.getOpenId().trim());
                });
        return openIds;
    }

    /** 一批用户的组织归属与这些组织的外部标识。 */
    private record Relations(Map<Long, List<Long>> orgIds, Map<Long, String> externalIdByOrgId) {

        List<String> externalIdsOf(List<Long> orgIds) {
            List<String> result = new ArrayList<>(orgIds.size());
            for (Long orgId : orgIds) {
                String externalId = externalIdByOrgId.get(orgId);
                if (externalId != null && !externalId.isBlank()) {
                    result.add(externalId);
                }
            }
            return result;
        }
    }

    /**
     * 组织归属。{@code nxi_user_org} 可能缺主组织那一行（历史数据），
     * 因此把 {@code nxi_user.primary_org_id} 并进目标集合再补一条。
     */
    private Relations loadRelations(Long tenantId, Iterable<UserEntity> users) {
        Map<Long, Long> primaryOrgOf = new LinkedHashMap<>();
        List<Long> ids = new ArrayList<>();
        for (UserEntity user : users) {
            if (user.getId() == null) {
                continue;
            }
            ids.add(user.getId());
            if (user.getPrimaryOrgId() != null) {
                primaryOrgOf.put(user.getId(), user.getPrimaryOrgId());
            }
        }
        if (ids.isEmpty()) {
            return new Relations(Map.of(), Map.of());
        }
        List<UserOrgEntity> links = userOrgMapper.selectList(new LambdaQueryWrapper<UserOrgEntity>()
                .eq(UserOrgEntity::getTenantId, tenantId)
                .in(UserOrgEntity::getUserId, ids)
                .orderByAsc(UserOrgEntity::getSortNo));

        Map<Long, List<Long>> orgIds = new LinkedHashMap<>();
        Set<Long> wanted = new LinkedHashSet<>();
        Set<String> seenPairs = new LinkedHashSet<>();
        for (UserOrgEntity link : links) {
            if (link.getUserId() == null || link.getOrgId() == null) {
                continue;
            }
            if (!seenPairs.add(link.getUserId() + ":" + link.getOrgId())) {
                continue;
            }
            wanted.add(link.getOrgId());
            orgIds.computeIfAbsent(link.getUserId(), key -> new ArrayList<>()).add(link.getOrgId());
        }
        primaryOrgOf.forEach((userId, orgId) -> {
            wanted.add(orgId);
            List<Long> list = orgIds.computeIfAbsent(userId, key -> new ArrayList<>());
            if (!list.contains(orgId)) {
                list.add(orgId);
            }
        });
        if (wanted.isEmpty()) {
            return new Relations(Map.of(), Map.of());
        }
        Map<Long, String> externalIdByOrgId = new LinkedHashMap<>();
        orgMapper.selectList(new LambdaQueryWrapper<OrgEntity>()
                        .eq(OrgEntity::getTenantId, tenantId)
                        .in(OrgEntity::getId, wanted)
                        .select(OrgEntity::getId, OrgEntity::getExternalId))
                .forEach(org -> {
                    if (org.getId() != null) {
                        externalIdByOrgId.put(org.getId(), org.getExternalId());
                    }
                });
        return new Relations(orgIds, externalIdByOrgId);
    }
}
