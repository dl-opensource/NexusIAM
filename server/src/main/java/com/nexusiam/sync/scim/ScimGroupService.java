package com.nexusiam.sync.scim;

import com.baomidou.mybatisplus.core.conditions.query.LambdaQueryWrapper;
import com.nexusiam.identity.dto.GroupMemberRequest;
import com.nexusiam.identity.dto.UserGroupSaveRequest;
import com.nexusiam.identity.entity.GroupMemberEntity;
import com.nexusiam.identity.entity.UserEntity;
import com.nexusiam.identity.entity.UserGroupEntity;
import com.nexusiam.identity.mapper.GroupMemberMapper;
import com.nexusiam.identity.mapper.UserGroupMapper;
import com.nexusiam.identity.mapper.UserMapper;
import com.nexusiam.identity.service.UserGroupService;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.UUID;
import java.util.regex.Pattern;

/**
 * SCIM Group 端点的读写编排。
 *
 * <p>所有写操作都经现有的 {@link UserGroupService}（创建/更新/删除/增删成员），因此审计、
 * 身份事件、成员计数刷新与动态组重算逻辑都不会被绕过；本类只负责 SCIM 报文 ↔ 用户组模型的翻译，
 * 不直接写 {@code nxi_user_group} / {@code nxi_group_member}。</p>
 *
 * <p>字段映射（用户组模块没有独立的 externalId 列，故复用唯一业务键 {@code code}）：</p>
 * <ul>
 *   <li>SCIM {@code displayName} ↔ {@code name}（必填）；</li>
 *   <li>SCIM {@code externalId} ↔ {@code code}：入参符合 {@code ^[A-Za-z0-9_-]{1,64}$} 时直接落库，
 *       否则由 {@code displayName} 派生一个合法 code（externalId 无法持久化，出参回显的是 code）；</li>
 *   <li>SCIM {@code members[].value} ↔ {@code nxi_group_member.user_id}，仅支持 type=User。</li>
 * </ul>
 */
@Slf4j
@Service
@RequiredArgsConstructor
public class ScimGroupService {

    /** 用户组 code 列的合法形态，与 {@link UserGroupSaveRequest} 上的校验保持一致。 */
    private static final Pattern CODE_PATTERN = Pattern.compile("^[A-Za-z0-9_-]{1,64}$");

    private final UserGroupService userGroupService;
    private final UserGroupMapper groupMapper;
    private final GroupMemberMapper groupMemberMapper;
    private final UserMapper userMapper;

    // ============================== 读 ==============================

    public Map<String, Object> list(long tenantId, ScimFilter filter, int startIndex, int count,
                             String sortBy, String sortOrder, ScimProjection.Options options,
                             String locationBase) {
        LambdaQueryWrapper<UserGroupEntity> wrapper = ScimQueryBuilder.groupWrapper(tenantId, filter);
        // 先 count（无 ORDER BY），再排序 + 分页；顺序颠倒会触发 MySQL ONLY_FULL_GROUP_BY 报错
        Long total = groupMapper.selectCount(wrapper);
        long totalResults = total == null ? 0L : total;
        ScimQueryBuilder.applyGroupSort(wrapper, sortBy, sortOrder);
        List<UserGroupEntity> rows = ScimPagination.slice(groupMapper, wrapper, startIndex, count);
        Map<Long, List<Map<String, Object>>> members = loadMembers(tenantId,
                rows.stream().map(UserGroupEntity::getId).toList());
        List<Map<String, Object>> resources = new ArrayList<>(rows.size());
        rows.forEach(group -> resources.add(
                ScimProjection.apply(render(group, members.get(group.getId()), locationBase), options)));
        return ScimResponses.listResponse(totalResults, startIndex, resources.size(), resources);
    }

    public Map<String, Object> get(long tenantId, long id, ScimProjection.Options options, String locationBase) {
        UserGroupEntity group = userGroupService.requireGroup(tenantId, id);
        Map<Long, List<Map<String, Object>>> members = loadMembers(tenantId, List.of(id));
        return ScimProjection.apply(render(group, members.get(id), locationBase), options);
    }

    // ============================== 写 ==============================

    @Transactional(rollbackFor = Exception.class)
    public Map<String, Object> create(long tenantId, Map<String, Object> payload, String locationBase) {
        Map<String, Object> source = ScimUserRenderer.flatten(payload);
        String displayName = requireDisplayName(source);
        String code = resolveCode(ScimGuard.asString(source.get("externalId")), displayName);

        UserGroupSaveRequest request = new UserGroupSaveRequest();
        request.setCode(code);
        request.setName(displayName);
        request.setType(UserGroupService.TYPE_STATIC);
        request.setStatus("ACTIVE");
        Long id = userGroupService.create(tenantId, request);

        List<Long> members = memberIds(source);
        if (!members.isEmpty()) {
            userGroupService.addMembers(tenantId, id, memberRequest(members));
        }
        return get(tenantId, id, ScimProjection.none(), locationBase);
    }

    @Transactional(rollbackFor = Exception.class)
    public Map<String, Object> put(long tenantId, long id, Map<String, Object> payload, String locationBase) {
        UserGroupEntity current = userGroupService.requireGroup(tenantId, id);
        Map<String, Object> source = ScimUserRenderer.flatten(payload);
        String displayName = requireDisplayName(source);
        String code = codeForUpdate(current, ScimGuard.asString(source.get("externalId")), displayName);

        UserGroupSaveRequest request = new UserGroupSaveRequest();
        request.setCode(code);
        request.setName(displayName);
        userGroupService.update(tenantId, id, request);
        reconcileMembers(tenantId, id, memberIds(source));
        return get(tenantId, id, ScimProjection.none(), locationBase);
    }

    @Transactional(rollbackFor = Exception.class)
    public Map<String, Object> patch(long tenantId, long id, List<Object> operations, String locationBase) {
        UserGroupEntity current = userGroupService.requireGroup(tenantId, id);
        Map<Long, List<Map<String, Object>>> currentMembers = loadMembers(tenantId, List.of(id));
        Map<String, Object> report = render(current, currentMembers.get(id), locationBase);
        ScimPatchEngine.Result result = ScimPatchEngine.applyGroup(report, operations);
        Map<String, Object> patched = result.resource();

        String displayName = firstNonBlank(ScimGuard.asString(patched.get("displayName")), current.getName());
        String externalId = ScimGuard.asString(patched.get("externalId"));
        String code = codeForUpdate(current, externalId, displayName);
        // 仅在名称或 code 真正变化时才走一次 update，避免只改成员的 PATCH 触发多余的 group.updated 审计
        if (!displayName.equals(current.getName()) || !code.equals(current.getCode())) {
            UserGroupSaveRequest request = new UserGroupSaveRequest();
            request.setCode(code);
            request.setName(displayName);
            userGroupService.update(tenantId, id, request);
        }
        reconcileMembers(tenantId, id, memberIds(patched));
        return get(tenantId, id, ScimProjection.none(), locationBase);
    }

    @Transactional(rollbackFor = Exception.class)
    public void delete(long tenantId, long id) {
        userGroupService.requireGroup(tenantId, id);
        userGroupService.delete(tenantId, id);
    }

    // ============================== 渲染 ==============================

    /** 用户组报文是扁平结构（无 URN 扩展容器），渲染结果即对外文档。 */
    private Map<String, Object> render(UserGroupEntity group, List<Map<String, Object>> members,
                                       String locationBase) {
        Map<String, Object> resource = new LinkedHashMap<>();
        resource.put("schemas", new ArrayList<>(List.of(ScimConstants.SCHEMA_CORE_GROUP)));
        resource.put("id", String.valueOf(group.getId()));
        if (group.getCode() != null) {
            resource.put("externalId", group.getCode());
        }
        resource.put("displayName", group.getName());
        if (members != null && !members.isEmpty()) {
            resource.put("members", members);
        }
        Map<String, Object> meta = new LinkedHashMap<>();
        meta.put("resourceType", ScimConstants.RESOURCE_TYPE_GROUP);
        meta.put("created", ScimGuard.formatDateTime(group.getCreatedAt()));
        meta.put("lastModified", ScimGuard.formatDateTime(group.getUpdatedAt()));
        meta.put("location", location(locationBase, group.getId()));
        resource.put("meta", meta);
        return resource;
    }

    /** 批量取出一批用户组的成员报文，避免列表渲染时 N+1 查询。 */
    private Map<Long, List<Map<String, Object>>> loadMembers(long tenantId, List<Long> groupIds) {
        List<Long> ids = groupIds == null ? List.of()
                : groupIds.stream().filter(java.util.Objects::nonNull).distinct().toList();
        if (ids.isEmpty()) {
            return Map.of();
        }
        List<GroupMemberEntity> memberships = groupMemberMapper.selectList(
                new LambdaQueryWrapper<GroupMemberEntity>()
                        .eq(GroupMemberEntity::getTenantId, tenantId)
                        .in(GroupMemberEntity::getGroupId, ids)
                        .orderByAsc(GroupMemberEntity::getId));
        if (memberships.isEmpty()) {
            return Map.of();
        }
        List<Long> userIds = memberships.stream().map(GroupMemberEntity::getUserId)
                .filter(java.util.Objects::nonNull).distinct().toList();
        Map<Long, UserEntity> users = new LinkedHashMap<>();
        if (!userIds.isEmpty()) {
            userMapper.selectList(new LambdaQueryWrapper<UserEntity>()
                            .eq(UserEntity::getTenantId, tenantId)
                            .in(UserEntity::getId, userIds))
                    .forEach(user -> users.put(user.getId(), user));
        }
        Map<Long, List<Map<String, Object>>> result = new LinkedHashMap<>();
        for (GroupMemberEntity membership : memberships) {
            UserEntity user = users.get(membership.getUserId());
            // 成员用户可能已被删除，跳过悬挂引用而不是渲染出无效成员
            if (user == null) {
                continue;
            }
            Map<String, Object> element = new LinkedHashMap<>();
            element.put("value", String.valueOf(user.getId()));
            element.put("$ref", ScimConstants.BASE_PATH + "/Users/" + user.getId());
            String display = user.getDisplayName() != null ? user.getDisplayName() : user.getUsername();
            if (display != null) {
                element.put("display", display);
            }
            element.put("type", ScimConstants.RESOURCE_TYPE_USER);
            result.computeIfAbsent(membership.getGroupId(), key -> new ArrayList<>()).add(element);
        }
        return result;
    }

    // ============================== 成员协调 ==============================

    private void reconcileMembers(long tenantId, long groupId, List<Long> desired) {
        List<Long> current = currentMemberIds(tenantId, groupId);
        Set<Long> desiredSet = new LinkedHashSet<>(desired);
        Set<Long> currentSet = new LinkedHashSet<>(current);
        List<Long> toRemove = current.stream().filter(userId -> !desiredSet.contains(userId)).distinct().toList();
        List<Long> toAdd = desired.stream().filter(userId -> !currentSet.contains(userId)).distinct().toList();
        if (!toRemove.isEmpty()) {
            userGroupService.removeMembers(tenantId, groupId, memberRequest(toRemove));
        }
        if (!toAdd.isEmpty()) {
            userGroupService.addMembers(tenantId, groupId, memberRequest(toAdd));
        }
    }

    private List<Long> currentMemberIds(long tenantId, long groupId) {
        return groupMemberMapper.selectList(new LambdaQueryWrapper<GroupMemberEntity>()
                        .eq(GroupMemberEntity::getTenantId, tenantId)
                        .eq(GroupMemberEntity::getGroupId, groupId))
                .stream().map(GroupMemberEntity::getUserId)
                .filter(java.util.Objects::nonNull).distinct().toList();
    }

    private static GroupMemberRequest memberRequest(List<Long> userIds) {
        GroupMemberRequest request = new GroupMemberRequest();
        request.setUserIds(userIds);
        return request;
    }

    /** 从报文里解析成员的用户 id 列表，只接受 type=User（缺省视为 User）。 */
    private static List<Long> memberIds(Map<String, Object> source) {
        List<Object> members = ScimGuard.asList(source.get("members"));
        if (members == null || members.isEmpty()) {
            return List.of();
        }
        List<Long> ids = new ArrayList<>();
        for (Object element : members) {
            Map<String, Object> map = ScimGuard.asMap(element);
            if (map == null) {
                continue;
            }
            String type = ScimGuard.asString(map.get("type"));
            if (type != null && !ScimConstants.RESOURCE_TYPE_USER.equalsIgnoreCase(type)) {
                throw ScimException.invalidValue("Only members of type 'User' are supported, got: " + type);
            }
            Long userId = ScimGuard.asLong(map.get("value"));
            if (userId == null || userId <= 0) {
                throw ScimException.invalidValue("members[].value must be a positive user id");
            }
            ids.add(userId);
        }
        return ids.stream().distinct().toList();
    }

    // ============================== code / displayName ==============================

    private static String requireDisplayName(Map<String, Object> source) {
        String displayName = ScimGuard.asString(source.get("displayName"));
        if (displayName == null) {
            throw ScimException.invalidValue("displayName is required for a Group resource");
        }
        return ScimGuard.truncate(displayName, 128);
    }

    private String resolveCode(String externalId, String displayName) {
        if (externalId != null && CODE_PATTERN.matcher(externalId).matches()) {
            return externalId;
        }
        String slug = slug(displayName);
        return slug.isEmpty() ? generatedCode() : slug;
    }

    /** 更新场景：externalId 缺省时沿用原 code；给出但非法时拒绝，避免静默改写业务键。 */
    private String codeForUpdate(UserGroupEntity current, String externalId, String displayName) {
        if (externalId == null) {
            return current.getCode();
        }
        if (!CODE_PATTERN.matcher(externalId).matches()) {
            throw ScimException.invalidValue(
                    "externalId must match ^[A-Za-z0-9_-]{1,64}$ to be used as the group code, got: " + externalId);
        }
        return externalId;
    }

    private static String slug(String displayName) {
        if (displayName == null) {
            return "";
        }
        String slug = displayName.trim().replaceAll("[^A-Za-z0-9_-]+", "_")
                .replaceAll("_+", "_").replaceAll("^_|_$", "");
        return ScimGuard.truncate(slug, 64);
    }

    private static String generatedCode() {
        return "g" + UUID.randomUUID().toString().replace("-", "").substring(0, 19).toLowerCase(Locale.ROOT);
    }

    private static String firstNonBlank(String value, String fallback) {
        return value == null || value.isBlank() ? fallback : value;
    }

    private static String location(String locationBase, Long id) {
        String suffix = ScimConstants.BASE_PATH + "/Groups/" + id;
        if (locationBase == null || locationBase.isBlank()) {
            return suffix;
        }
        return locationBase.endsWith("/") ? locationBase.substring(0, locationBase.length() - 1) + suffix
                : locationBase + suffix;
    }
}
