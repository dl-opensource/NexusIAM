package com.nexusiam.sync.scim;

import com.baomidou.mybatisplus.core.conditions.query.LambdaQueryWrapper;
import com.nexusiam.common.util.JsonUtils;
import com.nexusiam.identity.entity.GroupMemberEntity;
import com.nexusiam.identity.entity.OrgEntity;
import com.nexusiam.identity.entity.UserEntity;
import com.nexusiam.identity.entity.UserGroupEntity;
import com.nexusiam.identity.entity.UserOrgEntity;
import com.nexusiam.identity.mapper.GroupMemberMapper;
import com.nexusiam.identity.mapper.OrgMapper;
import com.nexusiam.identity.mapper.UserGroupMapper;
import com.nexusiam.identity.mapper.UserOrgMapper;
import com.nexusiam.identity.spi.UserWritePort;
import com.nexusiam.identity.support.UserStatusFlow;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.stereotype.Component;

import java.time.LocalDate;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;

/**
 * SCIM User 报文 ↔ 存储的双向映射。
 *
 * <p>存储落点分三层，全部沿用现有表结构，不需要 DDL 变更：</p>
 * <ol>
 *   <li><b>列</b>：{@code userName/email/mobile/nickname/displayName/realName/jobTitle/userType/
 *       locale/employeeNo/hireDate/status/externalId/avatar/gender/timezone/remark}；</li>
 *   <li><b>{@code nxi_user.extra} 的 {@code $.scim}</b>：多值属性（emails / phoneNumbers / ims /
 *       photos / addresses / roles / entitlements / x509Certificates）、{@code name} 的子属性、
 *       {@code preferredLanguage} 与企业扩展（costCenter / organization / division / department /
 *       manager）；</li>
 *   <li><b>关系表</b>：{@code orgIds} → {@code nxi_user_org}，{@code groups} → {@code nxi_group_member}
 *       （只读，成员关系只能从 Group 资源侧改）。</li>
 * </ol>
 *
 * <p>报文有两种形态，别混用：</p>
 * <ul>
 *   <li><b>flat report</b>（{@link #report}）：扩展属性平铺在顶层，是 PATCH 的工作副本，也是
 *       {@link ScimProjection} 的输入 —— 这样 {@code attributes=department} 与
 *       {@code attributes=urn:...enterprise...:department} 都能命中；</li>
 *   <li><b>document</b>（{@link #document}）：对外响应体，扩展属性归位到各自的 URN 容器键下，
 *       符合 RFC 7643 §4.4。</li>
 * </ul>
 *
 * <p>{@link #plan} 只产出「要写什么」，不执行写操作：真正的落库由 {@code ScimUserService} 经
 * {@link UserWritePort} 完成，密码策略、生命周期状态机、审计与事件因此不会被绕过。
 * 端口表达不了的字段（{@code extra} 报文、avatar、gender、timezone、remark）走一次
 * {@code UserMapper.updateById}，与 {@code UserService.markMissingInSource} 写 {@code extra}
 * 的既有做法一致。</p>
 *
 * <p>MyBatis-Plus 全局 {@code update-strategy: not_null}，null 不会写库，所以「清空」必须下发
 * {@link ScimConstants#CLEAR} 空串哨兵；{@code DATE} 列的空串会报错，改由
 * {@link UserPlan#clearHireDate()} 触发一次 {@code SET hire_date = NULL}。</p>
 */
@Slf4j
@Component
@RequiredArgsConstructor
public class ScimUserRenderer {

    /** 单个多值属性最多保留的元素数，防止客户端提交超出 JSON 列容量的数据。 */
    private static final int MAX_ELEMENTS = 100;

    /** 多值属性元素允许出现的字段，其余一律丢弃（同时避免任意键名进入 JSON 列）。 */
    private static final Map<String, Set<String>> ELEMENT_FIELDS = Map.of(
            "emails", Set.of("value", "display", "type", "primary", "$ref"),
            "phoneNumbers", Set.of("value", "display", "type", "primary", "$ref"),
            "ims", Set.of("value", "display", "type", "primary", "$ref"),
            "photos", Set.of("value", "display", "type", "primary", "$ref"),
            "roles", Set.of("value", "display", "$ref"),
            "entitlements", Set.of("value", "display", "$ref"),
            "x509Certificates", Set.of("value", "display", "$ref"),
            "addresses", Set.of("formatted", "streetAddress", "locality", "region",
                    "postalCode", "country", "type", "primary", "$ref"));

    /** 多值属性在 {@code $.scim} 里的键名，与报文键名一致。 */
    private static final List<String> BLOB_ARRAYS = List.of(
            "emails", "phoneNumbers", "ims", "photos", "addresses",
            "roles", "entitlements", "x509Certificates");

    /** {@code name} 的子属性（{@code formatted} 除外，它落在 {@code real_name} 列）。 */
    private static final List<String> NAME_PARTS = List.of(
            "givenName", "middleName", "familyName", "honorificPrefix", "honorificSuffix");

    /** 归位到企业扩展 URN 容器下的报文键。 */
    private static final Set<String> ENTERPRISE_KEYS = Set.of(
            "employeeNumber", "costCenter", "organization", "division", "department", "manager");

    /** 存进 {@code $.scim.enterprise} 的键；{@code employeeNumber} 落在 {@code employee_no} 列。 */
    private static final List<String> ENTERPRISE_BLOB_KEYS = List.of(
            "costCenter", "organization", "division", "department", "manager");

    /** 归位到 NexusIAM 自有扩展 URN 容器下的报文键。 */
    private static final Set<String> NEXUSIAM_KEYS = Set.of("orgIds", "hireDate", "remark");

    /** PUT 全量替换时需要逐个比对的可写路径（归一化小写），缺失即视为清空。 */
    private static final Set<String> WRITABLE_PATHS = Set.of(
            "externalid", "displayname", "nickname", "profileurl", "title", "usertype",
            "preferredlanguage", "locale", "timezone", "active", "employeenumber",
            "costcenter", "organization", "division", "department", "hiredate", "remark",
            "emails", "emails.value", "phonenumbers", "phonenumbers.value", "ims", "photos",
            "addresses", "roles", "entitlements", "x509certificates", "orgids",
            "name", "name.formatted", "name.familyname", "name.givenname", "name.middlename",
            "name.honorificprefix", "name.honorificsuffix",
            "manager", "manager.value", "manager.display", "manager.$ref");

    private final UserOrgMapper userOrgMapper;
    private final OrgMapper orgMapper;
    private final GroupMemberMapper groupMemberMapper;
    private final UserGroupMapper groupMapper;

    // ============================== 关系数据 ==============================

    /** 用户所属组织（含主组织标记）。 */
    public record OrgRef(Long id, String name, String code, boolean primary) {
    }

    /** 用户所属用户组，SCIM 侧只读。 */
    public record GroupRef(Long id, String name, String code) {
    }

    /** 批量预取的关系数据，避免列表渲染时 N+1 查询。 */
    public record Relations(Map<Long, List<OrgRef>> orgs, Map<Long, List<GroupRef>> groups) {

        public static Relations empty() {
            return new Relations(Map.of(), Map.of());
        }
    }

    /**
     * 一次性取出这批用户的组织与用户组归属。
     *
     * <p>MyBatis-Plus 的 {@code in(column, coll)} 遇到空集合会拼出非法的 {@code IN ()}，
     * 因此每处 {@code in} 前都显式判空。</p>
     */
    public Relations loadRelations(long tenantId, List<UserEntity> users) {
        List<UserEntity> rows = users == null ? List.of()
                : users.stream().filter(java.util.Objects::nonNull).toList();
        if (rows.isEmpty()) {
            return Relations.empty();
        }
        List<Long> ids = rows.stream().map(UserEntity::getId)
                .filter(java.util.Objects::nonNull).distinct().toList();
        if (ids.isEmpty()) {
            return Relations.empty();
        }
        Map<Long, Long> primaryOrgOf = new LinkedHashMap<>();
        rows.forEach(user -> {
            if (user.getId() != null && user.getPrimaryOrgId() != null) {
                primaryOrgOf.put(user.getId(), user.getPrimaryOrgId());
            }
        });

        List<UserOrgEntity> orgLinks = userOrgMapper.selectList(new LambdaQueryWrapper<UserOrgEntity>()
                .eq(UserOrgEntity::getTenantId, tenantId)
                .in(UserOrgEntity::getUserId, ids)
                .orderByAsc(UserOrgEntity::getSortNo));
        Set<Long> wantedOrgs = new LinkedHashSet<>();
        orgLinks.forEach(link -> {
            if (link.getOrgId() != null) {
                wantedOrgs.add(link.getOrgId());
            }
        });
        wantedOrgs.addAll(primaryOrgOf.values());
        Map<Long, OrgEntity> orgs = new LinkedHashMap<>();
        if (!wantedOrgs.isEmpty()) {
            orgMapper.selectList(new LambdaQueryWrapper<OrgEntity>()
                            .eq(OrgEntity::getTenantId, tenantId)
                            .in(OrgEntity::getId, wantedOrgs))
                    .forEach(org -> orgs.put(org.getId(), org));
        }
        Map<Long, List<OrgRef>> orgRefs = new LinkedHashMap<>();
        Set<String> linkedOrgs = new LinkedHashSet<>();
        orgLinks.forEach(relation -> {
            if (relation.getOrgId() == null) {
                return;
            }
            linkedOrgs.add(relation.getUserId() + ":" + relation.getOrgId());
            OrgEntity org = orgs.get(relation.getOrgId());
            orgRefs.computeIfAbsent(relation.getUserId(), key -> new ArrayList<>())
                    .add(new OrgRef(relation.getOrgId(),
                            org == null ? null : org.getName(),
                            org == null ? null : org.getCode(),
                            Integer.valueOf(1).equals(relation.getPrimaryFlag())));
        });
        // 主组织列可能没有关系表兜底（历史数据），补一条并标记 primary
        primaryOrgOf.forEach((userId, orgId) -> {
            if (linkedOrgs.contains(userId + ":" + orgId)) {
                return;
            }
            OrgEntity org = orgs.get(orgId);
            orgRefs.computeIfAbsent(userId, key -> new ArrayList<>())
                    .add(new OrgRef(orgId, org == null ? null : org.getName(),
                            org == null ? null : org.getCode(), true));
        });

        List<GroupMemberEntity> memberships = groupMemberMapper.selectList(
                new LambdaQueryWrapper<GroupMemberEntity>()
                        .eq(GroupMemberEntity::getTenantId, tenantId)
                        .in(GroupMemberEntity::getUserId, ids));
        List<Long> groupIds = memberships.stream()
                .map(GroupMemberEntity::getGroupId)
                .filter(java.util.Objects::nonNull)
                .distinct()
                .toList();
        Map<Long, UserGroupEntity> groups = new LinkedHashMap<>();
        if (!groupIds.isEmpty()) {
            groupMapper.selectList(new LambdaQueryWrapper<UserGroupEntity>()
                            .eq(UserGroupEntity::getTenantId, tenantId)
                            .in(UserGroupEntity::getId, groupIds))
                    .forEach(group -> groups.put(group.getId(), group));
        }
        Map<Long, List<GroupRef>> groupRefs = new LinkedHashMap<>();
        memberships.forEach(membership -> {
            UserGroupEntity group = groups.get(membership.getGroupId());
            if (group == null) {
                return;
            }
            groupRefs.computeIfAbsent(membership.getUserId(), key -> new ArrayList<>())
                    .add(new GroupRef(group.getId(), group.getName(), group.getCode()));
        });
        return new Relations(orgRefs, groupRefs);
    }

    // ============================== 渲染：存储 → 报文 ==============================

    /**
     * 生成 flat report：扩展属性平铺在顶层，是 PATCH 的工作副本与投影输入。
     *
     * @param locationBase {@code meta.location} 的前缀，可为 null（此时用相对路径）
     */
    public Map<String, Object> report(UserEntity user, Relations relations, String locationBase) {
        Map<String, Object> blob = blobOf(user);
        Map<String, Object> report = new LinkedHashMap<>();
        List<String> schemas = new ArrayList<>();
        schemas.add(ScimConstants.SCHEMA_CORE_USER);
        report.put("schemas", schemas);
        report.put("id", String.valueOf(user.getId()));
        put(report, "externalId", user.getExternalId());
        put(report, "userName", user.getUsername());

        Map<String, Object> name = new LinkedHashMap<>();
        Map<String, Object> blobName = ScimGuard.asMap(blob.get("name"));
        if (blobName != null) {
            NAME_PARTS.forEach(part -> put(name, part, ScimGuard.asString(member(blobName, part))));
        }
        put(name, "formatted", user.getRealName());
        if (!name.isEmpty()) {
            report.put("name", name);
        }
        put(report, "displayName", user.getDisplayName());
        put(report, "nickname", user.getNickname());
        put(report, "profileUrl", user.getAvatar());
        put(report, "title", user.getJobTitle());
        put(report, "userType", user.getUserType());
        put(report, "preferredLanguage", ScimGuard.asString(blob.get("preferredLanguage")));
        put(report, "locale", user.getLocale());
        put(report, "timezone", user.getTimezone());
        put(report, "gender", user.getGender());
        report.put("active", UserStatusFlow.ACTIVE.equals(user.getStatus()));
        // password 是 writeOnly，任何响应都不能回显

        BLOB_ARRAYS.forEach(attribute -> {
            List<Object> elements = sanitize(attribute, ScimGuard.asList(blob.get(attribute)));
            if (elements.isEmpty() && "emails".equals(attribute) && user.getEmail() != null) {
                elements = new ArrayList<>(List.of(contactElement(user.getEmail())));
            }
            if (elements.isEmpty() && "phoneNumbers".equals(attribute) && user.getMobile() != null) {
                elements = new ArrayList<>(List.of(contactElement(user.getMobile())));
            }
            if (!elements.isEmpty()) {
                report.put(attribute, elements);
            }
        });

        List<OrgRef> orgRefs = relations == null ? List.of()
                : relations.orgs().getOrDefault(user.getId(), List.of());
        Set<Long> seenOrgs = new LinkedHashSet<>();
        List<Object> orgIds = new ArrayList<>();
        orgRefs.forEach(ref -> {
            if (ref.id() != null && seenOrgs.add(ref.id())) {
                orgIds.add(reference(ref.id(), ref.name(), ref.primary(), "Orgs"));
            }
        });
        if (!orgIds.isEmpty()) {
            report.put("orgIds", orgIds);
        }

        List<GroupRef> groupRefs = relations == null ? List.of()
                : relations.groups().getOrDefault(user.getId(), List.of());
        if (!groupRefs.isEmpty()) {
            List<Object> groupList = new ArrayList<>();
            groupRefs.forEach(ref -> groupList.add(reference(ref.id(), ref.name(), false, "Groups")));
            report.put("groups", groupList);
        }

        put(report, "employeeNumber", user.getEmployeeNo());
        Map<String, Object> enterprise = ScimGuard.asMap(blob.get("enterprise"));
        if (enterprise != null) {
            ENTERPRISE_BLOB_KEYS.forEach(key -> {
                Object value = member(enterprise, key);
                if (value != null) {
                    report.put(key, value);
                }
            });
        }
        if (user.getHireDate() != null) {
            report.put("hireDate", user.getHireDate().toString());
        }
        put(report, "remark", user.getRemark());

        if (report.keySet().stream().anyMatch(ENTERPRISE_KEYS::contains)) {
            schemas.add(ScimConstants.SCHEMA_ENTERPRISE_USER);
        }
        if (report.keySet().stream().anyMatch(NEXUSIAM_KEYS::contains)) {
            schemas.add(ScimConstants.SCHEMA_NEXUSIAM_USER);
        }

        Map<String, Object> meta = new LinkedHashMap<>();
        meta.put("resourceType", ScimConstants.RESOURCE_TYPE_USER);
        meta.put("created", ScimGuard.formatDateTime(user.getCreatedAt()));
        meta.put("lastModified", ScimGuard.formatDateTime(user.getUpdatedAt()));
        meta.put("location", location(locationBase, user.getId()));
        report.put("meta", meta);
        return report;
    }

    /** flat report → 对外 SCIM 响应体：扩展属性归位到 URN 容器，{@code meta} 始终最后。 */
    public static Map<String, Object> document(Map<String, Object> report) {
        Map<String, Object> document = new LinkedHashMap<>();
        Map<String, Object> enterprise = new LinkedHashMap<>();
        Map<String, Object> nexusiam = new LinkedHashMap<>();
        Object meta = null;
        for (Map.Entry<String, Object> entry : report.entrySet()) {
            String key = entry.getKey();
            if ("meta".equals(key)) {
                meta = entry.getValue();
            } else if (ENTERPRISE_KEYS.contains(key)) {
                enterprise.put(key, entry.getValue());
            } else if (NEXUSIAM_KEYS.contains(key)) {
                nexusiam.put(key, entry.getValue());
            } else {
                document.put(key, entry.getValue());
            }
        }
        if (!enterprise.isEmpty()) {
            document.put(ScimConstants.SCHEMA_ENTERPRISE_USER, enterprise);
        }
        if (!nexusiam.isEmpty()) {
            document.put(ScimConstants.SCHEMA_NEXUSIAM_USER, nexusiam);
        }
        if (meta != null) {
            document.put("meta", meta);
        }
        return document;
    }

    /**
     * 把请求体里 URN 容器下的扩展属性提到顶层，得到 flat report 形态。
     * 同时用于「渲染结果再打 PATCH」的场景，保证读写两侧键名一致。
     */
    public static Map<String, Object> flatten(Map<String, Object> payload) {
        Map<String, Object> flat = new LinkedHashMap<>();
        if (payload == null) {
            return flat;
        }
        List<Map.Entry<String, Object>> containers = new ArrayList<>();
        payload.forEach((key, value) -> {
            if (key != null && key.toLowerCase(Locale.ROOT).startsWith("urn:")
                    && value instanceof Map<?, ?>) {
                containers.add(Map.entry(key, value));
            } else if (key != null) {
                flat.put(key, value);
            }
        });
        containers.forEach(entry -> ScimGuard.asMap(entry.getValue())
                .forEach((key, value) -> {
                    if (key != null) {
                        flat.put(key, value);
                    }
                }));
        return flat;
    }

    /** PUT 全量替换语义：当前报文里有、请求里没有的可写路径，全部记为「被删除」。 */
    public static Set<String> removedForPut(Map<String, Object> current, Map<String, Object> incoming) {
        Set<String> removed = new LinkedHashSet<>();
        WRITABLE_PATHS.forEach(path -> {
            Object now = ScimMemoryMatcher.readPath(current, path);
            Object next = ScimMemoryMatcher.readPath(incoming, path);
            if (ScimMemoryMatcher.isPresent(now) && !ScimMemoryMatcher.isPresent(next)) {
                removed.add(path);
            }
        });
        return removed;
    }

    // ============================== 渲染：报文 → 存储 ==============================

    /**
     * 一次 SCIM 写入需要落库的全部内容。
     *
     * @param upsert        经 {@link UserWritePort#createOrUpdateUser} 写入的字段
     * @param direct        端口表达不了的列（{@code extra} / avatar / gender / timezone / remark），
     *                      未设置 id，由调用方补上后 {@code updateById}；无可写内容时为 null
     * @param targetStatus  需要经 {@link UserWritePort#changeStatus} 走状态机的目标状态，null 表示不变
     * @param password      SCIM {@code password}（writeOnly），null 表示不改口令
     * @param clearHireDate {@code hire_date} 需要置为 SQL NULL（空串哨兵对 DATE 列无效）
     */
    public record UserPlan(UserWritePort.UserUpsertRequest upsert, UserEntity direct,
                           String targetStatus, String password, boolean clearHireDate) {

        public boolean hasDirect() {
            return direct != null;
        }
    }

    /**
     * 把 flat report 翻译成写入计划。
     *
     * @param current  现有实体，null 表示创建
     * @param removed  被显式删除的归一化路径；{@code update-strategy: not_null} 下只有它们才会触发清空
     */
    public UserPlan plan(long tenantId, Map<String, Object> report, Set<String> removed,
                         UserEntity current, String operator) {
        Map<String, Object> source = report == null ? Map.of() : report;
        Set<String> dropped = removed == null ? Set.of() : removed;
        boolean create = current == null;

        UserWritePort.UserUpsertRequest.UserUpsertRequestBuilder upsert =
                UserWritePort.UserUpsertRequest.builder()
                        .tenantId(tenantId)
                        .operator(operator)
                        .conflictStrategy("SOURCE_WINS");
        UserEntity direct = new UserEntity();
        boolean directTouched = false;
        Map<String, Object> blob = new LinkedHashMap<>();

        // username 是 VARCHAR(64) NOT NULL，走 optional：没有值就保持原样，绝不下发清空哨兵
        String userName = optional(source, "userName", 64);
        if (create) {
            upsert.username(userName);
        } else {
            upsert.existingUserId(current.getId()).username(current.getUsername());
        }

        upsert.externalId(column(source, "externalId", dropped, "externalid", create, 128));
        upsert.displayName(column(source, "displayName", dropped, "displayname", create, 128));
        upsert.nickname(column(source, "nickname", dropped, "nickname", create, 64));
        upsert.jobTitle(column(source, "title", dropped, "title", create, 128));
        upsert.employeeNo(column(source, "employeeNumber", dropped, "employeenumber", create, 64));
        // locale / user_type 是 NOT NULL 且带默认值，清空没有意义，只在报文给了值时覆盖
        upsert.userType(upper(optional(source, "userType", 16)));
        upsert.locale(optional(source, "locale", 16));

        Map<String, Object> name = ScimGuard.asMap(member(source, "name"));
        upsert.realName(column(name == null ? Map.of() : name, "formatted",
                dropped, "name.formatted", create, 64));
        Map<String, Object> blobName = new LinkedHashMap<>();
        if (name != null) {
            NAME_PARTS.forEach(part -> {
                String value = ScimGuard.asString(member(name, part));
                if (value != null) {
                    blobName.put(part, ScimGuard.truncate(value, 64));
                }
            });
        }
        if (!blobName.isEmpty()) {
            blob.put("name", blobName);
        }

        List<Object> emails = sanitize("emails", ScimGuard.asList(member(source, "emails")));
        List<Object> phones = sanitize("phoneNumbers", ScimGuard.asList(member(source, "phoneNumbers")));
        upsert.email(contact(emails, "emails", dropped, create));
        upsert.mobile(contact(phones, "phoneNumbers", dropped, create));
        if (!emails.isEmpty()) {
            blob.put("emails", emails);
        }
        if (!phones.isEmpty()) {
            blob.put("phoneNumbers", phones);
        }
        for (String attribute : BLOB_ARRAYS) {
            if ("emails".equals(attribute) || "phoneNumbers".equals(attribute)) {
                continue;
            }
            List<Object> elements = sanitize(attribute, ScimGuard.asList(member(source, attribute)));
            if (!elements.isEmpty()) {
                blob.put(attribute, elements);
            }
        }

        String preferredLanguage = ScimGuard.asString(member(source, "preferredLanguage"));
        if (preferredLanguage != null) {
            blob.put("preferredLanguage", ScimGuard.truncate(preferredLanguage, 64));
        }
        Map<String, Object> enterprise = new LinkedHashMap<>();
        for (String key : ENTERPRISE_BLOB_KEYS) {
            Object value = member(source, key);
            Map<String, Object> map = ScimGuard.asMap(value);
            if (map != null) {
                if (!map.isEmpty()) {
                    enterprise.put(key, sanitizeManager(key, map));
                }
            } else {
                String scalar = ScimGuard.asString(value);
                if (scalar != null) {
                    enterprise.put(key, ScimGuard.truncate(scalar, 256));
                }
            }
        }
        if (!enterprise.isEmpty()) {
            blob.put("enterprise", enterprise);
        }

        String avatar = column(source, "profileUrl", dropped, "profileurl", create);
        if (avatar != null) {
            direct.setAvatar(ScimGuard.truncate(avatar, 512));
            directTouched = true;
        }
        String timezone = column(source, "timezone", dropped, "timezone", create);
        if (timezone != null) {
            direct.setTimezone(ScimGuard.truncate(timezone, 64));
            directTouched = true;
        }
        String remark = column(source, "remark", dropped, "remark", create);
        if (remark != null) {
            direct.setRemark(ScimGuard.truncate(remark, 512));
            directTouched = true;
        }
        String gender = ScimGuard.asString(member(source, "gender"));
        if (gender != null) {
            direct.setGender(ScimGuard.truncate(gender, 16));
            directTouched = true;
        }

        LocalDate hireDate = null;
        Object hireRaw = member(source, "hireDate");
        if (ScimGuard.asString(hireRaw) != null) {
            hireDate = ScimGuard.asDate(hireRaw);
        }
        // DATE 列不能吃空串哨兵，只能显式 SET hire_date = NULL
        boolean clearHireDate = !create && hireDate == null && dropped.contains("hiredate");
        upsert.hireDate(hireDate);

        OrgSelection selection = orgSelection(source);
        if (selection != null) {
            upsert.orgIds(selection.ids());
            upsert.primaryOrgId(selection.primary());
        } else if (!create && dropped.contains("orgids")) {
            upsert.orgIds(List.of());
            upsert.primaryOrgId(null);
        }

        Boolean active = ScimGuard.asBoolean(member(source, "active"));
        String status = active == null ? null
                : (active ? UserStatusFlow.ACTIVE : UserStatusFlow.SUSPENDED);
        String targetStatus = null;
        if (status != null) {
            if (create) {
                upsert.status(status);
            } else if (!status.equals(current.getStatus())) {
                targetStatus = status;
            }
        }

        String password = ScimGuard.asString(member(source, "password"));
        if (create && password != null) {
            upsert.rawPassword(password);
        }

        String currentExtra = current == null ? null : current.getExtra();
        String extraJson = mergeExtra(currentExtra, blob);
        if (create) {
            if (extraJson != null) {
                direct.setExtra(extraJson);
                directTouched = true;
            }
        } else if (!java.util.Objects.equals(extraJson, currentExtra)) {
            // not_null 更新策略下写 null 等于不写，清空必须落 "{}"
            direct.setExtra(extraJson == null ? "{}" : extraJson);
            directTouched = true;
        }

        return new UserPlan(upsert.build(), directTouched ? direct : null, targetStatus,
                create ? null : password, clearHireDate);
    }

    // ============================== $.scim 报文 ==============================

    /** 从 {@code extra} 里取出 {@code $.scim} 子报文，永远返回可写的新 Map。 */
    public static Map<String, Object> blobOf(UserEntity user) {
        Map<String, Object> extra = user == null ? Map.of() : JsonUtils.toMap(user.getExtra());
        Map<String, Object> scim = ScimGuard.asMap(extra.get(ScimConstants.EXTRA_SCIM_KEY));
        return scim == null ? new LinkedHashMap<>() : new LinkedHashMap<>(scim);
    }

    /** 用新的 {@code $.scim} 覆盖 {@code extra} 里的同名键，其余业务键原样保留。 */
    public static String mergeExtra(String currentExtra, Map<String, Object> scim) {
        Map<String, Object> extra = new LinkedHashMap<>(JsonUtils.toMap(currentExtra));
        if (scim == null || scim.isEmpty()) {
            extra.remove(ScimConstants.EXTRA_SCIM_KEY);
        } else {
            extra.put(ScimConstants.EXTRA_SCIM_KEY, scim);
        }
        return extra.isEmpty() ? null : JsonUtils.toJson(extra);
    }

    // ============================== 取值与清洗 ==============================

    /** 组织 / 用户组引用的标准报文形状。 */
    private static Map<String, Object> reference(Long id, String display, boolean primary, String type) {
        Map<String, Object> element = new LinkedHashMap<>();
        element.put("value", String.valueOf(id));
        element.put("$ref", ScimConstants.BASE_PATH + "/" + type + "/" + id);
        if (display != null) {
            element.put("display", display);
        }
        if (primary) {
            element.put("primary", Boolean.TRUE);
        }
        return element;
    }

    /** 列上有主邮箱 / 主手机号但 JSON 报文里还没有对应元素时，合成一个 primary 元素。 */
    private static Map<String, Object> contactElement(String value) {
        Map<String, Object> element = new LinkedHashMap<>();
        element.put("value", value);
        element.put("type", "work");
        element.put("primary", Boolean.TRUE);
        return element;
    }

    /** 只保留白名单字段、限制元素数量与字符串长度。 */
    private static List<Object> sanitize(String attribute, List<Object> elements) {
        if (elements == null || elements.isEmpty()) {
            return new ArrayList<>();
        }
        Set<String> allowed = ELEMENT_FIELDS.getOrDefault(attribute, Set.of("value", "display", "$ref"));
        List<Object> result = new ArrayList<>();
        for (Object raw : elements) {
            if (result.size() >= MAX_ELEMENTS) {
                log.warn("SCIM 多值属性 {} 超过 {} 个元素，多余部分已丢弃", attribute, MAX_ELEMENTS);
                break;
            }
            Map<String, Object> element = elementOf(raw);
            if (element == null) {
                continue;
            }
            Map<String, Object> clean = new LinkedHashMap<>();
            allowed.forEach(field -> {
                Object value = member(element, field);
                if (value instanceof Boolean flag) {
                    clean.put(field, flag);
                } else {
                    String text = ScimGuard.asString(value);
                    if (text != null) {
                        clean.put(field, ScimGuard.truncate(text, 2048));
                    }
                }
            });
            if (!clean.isEmpty()) {
                result.add(clean);
            }
        }
        return result;
    }

    /** 多值属性的元素既可能是对象也可能是纯标量，统一成 map；两者都不是则丢弃。 */
    private static Map<String, Object> elementOf(Object raw) {
        Map<String, Object> map = ScimGuard.asMap(raw);
        if (map != null) {
            return map;
        }
        String scalar = ScimGuard.asString(raw);
        return scalar == null ? null : Map.of("value", scalar);
    }

    /** {@code manager} 只接受 value / display / $ref / referralUrn 四个键。 */
    private static Map<String, Object> sanitizeManager(String key, Map<String, Object> value) {
        if (!"manager".equals(key)) {
            return value;
        }
        Map<String, Object> clean = new LinkedHashMap<>();
        for (String field : List.of("value", "display", "$ref", "referralUrn")) {
            String text = ScimGuard.asString(member(value, field));
            if (text != null) {
                clean.put(field, ScimGuard.truncate(text, 512));
            }
        }
        return clean;
    }

    /** 主邮箱 / 主手机号：优先 {@code primary=true}，否则取第一个。 */
    private static String contact(List<Object> elements, String attribute, Set<String> dropped, boolean create) {
        String value = primaryValue(elements);
        if (value != null) {
            return ScimGuard.truncate(value, "phoneNumbers".equals(attribute) ? 32 : 128);
        }
        if (!create && (dropped.contains(attribute.toLowerCase(Locale.ROOT))
                || dropped.contains(attribute.toLowerCase(Locale.ROOT) + ".value"))) {
            return ScimConstants.CLEAR;
        }
        return null;
    }

    private static String primaryValue(List<Object> elements) {
        if (elements == null || elements.isEmpty()) {
            return null;
        }
        for (Object raw : elements) {
            Map<String, Object> element = ScimGuard.asMap(raw);
            if (element != null && Boolean.TRUE.equals(ScimGuard.asBoolean(member(element, "primary")))) {
                String value = ScimGuard.asString(member(element, "value"));
                if (value != null) {
                    return value;
                }
            }
        }
        Map<String, Object> first = ScimGuard.asMap(elements.get(0));
        return first == null ? null : ScimGuard.asString(member(first, "value"));
    }

    /** {@code orgIds} 解析结果：有序组织主键 + 主组织。 */
    private record OrgSelection(List<Long> ids, Long primary) {
    }

    /**
     * {@code orgIds} 报文 → 组织主键列表与主组织。
     * 报文里没有该属性时返回 null，表示「不改动组织归属」。
     */
    private static OrgSelection orgSelection(Map<String, Object> source) {
        Object raw = member(source, "orgIds");
        if (raw == null) {
            return null;
        }
        List<Object> elements = ScimGuard.asList(raw);
        List<Long> ids = new ArrayList<>();
        Long primary = null;
        if (elements != null) {
            for (Object item : elements) {
                Map<String, Object> element = ScimGuard.asMap(item);
                Long id = element == null ? ScimGuard.asLong(item) : referenceId(element);
                if (id == null || id <= 0 || ids.contains(id)) {
                    continue;
                }
                ids.add(id);
                if (primary == null && element != null
                        && Boolean.TRUE.equals(ScimGuard.asBoolean(member(element, "primary")))) {
                    primary = id;
                }
            }
        } else {
            Long scalar = ScimGuard.asLong(raw);
            if (scalar != null && scalar > 0) {
                ids.add(scalar);
            }
        }
        return new OrgSelection(ids, primary == null && !ids.isEmpty() ? ids.get(0) : primary);
    }

    /** 元素主键：优先 {@code value}，回落到 {@code $ref} 的最后一段。 */
    private static Long referenceId(Map<String, Object> element) {
        Long id = ScimGuard.asLong(member(element, "value"));
        return id != null ? id : idFromRef(ScimGuard.asString(member(element, "$ref")));
    }

    private static Long idFromRef(String ref) {
        if (ref == null || ref.isBlank()) {
            return null;
        }
        int slash = ref.lastIndexOf('/');
        return slash < 0 || slash == ref.length() - 1 ? null : ScimGuard.asLong(ref.substring(slash + 1));
    }

    /**
     * 列值的三态：报文里有值 → 截断到列宽后使用；被显式删除 → 空串哨兵；其余 → null（不改动）。
     * 创建时不需要哨兵，新行本来就是空的。
     */
    private static String column(Map<String, Object> source, String key, Set<String> dropped,
                                 String droppedPath, boolean create, int maxLength) {
        String value = optional(source, key, maxLength);
        return value != null ? value : cleared(dropped, droppedPath, create);
    }

    /** 同上，但不设列宽 —— 调用方拿到原值后自行 truncate（avatar / timezone / remark 列宽各不相同）。 */
    private static String column(Map<String, Object> source, String key, Set<String> dropped,
                                 String droppedPath, boolean create) {
        String value = ScimGuard.asString(member(source, key));
        return value != null ? value : cleared(dropped, droppedPath, create);
    }

    private static String cleared(Set<String> dropped, String droppedPath, boolean create) {
        return create || !dropped.contains(droppedPath) ? null : ScimConstants.CLEAR;
    }

    /** 只在报文给了值时返回，绝不下发清空哨兵（用于 NOT NULL 列）。 */
    private static String optional(Map<String, Object> source, String key, int maxLength) {
        return ScimGuard.truncate(ScimGuard.asString(member(source, key)), maxLength);
    }

    private static String upper(String value) {
        return value == null ? null : value.toUpperCase(Locale.ROOT);
    }

    private static void put(Map<String, Object> target, String key, String value) {
        if (value != null && !value.isBlank()) {
            target.put(key, value);
        }
    }

    /** 键名大小写不敏感取值，容忍客户端用 {@code displayName} / {@code displayname}。 */
    private static Object member(Map<String, Object> source, String name) {
        if (source == null || source.isEmpty() || name == null) {
            return null;
        }
        if (source.containsKey(name)) {
            return source.get(name);
        }
        String key = keyOf(source, name);
        return key == null ? null : source.get(key);
    }

    private static String keyOf(Map<String, Object> source, String name) {
        for (String candidate : source.keySet()) {
            if (candidate != null && candidate.equalsIgnoreCase(name)) {
                return candidate;
            }
        }
        return null;
    }

    private static String location(String locationBase, Long id) {
        String suffix = ScimConstants.BASE_PATH + "/" + ScimConstants.RESOURCE_TYPE_USER + "s/" + id;
        if (locationBase == null || locationBase.isBlank()) {
            return suffix;
        }
        return locationBase.endsWith("/") ? locationBase.substring(0, locationBase.length() - 1) + suffix
                : locationBase + suffix;
    }
}
