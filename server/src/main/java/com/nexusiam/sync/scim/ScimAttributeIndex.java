package com.nexusiam.sync.scim;

import com.baomidou.mybatisplus.core.toolkit.support.SFunction;
import com.nexusiam.identity.entity.UserEntity;
import com.nexusiam.identity.entity.UserGroupEntity;

import java.util.LinkedHashMap;
import java.util.Map;
import java.util.Set;

/**
 * SCIM 属性 → 存储落点的白名单索引。
 *
 * <p>这是「绝不把用户输入拼进 SQL」的执行点：{@link ScimQueryBuilder} 只接受本表里登记的
 * 归一化属性名，列名与 JSON 路径全部来自本文件的字面量；用户可控的只有比较运算符（枚举校验）
 * 和比较值（一律走 {@code {0}} 占位符绑定）。</p>
 *
 * <p>{@code nxi_user} 没有为 SCIM 的多值属性建表，因此 {@code emails / phoneNumbers / ims /
 * photos / addresses / roles / entitlements / x509Certificates} 全量存在 {@code nxi_user.extra}
 * 的 {@code $.scim.*} 里，主邮箱与主手机号同时冗余到 {@code email} / {@code mobile} 列，
 * 让最常用的等值过滤走索引。</p>
 */
public final class ScimAttributeIndex {

    /** 比较时的值类型，决定绑定前的转换方式。 */
    public enum Kind {
        STRING, ID, ACTIVE, DATETIME, DATE
    }

    /**
     * 一个可过滤属性在库里的落点。
     *
     * @param path          归一化后的属性路径（小写、已剥离 URN 前缀）
     * @param column        直接对应的 {@code nxi_user} / {@code nxi_user_group} 列，可为 null
     * @param jsonPath      {@code extra} 里的标量 JSON 路径，可为 null
     * @param arrayPath     {@code extra} 里的数组 JSON 路径（多值属性），可为 null
     * @param elementField  数组元素内参与比较的字段名，可为 null
     * @param kind          值类型
     */
    public record Target(String path, String column, String jsonPath, String arrayPath,
                         String elementField, Kind kind) {

        static Target column(String path, String column, Kind kind) {
            return new Target(path, column, null, null, null, kind);
        }

        static Target json(String path, String jsonPath, Kind kind) {
            return new Target(path, null, jsonPath, null, null, kind);
        }

        static Target columnOrArray(String path, String column, String arrayPath, String elementField) {
            return new Target(path, column, null, arrayPath, elementField, Kind.STRING);
        }

        static Target array(String path, String arrayPath, String elementField) {
            return new Target(path, null, null, arrayPath, elementField, Kind.STRING);
        }
    }

    /** {@code nxi_user.extra} 中 SCIM 报文的根路径。 */
    public static final String SCIM_ROOT = "$.scim";

    /** User 资源的多值属性，PATCH add/remove/replace 与 valuePath 过滤都依赖这张表。 */
    public static final Set<String> USER_MULTI_VALUED = Set.of(
            "emails", "phonenumbers", "ims", "photos", "addresses",
            "groups", "roles", "entitlements", "x509certificates", "orgids");

    /** Group 资源的多值属性。 */
    public static final Set<String> GROUP_MULTI_VALUED = Set.of("members");

    /** 复杂（对象型）属性，PATCH 时按子属性合并而不是整体替换。 */
    public static final Set<String> USER_COMPLEX = Set.of("name", "manager");

    private static final Map<String, Target> USER_TARGETS = new LinkedHashMap<>();
    private static final Map<String, Target> GROUP_TARGETS = new LinkedHashMap<>();
    private static final Map<String, SFunction<UserEntity, ?>> USER_SORT = new LinkedHashMap<>();
    private static final Map<String, SFunction<UserGroupEntity, ?>> GROUP_SORT = new LinkedHashMap<>();

    static {
        // ---- 直接列 ----
        USER_TARGETS.put("id", Target.column("id", "id", Kind.ID));
        USER_TARGETS.put("username", Target.column("username", "username", Kind.STRING));
        USER_TARGETS.put("externalid", Target.column("externalid", "external_id", Kind.STRING));
        USER_TARGETS.put("displayname", Target.column("displayname", "display_name", Kind.STRING));
        USER_TARGETS.put("nickname", Target.column("nickname", "nickname", Kind.STRING));
        USER_TARGETS.put("title", Target.column("title", "job_title", Kind.STRING));
        USER_TARGETS.put("usertype", Target.column("usertype", "user_type", Kind.STRING));
        USER_TARGETS.put("locale", Target.column("locale", "locale", Kind.STRING));
        USER_TARGETS.put("timezone", Target.column("timezone", "timezone", Kind.STRING));
        USER_TARGETS.put("profileurl", Target.column("profileurl", "avatar", Kind.STRING));
        USER_TARGETS.put("gender", Target.column("gender", "gender", Kind.STRING));
        USER_TARGETS.put("employeenumber", Target.column("employeenumber", "employee_no", Kind.STRING));
        USER_TARGETS.put("name.formatted", Target.column("name.formatted", "real_name", Kind.STRING));
        USER_TARGETS.put("active", new Target("active", "status", null, null, null, Kind.ACTIVE));
        USER_TARGETS.put("meta.created", Target.column("meta.created", "created_at", Kind.DATETIME));
        USER_TARGETS.put("meta.lastmodified", Target.column("meta.lastmodified", "updated_at", Kind.DATETIME));
        USER_TARGETS.put("hiredate", Target.column("hiredate", "hire_date", Kind.DATE));

        // ---- 列 + JSON 数组双写，等值过滤优先命中列索引 ----
        USER_TARGETS.put("emails.value", Target.columnOrArray("emails.value", "email",
                SCIM_ROOT + ".emails", "value"));
        USER_TARGETS.put("phonenumbers.value", Target.columnOrArray("phonenumbers.value", "mobile",
                SCIM_ROOT + ".phoneNumbers", "value"));

        // ---- 只存在于 extra.scim 的属性 ----
        USER_TARGETS.put("name.familyname", Target.json("name.familyname", SCIM_ROOT + ".name.familyName", Kind.STRING));
        USER_TARGETS.put("name.givenname", Target.json("name.givenname", SCIM_ROOT + ".name.givenName", Kind.STRING));
        USER_TARGETS.put("name.middlename", Target.json("name.middlename", SCIM_ROOT + ".name.middleName", Kind.STRING));
        USER_TARGETS.put("name.honorificprefix",
                Target.json("name.honorificprefix", SCIM_ROOT + ".name.honorificPrefix", Kind.STRING));
        USER_TARGETS.put("name.honorificsuffix",
                Target.json("name.honorificsuffix", SCIM_ROOT + ".name.honorificSuffix", Kind.STRING));
        USER_TARGETS.put("preferredlanguage",
                Target.json("preferredlanguage", SCIM_ROOT + ".preferredLanguage", Kind.STRING));
        USER_TARGETS.put("costcenter", Target.json("costcenter", SCIM_ROOT + ".enterprise.costCenter", Kind.STRING));
        USER_TARGETS.put("organization", Target.json("organization", SCIM_ROOT + ".enterprise.organization", Kind.STRING));
        USER_TARGETS.put("division", Target.json("division", SCIM_ROOT + ".enterprise.division", Kind.STRING));
        USER_TARGETS.put("department", Target.json("department", SCIM_ROOT + ".enterprise.department", Kind.STRING));
        USER_TARGETS.put("manager.value", Target.json("manager.value", SCIM_ROOT + ".enterprise.manager.value", Kind.STRING));
        USER_TARGETS.put("manager.display",
                Target.json("manager.display", SCIM_ROOT + ".enterprise.manager.display", Kind.STRING));
        USER_TARGETS.put("manager.$ref",
                Target.json("manager.$ref", SCIM_ROOT + ".enterprise.manager.$ref", Kind.STRING));
        USER_TARGETS.put("remark", Target.column("remark", "remark", Kind.STRING));
        USER_TARGETS.put("ims.value", Target.array("ims.value", SCIM_ROOT + ".ims", "value"));
        USER_TARGETS.put("photos.value", Target.array("photos.value", SCIM_ROOT + ".photos", "value"));
        USER_TARGETS.put("addresses.streetaddress",
                Target.array("addresses.streetaddress", SCIM_ROOT + ".addresses", "streetAddress"));
        USER_TARGETS.put("addresses.locality", Target.array("addresses.locality", SCIM_ROOT + ".addresses", "locality"));
        USER_TARGETS.put("addresses.region", Target.array("addresses.region", SCIM_ROOT + ".addresses", "region"));
        USER_TARGETS.put("addresses.postalcode",
                Target.array("addresses.postalcode", SCIM_ROOT + ".addresses", "postalCode"));
        USER_TARGETS.put("addresses.country", Target.array("addresses.country", SCIM_ROOT + ".addresses", "country"));
        USER_TARGETS.put("roles.value", Target.array("roles.value", SCIM_ROOT + ".roles", "value"));
        USER_TARGETS.put("roles.display", Target.array("roles.display", SCIM_ROOT + ".roles", "display"));
        USER_TARGETS.put("entitlements.value",
                Target.array("entitlements.value", SCIM_ROOT + ".entitlements", "value"));
        // orgIds 不在本表：组织归属以 nxi_user_org 关系表为准，
        // ScimQueryBuilder 会把 orgIds.value 过滤翻译成相关 EXISTS 子查询。

        // ---- Group ----
        GROUP_TARGETS.put("id", Target.column("id", "id", Kind.ID));
        GROUP_TARGETS.put("displayname", Target.column("displayname", "name", Kind.STRING));
        GROUP_TARGETS.put("meta.created", Target.column("meta.created", "created_at", Kind.DATETIME));
        GROUP_TARGETS.put("meta.lastmodified", Target.column("meta.lastmodified", "updated_at", Kind.DATETIME));

        // ---- 排序白名单 ----
        USER_SORT.put("id", UserEntity::getId);
        USER_SORT.put("username", UserEntity::getUsername);
        USER_SORT.put("externalid", UserEntity::getExternalId);
        USER_SORT.put("displayname", UserEntity::getDisplayName);
        USER_SORT.put("nickname", UserEntity::getNickname);
        USER_SORT.put("name.formatted", UserEntity::getRealName);
        USER_SORT.put("title", UserEntity::getJobTitle);
        USER_SORT.put("usertype", UserEntity::getUserType);
        USER_SORT.put("locale", UserEntity::getLocale);
        USER_SORT.put("timezone", UserEntity::getTimezone);
        USER_SORT.put("profileurl", UserEntity::getAvatar);
        USER_SORT.put("gender", UserEntity::getGender);
        USER_SORT.put("employeenumber", UserEntity::getEmployeeNo);
        USER_SORT.put("active", UserEntity::getStatus);
        USER_SORT.put("emails.value", UserEntity::getEmail);
        USER_SORT.put("email", UserEntity::getEmail);
        USER_SORT.put("phonenumbers.value", UserEntity::getMobile);
        USER_SORT.put("hiredate", UserEntity::getHireDate);
        USER_SORT.put("meta.created", UserEntity::getCreatedAt);
        USER_SORT.put("meta.lastmodified", UserEntity::getUpdatedAt);

        GROUP_SORT.put("id", UserGroupEntity::getId);
        GROUP_SORT.put("displayname", UserGroupEntity::getName);
        GROUP_SORT.put("meta.created", UserGroupEntity::getCreatedAt);
        GROUP_SORT.put("meta.lastmodified", UserGroupEntity::getUpdatedAt);
    }

    /**
     * 多值属性元素字段的白名单：归一化小写名 → 存储时使用的规范 JSON 键名。
     *
     * <p>JSON 路径里的字段名<b>必须</b>取自本表，绝不能直接用过滤串里的原文，
     * 否则 {@code emails[foo' OR 1=1]} 这类输入就能被拼进 SQL。</p>
     */
    private static final Map<String, String> ELEMENT_FIELDS = Map.ofEntries(
            Map.entry("value", "value"),
            Map.entry("display", "display"),
            Map.entry("type", "type"),
            Map.entry("primary", "primary"),
            Map.entry("ref", "$ref"),
            Map.entry("$ref", "$ref"),
            Map.entry("formatted", "formatted"),
            Map.entry("streetaddress", "streetAddress"),
            Map.entry("locality", "locality"),
            Map.entry("region", "region"),
            Map.entry("postalcode", "postalCode"),
            Map.entry("country", "country"));

    /** 布尔型元素字段，JSON_TABLE 投影时要用 BOOLEAN 而不是 VARCHAR。 */
    private static final Set<String> BOOLEAN_ELEMENT_FIELDS = Set.of("primary");

    /** 返回规范化的元素字段名；不在白名单内返回 {@code null}。 */
    public static String elementField(String normalizedField) {
        return normalizedField == null ? null : ELEMENT_FIELDS.get(normalizedField);
    }

    /** 该元素字段在 JSON 中是否为布尔值。 */
    public static boolean isBooleanElementField(String canonicalField) {
        return canonicalField != null && BOOLEAN_ELEMENT_FIELDS.contains(canonicalField);
    }

    private ScimAttributeIndex() {
    }

    public static Target userTarget(String normalizedPath) {
        return USER_TARGETS.get(normalizedPath);
    }

    public static Target groupTarget(String normalizedPath) {
        return GROUP_TARGETS.get(normalizedPath);
    }

    public static SFunction<UserEntity, ?> userSort(String normalizedPath) {
        return USER_SORT.get(normalizedPath);
    }

    public static SFunction<UserGroupEntity, ?> groupSort(String normalizedPath) {
        return GROUP_SORT.get(normalizedPath);
    }

    /** 多值属性在 {@code extra.scim} 里的数组路径，用于 valuePath 过滤与 PATCH。 */
    public static String userArrayPath(String normalizedAttribute) {
        return switch (normalizedAttribute) {
            case "emails" -> SCIM_ROOT + ".emails";
            case "phonenumbers" -> SCIM_ROOT + ".phoneNumbers";
            case "ims" -> SCIM_ROOT + ".ims";
            case "photos" -> SCIM_ROOT + ".photos";
            case "addresses" -> SCIM_ROOT + ".addresses";
            case "roles" -> SCIM_ROOT + ".roles";
            case "entitlements" -> SCIM_ROOT + ".entitlements";
            case "x509certificates" -> SCIM_ROOT + ".x509Certificates";
            default -> null;
        };
    }

    /**
     * 多值但<b>不存 JSON</b> 的属性：以关系表为准（{@code orgIds} → {@code nxi_user_org}，
     * {@code groups} → {@code nxi_group_member}）。{@link #userArrayPath} 对它们返回 null，
     * {@link ScimQueryBuilder} 会走相关子查询。
     */
    public static final Set<String> USER_RELATIONAL = Set.of("orgids", "groups");

    public static boolean isUserRelational(String normalizedAttribute) {
        return normalizedAttribute != null && USER_RELATIONAL.contains(normalizedAttribute);
    }

    public static boolean isUserMultiValued(String normalizedAttribute) {
        return USER_MULTI_VALUED.contains(normalizedAttribute);
    }

    public static boolean isGroupMultiValued(String normalizedAttribute) {
        return GROUP_MULTI_VALUED.contains(normalizedAttribute);
    }

    public static boolean isUserComplex(String normalizedAttribute) {
        return USER_COMPLEX.contains(normalizedAttribute);
    }

    /**
     * 只读 / 不可变属性：写请求里出现且与现值不同即拒绝（400 mutability）。
     *
     * <ul>
     *   <li>{@code id} / {@code meta} —— RFC 7643 规定为 readOnly。</li>
     *   <li>{@code groups} —— RFC 7643 规定为 readOnly，成员关系只能从 Group 资源侧改。</li>
     *   <li>{@code userName} —— 身份写入端口（{@code UserWritePort} / {@code UserService}）
     *       没有改名路径，改名会退化成「新建另一个用户」，因此声明为 immutable，
     *       并在 {@code /scim/v2/Schemas} 里如实标注。</li>
     * </ul>
     */
    public static boolean isUserReadOnly(String normalizedPath) {
        return switch (normalizedPath) {
            case "id", "meta", "groups", "username" -> true;
            default -> false;
        };
    }

    public static boolean isGroupReadOnly(String normalizedPath) {
        return "id".equals(normalizedPath) || "meta".equals(normalizedPath);
    }

    public static Set<String> userFilterablePaths() {
        return USER_TARGETS.keySet();
    }
}
