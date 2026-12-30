package com.nexusiam.sync.connector;

import com.nexusiam.common.util.CodecUtils;

import java.time.Instant;
import java.time.LocalDate;
import java.time.OffsetDateTime;
import java.time.ZoneOffset;
import java.time.format.DateTimeParseException;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;

/**
 * SCIM 2.0 响应解析器（RFC 7643 / RFC 7644）。
 *
 * <p>不依赖 Spring，便于在无容器环境下直接单测。负责三件事：</p>
 * <ol>
 *   <li>把 ListResponse（{@code totalResults}/{@code itemsPerPage}/{@code startIndex}/{@code Resources[]}）
 *       解析成分页结构，兼容部分早期实现的大写 {@code Resources}；</li>
 *   <li>把 User 资源映射成归一化的 {@link SourceUser}（{@code userName}/{@code name.formatted}/
 *       {@code emails[type=work]}/{@code phoneNumbers[type=work]}/{@code active}/{@code groups}）；</li>
 *   <li>把 Group 资源映射成 {@link SourceOrg}，并从 {@code meta.lastModified} 提取增量水位。</li>
 * </ol>
 */
public final class ScimResponseParser {

    public static final String SCHEMA_LIST_RESPONSE = "urn:ietf:params:scim:api:messages:2.0:ListResponse";
    public static final String SCHEMA_ERROR = "urn:ietf:params:scim:api:messages:2.0:Error";
    public static final String SCHEMA_USER = "urn:ietf:params:scim:schemas:core:2.0:User";
    public static final String SCHEMA_GROUP = "urn:ietf:params:scim:schemas:core:2.0:Group";
    public static final String SCHEMA_ENTERPRISE_USER =
            "urn:ietf:params:scim:schemas:extension:enterprise:2.0:User";

    private ScimResponseParser() {
    }

    /**
     * 解析选项。
     *
     * @param idAttribute   作为 externalId 的字段，{@code externalId}（默认，跨系统更稳定）或 {@code id}
     * @param emailType     优先选用的邮箱 type
     * @param phoneType     优先选用的电话 type
     * @param groupsAsOrgs  {@code groups} 是否当作组织（部门）而非用户组
     */
    public record Options(String idAttribute, String emailType, String phoneType, boolean groupsAsOrgs) {

        public static Options defaults() {
            return new Options("externalId", "work", "mobile", true);
        }

        /** 只认 SCIM 内部 id 的服务器（部分实现不回填 externalId）。 */
        public static Options byInternalId() {
            return new Options("id", "work", "mobile", true);
        }
    }

    /** 一页 ListResponse。 */
    public record Page(List<Map<String, Object>> resources, int totalResults, int itemsPerPage, int startIndex) {

        public Page {
            resources = resources == null ? new ArrayList<>() : resources;
        }

        public boolean isEmpty() {
            return resources.isEmpty();
        }

        public int size() {
            return resources.size();
        }

        /** SCIM 的 startIndex 是 1-based，下一页起点 = 当前起点 + 本页条数。 */
        public int nextStartIndex() {
            return startIndex + resources.size();
        }

        /**
         * 是否还有下一页。
         *
         * @param requested 本次请求的 {@code count}；服务器不回 {@code totalResults} 时，
         *                  退化为「本页拿满了就继续翻」
         */
        public boolean hasMore(int requested) {
            if (resources.isEmpty()) {
                return false;
            }
            if (totalResults > 0) {
                return nextStartIndex() <= totalResults;
            }
            return requested > 0 && resources.size() >= requested;
        }
    }

    // ============================== ListResponse ==============================

    public static Page parsePage(Map<String, Object> body) {
        Map<String, Object> safe = body == null ? new LinkedHashMap<>() : body;
        List<Map<String, Object>> items = resources(safe);
        int total = intOf(pick(safe, "totalResults", "TotalResults"), 0);
        int perPage = intOf(pick(safe, "itemsPerPage", "ItemsPerPage"), 0);
        int start = intOf(pick(safe, "startIndex", "StartIndex"), 1);
        return new Page(items, total, perPage, Math.max(start, 1));
    }

    /** 取出资源数组；兼容大写 {@code Resources} 与单资源响应。 */
    public static List<Map<String, Object>> resources(Map<String, Object> body) {
        List<Map<String, Object>> result = asMapList(body == null ? null : pick(body, "Resources", "resources"));
        if (!result.isEmpty()) {
            return result;
        }
        if (body != null && (isUserResource(body) || isGroupResource(body))) {
            result.add(body);
        }
        return result;
    }

    public static boolean isUserResource(Map<String, Object> resource) {
        if (resource == null) {
            return false;
        }
        if (hasSchema(resource, SCHEMA_USER)) {
            return true;
        }
        return !hasSchema(resource, SCHEMA_LIST_RESPONSE)
                && !hasSchema(resource, SCHEMA_ERROR)
                && (str(resource.get("userName")) != null || str(resource.get("name")) != null);
    }

    public static boolean isGroupResource(Map<String, Object> resource) {
        if (resource == null) {
            return false;
        }
        if (hasSchema(resource, SCHEMA_GROUP)) {
            return true;
        }
        return !hasSchema(resource, SCHEMA_LIST_RESPONSE)
                && !hasSchema(resource, SCHEMA_ERROR)
                && resource.get("members") != null
                && str(resource.get("displayName")) != null;
    }

    private static boolean hasSchema(Map<String, Object> resource, String schema) {
        for (String value : asStringList(resource.get("schemas"))) {
            if (schema.equalsIgnoreCase(value)) {
                return true;
            }
        }
        return false;
    }

    /** SCIM 错误体：{@code {schemas:[...Error], status:"404", scimType:"...", detail:"..."}}。 */
    public static String errorMessage(Map<String, Object> body) {
        Map<String, Object> safe = body == null ? new LinkedHashMap<>() : body;
        String detail = str(safe.get("detail"));
        String scimType = str(safe.get("scimType"));
        String status = str(safe.get("status"));
        StringBuilder text = new StringBuilder();
        if (status != null) {
            text.append(status).append(' ');
        }
        if (scimType != null) {
            text.append(scimType).append(": ");
        }
        if (detail != null) {
            text.append(detail);
        }
        String message = text.toString().trim();
        return message.isEmpty() ? null : message;
    }

    // ============================== 资源映射 ==============================

    public static SourceUser toUser(Map<String, Object> resource, Options options) {
        Options opts = options == null ? Options.defaults() : options;
        Map<String, Object> safe = resource == null ? new LinkedHashMap<>() : resource;
        Map<String, Object> name = asMap(safe.get("name"));
        Map<String, Object> enterprise = asMap(safe.get(SCHEMA_ENTERPRISE_USER));

        String formatted = str(name.get("formatted"));
        String joined = joinName(name);
        String displayName = firstNonBlank(str(safe.get("displayName")), formatted, joined);
        String realName = firstNonBlank(formatted, joined, displayName);

        List<String> groupIds = groupIds(safe, opts);
        boolean active = boolOf(safe.get("active"), true);

        return SourceUser.builder()
                .externalId(identifier(safe, opts))
                .username(str(safe.get("userName")))
                .displayName(displayName)
                .email(multiValue(safe.get("emails"), opts.emailType(), "work", "home", "other"))
                .mobile(multiValue(safe.get("phoneNumbers"), opts.phoneType(), "mobile", "work", "home"))
                .status(active ? "ACTIVE" : "SUSPENDED")
                .nickname(str(safe.get("nickName")))
                .realName(realName)
                .employeeNo(firstNonBlank(str(safe.get("employeeNumber")), str(enterprise.get("employeeNumber"))))
                .jobTitle(firstNonBlank(str(safe.get("title")), str(enterprise.get("title"))))
                .avatar(multiValue(safe.get("photos"), "photo", "thumbnail"))
                .hireDate(firstNonBlank(str(enterprise.get("hireDate")), str(safe.get("hireDate"))))
                .orgExternalIds(opts.groupsAsOrgs() ? groupIds : new ArrayList<>())
                .groupExternalIds(opts.groupsAsOrgs() ? new ArrayList<>() : groupIds)
                .rawAttributes(safe)
                .lastModified(lastModified(safe))
                .build();
    }

    /** SCIM Group 没有层级概念，parentExternalId 交由连接器按 rootGroup 配置补齐。 */
    public static SourceOrg toOrg(Map<String, Object> group, Options options, String parentExternalId) {
        Options opts = options == null ? Options.defaults() : options;
        Map<String, Object> safe = group == null ? new LinkedHashMap<>() : group;
        String externalId = identifier(safe, opts);
        String name = firstNonBlank(str(safe.get("displayName")), str(safe.get("nickName")), externalId);
        return SourceOrg.builder()
                .externalId(externalId)
                .parentExternalId(parentExternalId)
                .code(orgCode(externalId, name))
                .name(name)
                .type("TEAM")
                .rawAttributes(safe)
                .build();
    }

    /**
     * 取资源的稳定标识。优先 {@code options.idAttribute()}，缺失时回退到另一个字段；
     * 两者都空返回 {@code null}，调用方应跳过该条并记一条 FAIL 明细。
     */
    public static String identifier(Map<String, Object> resource, Options options) {
        Options opts = options == null ? Options.defaults() : options;
        Map<String, Object> safe = resource == null ? new LinkedHashMap<>() : resource;
        String preferred = "id".equalsIgnoreCase(opts.idAttribute())
                ? str(safe.get("id"))
                : str(safe.get("externalId"));
        String fallback = "id".equalsIgnoreCase(opts.idAttribute())
                ? str(safe.get("externalId"))
                : str(safe.get("id"));
        String value = firstNonBlank(preferred, fallback);
        if (value == null) {
            return null;
        }
        return value.length() <= 128 ? value : CodecUtils.sha256Hex(value).substring(0, 32);
    }

    /** groups[].value（缺失时从 $ref 末段还原）。 */
    public static List<String> groupIds(Map<String, Object> resource, Options options) {
        Options opts = options == null ? Options.defaults() : options;
        List<String> result = new ArrayList<>();
        for (Map<String, Object> item : asMapList(resource == null ? null : resource.get("groups"))) {
            String value = firstNonBlank(str(item.get("value")), lastPathSegment(str(item.get("$ref"))));
            if (value == null) {
                continue;
            }
            String normalized = identifier(Map.of("externalId", value), opts);
            if (normalized != null && !result.contains(normalized)) {
                result.add(normalized);
            }
        }
        return result;
    }

    /** {@code nxi_org.code} 每租户唯一且限长 64，这里用「可读前缀 + 12 位摘要」保证稳定唯一。 */
    public static String orgCode(String externalId, String name) {
        String digest = CodecUtils.sha256Hex(externalId == null ? "" : externalId.toLowerCase(Locale.ROOT));
        String slug = slug(name);
        String prefix = slug.length() > 40 ? slug.substring(0, 40) : slug;
        String code = prefix.isEmpty() ? "scim_" + digest.substring(0, 12) : prefix + "_" + digest.substring(0, 12);
        return code.length() > 64 ? code.substring(0, 64) : code;
    }

    // ============================== 水位 ==============================

    public static Instant lastModified(Map<String, Object> resource) {
        if (resource == null) {
            return null;
        }
        Object meta = resource.get("meta");
        Object value = meta instanceof Map<?, ?> ? asMap(meta).get("lastModified") : null;
        if (value == null) {
            value = resource.get("lastModified");
        }
        return parseInstant(str(value));
    }

    /** 解析 SCIM 时间戳：RFC 3339 / ISO-8601 带偏移 / 无时区（按 UTC）/ epoch 毫秒 / 纯日期。 */
    public static Instant parseInstant(String text) {
        if (text == null) {
            return null;
        }
        String value = text.trim();
        if (value.isEmpty()) {
            return null;
        }
        try {
            return Instant.parse(value);
        } catch (DateTimeParseException ignored) {
            // 继续尝试其它格式
        }
        try {
            return OffsetDateTime.parse(value).toInstant();
        } catch (DateTimeParseException ignored) {
            // 继续尝试其它格式
        }
        try {
            return Instant.ofEpochMilli(Long.parseLong(value));
        } catch (NumberFormatException ignored) {
            // 继续尝试其它格式
        }
        String normalized = value.replace(' ', 'T');
        if (!normalized.endsWith("Z") && !hasZoneOffset(normalized)) {
            normalized = normalized + "Z";
        }
        try {
            return Instant.parse(normalized);
        } catch (DateTimeParseException ignored) {
            // 最后再按纯日期处理
        }
        try {
            return LocalDate.parse(value).atStartOfDay(ZoneOffset.UTC).toInstant();
        } catch (DateTimeParseException ignored) {
            return null;
        }
    }

    /** 把水位格式化成 SCIM filter 可用的 RFC 3339 字符串。 */
    public static String formatFilterValue(Instant instant) {
        if (instant == null) {
            return null;
        }
        String text = instant.toString();
        return text.endsWith("Z") ? text : text + "Z";
    }

    private static boolean hasZoneOffset(String value) {
        int index = Math.max(value.lastIndexOf('+'), value.lastIndexOf('-'));
        return index > 9;
    }

    // ============================== 多值属性 ==============================

    /**
     * 从 SCIM 多值属性里挑一个值：先按 preferredTypes 顺序匹配 {@code type}，
     * 再挑 {@code primary=true}，最后取第一个非空值。
     */
    public static String multiValue(Object multiValued, String... preferredTypes) {
        List<Map<String, Object>> items = asMapList(multiValued);
        if (items.isEmpty()) {
            return null;
        }
        if (preferredTypes != null) {
            for (String type : preferredTypes) {
                if (type == null || type.isBlank()) {
                    continue;
                }
                for (Map<String, Object> item : items) {
                    if (type.equalsIgnoreCase(str(item.get("type")))) {
                        String value = str(item.get("value"));
                        if (value != null) {
                            return value;
                        }
                    }
                }
            }
        }
        for (Map<String, Object> item : items) {
            if (boolOf(item.get("primary"), false)) {
                String value = str(item.get("value"));
                if (value != null) {
                    return value;
                }
            }
        }
        for (Map<String, Object> item : items) {
            String value = str(item.get("value"));
            if (value != null) {
                return value;
            }
        }
        return null;
    }

    // ============================== 通用取值 ==============================

    private static String joinName(Map<String, Object> name) {
        String given = str(name.get("givenName"));
        String family = str(name.get("familyName"));
        if (given != null && family != null) {
            return given + " " + family;
        }
        return firstNonBlank(given, family);
    }

    private static String lastPathSegment(String ref) {
        if (ref == null || ref.isBlank()) {
            return null;
        }
        String value = ref.trim();
        int query = value.indexOf('?');
        if (query >= 0) {
            value = value.substring(0, query);
        }
        int slash = value.lastIndexOf('/');
        String tail = slash >= 0 && slash < value.length() - 1 ? value.substring(slash + 1) : value;
        return tail.isBlank() ? null : tail.trim();
    }

    private static String slug(String value) {
        if (value == null) {
            return "";
        }
        StringBuilder builder = new StringBuilder();
        for (char c : value.trim().toLowerCase(Locale.ROOT).toCharArray()) {
            if (Character.isLetterOrDigit(c)) {
                builder.append(c);
            } else if (builder.length() > 0 && builder.charAt(builder.length() - 1) != '_') {
                builder.append('_');
            }
        }
        String slug = builder.toString();
        while (slug.endsWith("_")) {
            slug = slug.substring(0, slug.length() - 1);
        }
        return slug;
    }

    private static Object pick(Map<String, Object> body, String... keys) {
        for (String key : keys) {
            Object value = body.get(key);
            if (value != null) {
                return value;
            }
        }
        return null;
    }

    public static String firstNonBlank(String... values) {
        if (values == null) {
            return null;
        }
        for (String value : values) {
            if (value != null && !value.isBlank()) {
                return value;
            }
        }
        return null;
    }

    public static String str(Object value) {
        if (value == null) {
            return null;
        }
        if (value instanceof Map<?, ?> || value instanceof List<?>) {
            return null;
        }
        String text = String.valueOf(value).trim();
        return text.isEmpty() ? null : text;
    }

    public static List<String> asStringList(Object value) {
        List<String> result = new ArrayList<>();
        if (value instanceof List<?> list) {
            for (Object item : list) {
                String text = str(item);
                if (text != null) {
                    result.add(text);
                }
            }
            return result;
        }
        String text = str(value);
        if (text != null) {
            result.add(text);
        }
        return result;
    }

    @SuppressWarnings("unchecked")
    public static Map<String, Object> asMap(Object value) {
        if (value instanceof Map<?, ?> map) {
            return (Map<String, Object>) map;
        }
        return new LinkedHashMap<>();
    }

    public static List<Map<String, Object>> asMapList(Object value) {
        List<Map<String, Object>> result = new ArrayList<>();
        if (value instanceof List<?> list) {
            for (Object item : list) {
                if (item instanceof Map<?, ?>) {
                    result.add(asMap(item));
                }
            }
            return result;
        }
        if (value instanceof Map<?, ?>) {
            result.add(asMap(value));
        }
        return result;
    }

    public static int intOf(Object value, int defaultValue) {
        if (value instanceof Number number) {
            return number.intValue();
        }
        String text = str(value);
        if (text == null) {
            return defaultValue;
        }
        try {
            return Integer.parseInt(text);
        } catch (NumberFormatException e) {
            try {
                return (int) Double.parseDouble(text);
            } catch (NumberFormatException ignored) {
                return defaultValue;
            }
        }
    }

    public static boolean boolOf(Object value, boolean defaultValue) {
        if (value instanceof Boolean flag) {
            return flag;
        }
        String text = str(value);
        if (text == null) {
            return defaultValue;
        }
        return "true".equalsIgnoreCase(text) || "1".equals(text);
    }
}
