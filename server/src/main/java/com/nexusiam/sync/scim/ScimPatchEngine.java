package com.nexusiam.sync.scim;

import com.nexusiam.common.util.JsonUtils;
import com.nexusiam.sync.scim.ScimFilterParser.ScimPath;

import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;

/**
 * SCIM PATCH 引擎（RFC 7644 §3.5.2）。
 *
 * <p>报文形状：{@code {"schemas":["urn:ietf:params:scim:api:messages:2.0:PatchOp"],
 * "Operations":[{"op":"add|remove|replace","path":"emails[type eq \"work\"].value","value":...}]}}。</p>
 *
 * <p>做法是「先在内存报文上打补丁，再由渲染器把结果写回存储」，而不是把每个 op 翻译成一次 SQL：
 * 这样值路径、复杂属性合并、多值追加/删除的语义只需要实现一次，且与 GET 返回的报文严格自洽。</p>
 *
 * <p>{@link Result#removed()} 记录被显式删除的归一化路径。MyBatis-Plus 全局配置为
 * {@code update-strategy: not_null}，null 值不会写库，因此渲染器需要靠这个集合下发
 * {@link ScimConstants#CLEAR} 哨兵，才能真正把列清空。</p>
 */
public final class ScimPatchEngine {

    /**
     * @param resource 打完补丁的资源报文（深拷贝，入参未被修改）
     * @param removed  被 remove 操作显式删除的归一化路径
     */
    public record Result(Map<String, Object> resource, Set<String> removed) {
    }

    /** 归一化属性名 → 报文里的规范键名。同时充当白名单：不在表里的路径一律 400 invalidPath。 */
    private static final Map<String, String> CANONICAL = Map.ofEntries(
            Map.entry("schemas", "schemas"),
            Map.entry("id", "id"),
            Map.entry("meta", "meta"),
            Map.entry("externalid", "externalId"),
            Map.entry("username", "userName"),
            Map.entry("name", "name"),
            Map.entry("displayname", "displayName"),
            Map.entry("nickname", "nickname"),
            Map.entry("profileurl", "profileUrl"),
            Map.entry("title", "title"),
            Map.entry("usertype", "userType"),
            Map.entry("preferredlanguage", "preferredLanguage"),
            Map.entry("locale", "locale"),
            Map.entry("timezone", "timezone"),
            Map.entry("active", "active"),
            Map.entry("password", "password"),
            Map.entry("emails", "emails"),
            Map.entry("phonenumbers", "phoneNumbers"),
            Map.entry("ims", "ims"),
            Map.entry("photos", "photos"),
            Map.entry("addresses", "addresses"),
            Map.entry("groups", "groups"),
            Map.entry("entitlements", "entitlements"),
            Map.entry("roles", "roles"),
            Map.entry("x509certificates", "x509Certificates"),
            Map.entry("employeenumber", "employeeNumber"),
            Map.entry("costcenter", "costCenter"),
            Map.entry("organization", "organization"),
            Map.entry("division", "division"),
            Map.entry("department", "department"),
            Map.entry("manager", "manager"),
            Map.entry("orgids", "orgIds"),
            Map.entry("hiredate", "hireDate"),
            Map.entry("remark", "remark"),
            Map.entry("members", "members"));

    /** {@link ScimAttributeIndex#elementField} 未覆盖的子属性规范键名。 */
    private static final Map<String, String> SUB_CANONICAL = Map.ofEntries(
            Map.entry("familyname", "familyName"),
            Map.entry("givenname", "givenName"),
            Map.entry("middlename", "middleName"),
            Map.entry("honorificprefix", "honorificPrefix"),
            Map.entry("honorificsuffix", "honorificSuffix"),
            Map.entry("created", "created"),
            Map.entry("lastmodified", "lastModified"),
            Map.entry("location", "location"),
            Map.entry("resourcetype", "resourceType"));

    /** 无论 User 还是 Group 都不可写的属性。 */
    private static final Set<String> ALWAYS_IMMUTABLE = Set.of("schemas", "id", "meta");

    /** 只有 User 资源不可写的属性（{@code groups} 是 readOnly，{@code userName} 是 immutable）。 */
    private static final Set<String> USER_IMMUTABLE = Set.of("groups", "username");

    private ScimPatchEngine() {
    }

    // ============================== 入口 ==============================

    /** 对 User 报文打补丁。{@code operations} 是请求体里 {@code Operations} 的原始列表。 */
    public static Result applyUser(Map<String, Object> resource, List<Object> operations) {
        return apply(resource, operations, true);
    }

    /** 对 Group 报文打补丁。 */
    public static Result applyGroup(Map<String, Object> resource, List<Object> operations) {
        return apply(resource, operations, false);
    }

    private static Result apply(Map<String, Object> resource, List<Object> operations, boolean user) {
        if (operations == null || operations.isEmpty()) {
            throw ScimException.badRequest("A PatchOp request must carry at least one operation");
        }
        if (operations.size() > ScimConstants.MAX_PATCH_OPERATIONS) {
            throw ScimException.tooMany("Too many PATCH operations, the limit is "
                    + ScimConstants.MAX_PATCH_OPERATIONS);
        }
        Map<String, Object> working = deepCopy(resource);
        Set<String> removed = new LinkedHashSet<>();
        for (Object raw : operations) {
            Map<String, Object> operation = ScimGuard.asMap(raw);
            if (operation == null) {
                throw ScimException.invalidSyntax("Each PATCH operation must be a JSON object");
            }
            applyOperation(working, operation, removed, user);
        }
        return new Result(working, removed);
    }

    private static Map<String, Object> deepCopy(Map<String, Object> resource) {
        if (resource == null) {
            return new LinkedHashMap<>();
        }
        Map<String, Object> copy = JsonUtils.toMap(JsonUtils.toJson(resource));
        return copy == null ? new LinkedHashMap<>() : copy;
    }

    // ============================== 单个操作 ==============================

    private static void applyOperation(Map<String, Object> resource, Map<String, Object> operation,
                                       Set<String> removed, boolean user) {
        String op = ScimGuard.asString(member(operation, "op"));
        if (op == null) {
            throw ScimException.invalidSyntax("A PATCH operation must carry an 'op' member");
        }
        String normalizedOp = op.toLowerCase(Locale.ROOT);
        if (!ScimConstants.OP_ADD.equals(normalizedOp)
                && !ScimConstants.OP_REMOVE.equals(normalizedOp)
                && !ScimConstants.OP_REPLACE.equals(normalizedOp)) {
            throw ScimException.invalidSyntax("Unsupported PATCH op '" + op + "', expected add, remove or replace");
        }
        Object value = member(operation, "value");
        ScimPath path = ScimFilterParser.parsePath(ScimGuard.asString(member(operation, "path")));
        if (path == null) {
            if (ScimConstants.OP_REMOVE.equals(normalizedOp)) {
                throw ScimException.noTarget("A 'path' is required for a remove operation");
            }
            Map<String, Object> values = ScimGuard.asMap(value);
            if (values == null) {
                throw ScimException.invalidValue(
                        "When 'path' is omitted, 'value' must be a JSON object of attribute/value pairs");
            }
            values.forEach((key, item) -> applyAttribute(resource, canonicalAttribute(key), item,
                    normalizedOp, removed, user));
            return;
        }
        String attribute = canonicalAttribute(path.attribute());
        requireMutable(attribute, user);
        if (path.hasValuePath()) {
            valuePathOperation(resource, attribute, path, value, normalizedOp, removed, user);
            return;
        }
        if (path.subAttribute() != null) {
            subAttributeOperation(resource, attribute, canonicalSub(path.subAttribute(), path.fullPath()),
                    value, normalizedOp, removed);
            return;
        }
        applyAttribute(resource, attribute, value, normalizedOp, removed, user);
    }

    /** 顶层属性（无子属性、无值路径）。 */
    private static void applyAttribute(Map<String, Object> resource, String attribute, Object value,
                                       String op, Set<String> removed, boolean user) {
        requireMutable(attribute, user);
        String normalized = attribute.toLowerCase(Locale.ROOT);
        boolean multiValued = isMultiValued(normalized, user);
        if (ScimConstants.OP_REMOVE.equals(op)) {
            String key = existingKey(resource, attribute);
            if (key == null) {
                throw ScimException.noTarget("The attribute '" + attribute + "' is not present on the resource");
            }
            resource.remove(key);
            removed.add(normalized);
            return;
        }
        if (ScimConstants.OP_ADD.equals(op) && multiValued) {
            appendAll(resource, attribute, value);
        } else if (ScimConstants.OP_ADD.equals(op) && ScimAttributeIndex.isUserComplex(normalized)) {
            mergeComplex(resource, attribute, value);
        } else {
            resource.put(pickKey(resource, attribute), value);
        }
        removed.remove(normalized);
    }

    /** 复杂属性的子属性，例如 {@code name.familyName}。 */
    private static void subAttributeOperation(Map<String, Object> resource, String attribute, String subAttribute,
                                              Object value, String op, Set<String> removed) {
        String normalized = attribute.toLowerCase(Locale.ROOT) + "." + subAttribute.toLowerCase(Locale.ROOT);
        String key = existingKey(resource, attribute);
        Map<String, Object> container = key == null ? null : ScimGuard.asMap(resource.get(key));
        if (ScimConstants.OP_REMOVE.equals(op)) {
            if (container == null || keyOf(container, subAttribute) == null) {
                throw ScimException.noTarget("The attribute '" + attribute + "." + subAttribute
                        + "' is not present on the resource");
            }
            container.remove(keyOf(container, subAttribute));
            removed.add(normalized);
            return;
        }
        if (container == null) {
            container = new LinkedHashMap<>();
            resource.put(attribute, container);
        }
        container.put(pickKey(container, subAttribute), value);
        removed.remove(normalized);
    }

    /** 值路径操作，例如 {@code emails[type eq "work"].value}。 */
    private static void valuePathOperation(Map<String, Object> resource, String attribute, ScimPath path,
                                           Object value, String op, Set<String> removed, boolean user) {
        String normalized = attribute.toLowerCase(Locale.ROOT);
        if (!isMultiValued(normalized, user)) {
            throw ScimException.invalidPath("A valuePath filter is only valid on a multi-valued attribute, got: "
                    + path.fullPath());
        }
        String key = existingKey(resource, attribute);
        String storageKey = key == null ? attribute : key;
        List<Object> elements = key == null ? null : ScimGuard.asList(resource.get(key));
        if (elements == null) {
            elements = new ArrayList<>();
            resource.put(storageKey, elements);
        }
        String subAttribute = path.subAttribute() == null ? null
                : canonicalSub(path.subAttribute(), path.fullPath());
        List<Integer> hits = ScimMemoryMatcher.matchingElements(resource, normalized, path.valueFilter(),
                subAttribute);
        if (ScimConstants.OP_REMOVE.equals(op)) {
            if (hits.isEmpty()) {
                throw noTarget(path, attribute);
            }
            if (subAttribute == null) {
                for (int i = hits.size() - 1; i >= 0; i--) {
                    elements.remove(hits.get(i).intValue());
                }
                if (elements.isEmpty()) {
                    removed.add(normalized);
                }
                return;
            }
            for (Integer index : hits) {
                Map<String, Object> element = ScimGuard.asMap(elements.get(index));
                if (element != null) {
                    String fieldKey = keyOf(element, subAttribute);
                    if (fieldKey != null) {
                        element.remove(fieldKey);
                    }
                }
                removed.add(normalized + "." + subAttribute.toLowerCase(Locale.ROOT));
            }
            return;
        }
        if (ScimConstants.OP_ADD.equals(op) && hits.isEmpty()) {
            appendMatching(elements, attribute, path.valueFilter(), subAttribute, value);
            removed.remove(normalized);
            return;
        }
        if (hits.isEmpty()) {
            throw noTarget(path, attribute);
        }
        for (Integer index : hits) {
            writeIntoElement(elements, index, subAttribute, value, op);
        }
        removed.remove(normalized);
    }

    private static ScimException noTarget(ScimPath path, String attribute) {
        return ScimException.noTarget("No '" + attribute + "' element matches the valuePath filter: "
                + path.fullPath());
    }

    /** 把值写进已命中的元素：有子属性写子属性，没有则整体合并 / 替换。 */
    private static void writeIntoElement(List<Object> elements, int index, String subAttribute,
                                         Object value, String op) {
        Map<String, Object> element = ScimGuard.asMap(elements.get(index));
        if (element == null) {
            element = new LinkedHashMap<>();
            elements.set(index, element);
        }
        if (subAttribute != null) {
            if (ScimConstants.OP_ADD.equals(op)) {
                List<Object> existing = ScimGuard.asList(element.get(pickKey(element, subAttribute)));
                if (existing != null) {
                    appendValue(existing, value);
                    return;
                }
            }
            element.put(pickKey(element, subAttribute), value);
            return;
        }
        Map<String, Object> incoming = ScimGuard.asMap(value);
        if (incoming == null) {
            throw ScimException.invalidValue("A valuePath without a sub-attribute requires an object 'value'");
        }
        if (ScimConstants.OP_ADD.equals(op)) {
            Map<String, Object> target = element;
            incoming.forEach((k, v) -> target.put(pickKey(target, k), v));
        } else {
            element.clear();
            element.putAll(incoming);
        }
    }

    /** 值路径没有命中任何元素时的 add：按选择器里的等值条件造一个新元素。 */
    private static void appendMatching(List<Object> elements, String attribute, ScimFilter selector,
                                       String subAttribute, Object value) {
        List<Object> values = ScimGuard.asList(value);
        List<Object> incoming = values != null ? values : List.of(value);
        for (Object item : incoming) {
            Map<String, Object> element = new LinkedHashMap<>();
            seedFromSelector(element, selector, attribute);
            if (subAttribute != null) {
                element.put(subAttribute, item);
            } else {
                Map<String, Object> map = ScimGuard.asMap(item);
                if (map == null) {
                    throw ScimException.invalidValue("Adding a new '" + attribute
                            + "' element requires an object 'value'");
                }
                element.putAll(map);
            }
            elements.add(element);
        }
    }

    /** 从选择器里抽取等值条件作为新元素的初始字段；含非等值条件时无法推断，直接拒绝。 */
    private static void seedFromSelector(Map<String, Object> element, ScimFilter selector, String attribute) {
        if (selector == null) {
            return;
        }
        switch (selector) {
            case ScimFilter.And and -> and.terms().forEach(term -> seedFromSelector(element, term, attribute));
            case ScimFilter.Compare compare -> {
                if (!"eq".equals(compare.op())) {
                    throw ScimException.invalidValue("Cannot create a new element from a valuePath selector using '"
                            + compare.op() + "'; only equality selectors are supported");
                }
                element.put(selectorField(compare.attrPath(), attribute), compare.value());
            }
            default -> throw ScimException.invalidValue(
                    "Cannot create a new element from the valuePath selector: " + selector.path());
        }
    }

    /** 选择器里的字段名可能带属性名前缀（{@code emails[emails.type eq "work"]}），先剥掉再规范化。 */
    private static String selectorField(String rawField, String attribute) {
        String field = rawField == null ? null : rawField.toLowerCase(Locale.ROOT);
        String prefix = attribute.toLowerCase(Locale.ROOT) + ".";
        if (field != null && field.startsWith(prefix)) {
            field = field.substring(prefix.length());
        }
        return canonicalSub(field, attribute + "[" + rawField + "]");
    }

    // ============================== 多值追加 ==============================

    private static void appendAll(Map<String, Object> resource, String attribute, Object value) {
        String key = existingKey(resource, attribute);
        String storageKey = key == null ? attribute : key;
        List<Object> elements = key == null ? null : ScimGuard.asList(resource.get(key));
        if (elements == null) {
            elements = new ArrayList<>();
        } else {
            elements = new ArrayList<>(elements);
        }
        appendValue(elements, value);
        resource.put(storageKey, elements);
    }

    private static void appendValue(List<Object> elements, Object value) {
        List<Object> incoming = ScimGuard.asList(value);
        if (incoming != null) {
            elements.addAll(incoming);
            return;
        }
        if (value != null) {
            elements.add(value);
        }
    }

    private static void mergeComplex(Map<String, Object> resource, String attribute, Object value) {
        Map<String, Object> incoming = ScimGuard.asMap(value);
        if (incoming == null) {
            resource.put(pickKey(resource, attribute), value);
            return;
        }
        String key = existingKey(resource, attribute);
        Map<String, Object> container = key == null ? null : ScimGuard.asMap(resource.get(key));
        if (container == null) {
            resource.put(key == null ? attribute : key, new LinkedHashMap<>(incoming));
            return;
        }
        incoming.forEach((k, v) -> container.put(pickKey(container, k), v));
    }

    private static boolean isMultiValued(String normalizedAttribute, boolean user) {
        return user
                ? ScimAttributeIndex.isUserMultiValued(normalizedAttribute)
                : ScimAttributeIndex.isGroupMultiValued(normalizedAttribute);
    }

    // ============================== 键名与可变性 ==============================

    private static void requireMutable(String attribute, boolean user) {
        String normalized = attribute.toLowerCase(Locale.ROOT);
        if (ALWAYS_IMMUTABLE.contains(normalized)) {
            throw ScimException.mutability("'" + attribute + "' is readOnly and cannot be modified");
        }
        if (user && USER_IMMUTABLE.contains(normalized)) {
            throw ScimException.mutability(
                    "'groups' is readOnly and 'userName' is immutable on this service provider");
        }
    }

    /** 归一化属性名 → 规范键名；不在白名单里就是 400 invalidPath。 */
    private static String canonicalAttribute(String rawAttribute) {
        String normalized = ScimFilterParser.normalizeAttribute(rawAttribute);
        String canonical = normalized == null ? null : CANONICAL.get(normalized);
        if (canonical == null) {
            throw ScimException.invalidPath("Unsupported PATCH path attribute: " + rawAttribute);
        }
        return canonical;
    }

    /** 子属性名 → 规范键名。 */
    private static String canonicalSub(String rawSub, String fullPath) {
        String normalized = rawSub == null ? null : rawSub.toLowerCase(Locale.ROOT);
        String canonical = normalized == null ? null : ScimAttributeIndex.elementField(normalized);
        if (canonical == null && normalized != null) {
            canonical = SUB_CANONICAL.get(normalized);
        }
        if (canonical == null) {
            throw ScimException.invalidPath("Unsupported PATCH sub-attribute in path: " + fullPath);
        }
        return canonical;
    }

    /** 报文里已存在的等价键（大小写不敏感），没有则返回 null。 */
    private static String existingKey(Map<String, Object> source, String key) {
        if (source.containsKey(key)) {
            return key;
        }
        return keyOf(source, key);
    }

    private static String keyOf(Map<String, Object> source, String key) {
        for (String candidate : source.keySet()) {
            if (candidate != null && candidate.equalsIgnoreCase(key)) {
                return candidate;
            }
        }
        return null;
    }

    /** 写入时优先复用报文里已有的键名，保持 GET/PATCH 的键大小写一致。 */
    private static String pickKey(Map<String, Object> source, String key) {
        String existing = existingKey(source, key);
        return existing == null ? key : existing;
    }

    /** PATCH 操作对象里的成员，键名大小写不敏感。 */
    private static Object member(Map<String, Object> source, String name) {
        if (source.containsKey(name)) {
            return source.get(name);
        }
        String key = keyOf(source, name);
        return key == null ? null : source.get(key);
    }
}
