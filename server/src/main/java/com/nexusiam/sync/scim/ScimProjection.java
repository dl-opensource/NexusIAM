package com.nexusiam.sync.scim;

import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;

/**
 * {@code attributes} / {@code excludedAttributes} 投影（RFC 7644 §3.11）。
 *
 * <p>规则：</p>
 * <ul>
 *   <li>{@code schemas} / {@code id} / {@code meta} 永远返回，两个参数都动不了它们。</li>
 *   <li>两者同时出现时 {@code attributes} 优先（RFC 7644 §3.11 明确要求）。</li>
 *   <li>支持子属性粒度：{@code attributes=name.familyName,emails.value} 只保留
 *       {@code name} 里的 {@code familyName}，以及每个 email 元素里的 {@code value}。</li>
 * </ul>
 *
 * <p>属性名大小写不敏感，带 URN 前缀的写法（{@code urn:...:User:emails.value}）也能识别。</p>
 */
public final class ScimProjection {

    /**
     * @param attributes         需要保留的属性路径集合，空表示不限制
     * @param excludedAttributes 需要剔除的属性路径集合
     */
    public record Options(Set<String> attributes, Set<String> excludedAttributes) {

        public boolean isActive() {
            return !attributes.isEmpty() || !excludedAttributes.isEmpty();
        }

        public boolean keepMode() {
            return !attributes.isEmpty();
        }
    }

    private static final Options NONE = new Options(Set.of(), Set.of());

    private ScimProjection() {
    }

    public static Options none() {
        return NONE;
    }

    /** 解析查询串，两个参数都是逗号分隔；同时给出时 {@code excludedAttributes} 被忽略。 */
    public static Options parse(String attributes, String excludedAttributes) {
        Set<String> keep = split(attributes);
        Set<String> drop = keep.isEmpty() ? split(excludedAttributes) : Set.of();
        if (keep.isEmpty() && drop.isEmpty()) {
            return NONE;
        }
        return new Options(keep, drop);
    }

    private static Set<String> split(String raw) {
        if (raw == null || raw.isBlank()) {
            return Set.of();
        }
        Set<String> result = new LinkedHashSet<>();
        for (String part : raw.split(",")) {
            String normalized = ScimFilterParser.normalizeAttribute(part);
            if (normalized != null && !normalized.isBlank()) {
                result.add(normalized);
            }
        }
        return result.isEmpty() ? Set.of() : Set.copyOf(result);
    }

    /** 对单个资源报文做投影，返回新 Map，不修改入参。 */
    public static Map<String, Object> apply(Map<String, Object> resource, Options options) {
        if (resource == null) {
            return null;
        }
        if (options == null || !options.isActive()) {
            return resource;
        }
        Map<String, Object> result = new LinkedHashMap<>();
        copy(resource, result, "", options.attributes(), options.excludedAttributes());
        return result;
    }

    /** 对列表投影。 */
    public static List<Map<String, Object>> applyAll(List<Map<String, Object>> resources, Options options) {
        if (resources == null) {
            return List.of();
        }
        if (options == null || !options.isActive()) {
            return resources;
        }
        List<Map<String, Object>> result = new ArrayList<>(resources.size());
        resources.forEach(resource -> result.add(apply(resource, options)));
        return result;
    }

    private static void copy(Map<String, Object> source, Map<String, Object> target, String prefix,
                             Set<String> keep, Set<String> drop) {
        boolean keepMode = !keep.isEmpty();
        source.forEach((key, value) -> {
            String lower = key.toLowerCase(Locale.ROOT);
            String path = prefix.isEmpty() ? lower : prefix + "." + lower;
            if (prefix.isEmpty() && ScimConstants.ALWAYS_RETURNED.contains(lower)) {
                target.put(key, value);
                return;
            }
            if (keepMode) {
                if (!keep.contains(path) && !hasChild(keep, path)) {
                    return;
                }
            } else if (drop.contains(path)) {
                return;
            }
            Set<String> effective = keepMode ? keep : drop;
            if (value != null && hasChild(effective, path)) {
                target.put(key, prune(value, path, keep, drop));
            } else {
                target.put(key, value);
            }
        });
    }

    private static Object prune(Object value, String prefix, Set<String> keep, Set<String> drop) {
        Map<String, Object> map = ScimGuard.asMap(value);
        if (map != null) {
            Map<String, Object> result = new LinkedHashMap<>();
            copy(map, result, prefix, keep, drop);
            return result;
        }
        List<Object> list = ScimGuard.asList(value);
        if (list != null) {
            List<Object> result = new ArrayList<>(list.size());
            list.forEach(item -> result.add(prune(item, prefix, keep, drop)));
            return result;
        }
        return value;
    }

    private static boolean hasChild(Set<String> paths, String prefix) {
        String needle = prefix + ".";
        for (String path : paths) {
            if (path.startsWith(needle)) {
                return true;
            }
        }
        return false;
    }
}
