package com.nexusiam.nhi.support;

import java.util.ArrayList;
import java.util.Collection;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Set;

/**
 * 权限范围收窄判定：判断某个取值是否被一个"通配模式集合"覆盖。
 *
 * <p>委派与 API Key 都要求"授予的范围必须是授权方自身范围的子集"，而系统里的权限编码
 * 支持 {@code *} 与 {@code app:*} 这类通配（见 {@code AuthzQueryService#matches}）。
 * 因此子集判定不能退化成 {@code Set.containsAll} —— 授权方持有 {@code audit:*} 时，
 * 委派 {@code audit:read} 是合法的收窄，用集合包含会误判为越权。</p>
 *
 * <p>匹配规则：{@code *} 匹配任意长度任意字符（含空），其余字符按字面比较，大小写敏感。
 * 采用双指针回溯而非正则，既避免模式编译开销，也杜绝了管理员写入病态正则导致的 ReDoS。</p>
 */
public final class NhiScopeMatcher {

    /** 覆盖一切的全通配 */
    public static final String WILDCARD_ALL = "*";

    private NhiScopeMatcher() {
    }

    /**
     * 单个模式是否覆盖目标取值。
     *
     * @param pattern 授权方持有的模式，可为 {@code null}（视为不覆盖）
     * @param value   待授予的取值
     */
    public static boolean covers(String pattern, String value) {
        if (pattern == null || value == null) {
            return false;
        }
        String p = pattern.trim();
        String v = value.trim();
        if (p.isEmpty()) {
            return false;
        }
        if (WILDCARD_ALL.equals(p)) {
            return true;
        }
        if (p.equals(v)) {
            return true;
        }
        if (p.indexOf('*') < 0) {
            return false;
        }
        return globMatch(p, v);
    }

    /** 模式集合中是否存在能覆盖目标取值的模式。 */
    public static boolean coveredByAny(Collection<String> patterns, String value) {
        if (patterns == null || patterns.isEmpty() || value == null) {
            return false;
        }
        for (String pattern : patterns) {
            if (covers(pattern, value)) {
                return true;
            }
        }
        return false;
    }

    /**
     * 找出请求范围里未被授权方覆盖的取值 —— 即会造成权限放大的部分。
     * 返回空列表表示请求范围是授权方范围的合法子集。
     */
    public static List<String> uncovered(Collection<String> universe, Collection<String> requested) {
        List<String> rejected = new ArrayList<>();
        if (requested == null || requested.isEmpty()) {
            return rejected;
        }
        for (String value : requested) {
            if (value == null || value.isBlank()) {
                continue;
            }
            if (!coveredByAny(universe, value)) {
                rejected.add(value.trim());
            }
        }
        return rejected;
    }

    /** 保留请求范围中被授权方覆盖的部分，去重且维持原始顺序。 */
    public static Set<String> retainCovered(Collection<String> universe, Collection<String> requested) {
        Set<String> retained = new LinkedHashSet<>();
        if (requested == null) {
            return retained;
        }
        for (String value : requested) {
            if (value == null || value.isBlank()) {
                continue;
            }
            String trimmed = value.trim();
            if (coveredByAny(universe, trimmed)) {
                retained.add(trimmed);
            }
        }
        return retained;
    }

    /**
     * 工具白/黑名单判定：先过黑名单（一票否决），再过白名单。
     * 白名单为空表示未做限定，此时由策略引擎继续判定，这里返回 true 不额外拦截。
     */
    public static boolean toolAllowed(String toolName, String allowedPatterns, String deniedPatterns) {
        if (toolName == null || toolName.isBlank()) {
            return false;
        }
        if (matchesAnyCsv(deniedPatterns, toolName)) {
            return false;
        }
        Set<String> allowed = split(allowedPatterns);
        if (allowed.isEmpty()) {
            return true;
        }
        return coveredByAny(allowed, toolName);
    }

    /** 判断取值是否命中逗号分隔的模式列表。 */
    public static boolean matchesAnyCsv(String csvPatterns, String value) {
        return coveredByAny(split(csvPatterns), value);
    }

    /** 逗号 / 分号 / 空白分隔的模式列表解析，空项自动丢弃。 */
    public static Set<String> split(String csv) {
        Set<String> tokens = new LinkedHashSet<>();
        if (csv == null || csv.isBlank()) {
            return tokens;
        }
        for (String part : csv.split("[,;\\s]+")) {
            String token = part.trim();
            if (!token.isEmpty()) {
                tokens.add(token);
            }
        }
        return tokens;
    }

    /** 逗号分隔的字符串列表解析，供 CSV 列与 JSON 数组列共用一套归一化逻辑。 */
    public static List<String> splitToList(String csv) {
        return new ArrayList<>(split(csv));
    }

    /**
     * 逗号分隔的 ID 列解析为 Long 列表。
     * 列被人工写坏（混入了非数字 token）时只跳过该 token —— 一个脏值不应该让整行记录读不出来。
     */
    public static List<Long> parseIds(String csv) {
        List<Long> ids = new ArrayList<>();
        for (String token : split(csv)) {
            Long parsed = parseId(token);
            if (parsed != null && !ids.contains(parsed)) {
                ids.add(parsed);
            }
        }
        return ids;
    }

    public static Long parseId(String token) {
        if (token == null || token.isBlank()) {
            return null;
        }
        try {
            return Long.parseLong(token.trim());
        } catch (NumberFormatException e) {
            return null;
        }
    }

    /** Long 列表序列化为逗号分隔字符串，空集合返回 null 以便把列清空。 */
    public static String joinIds(Collection<Long> ids) {
        if (ids == null || ids.isEmpty()) {
            return null;
        }
        Set<Long> distinct = new LinkedHashSet<>();
        ids.forEach(id -> {
            if (id != null) {
                distinct.add(id);
            }
        });
        if (distinct.isEmpty()) {
            return null;
        }
        StringBuilder sb = new StringBuilder();
        distinct.forEach(id -> {
            if (sb.length() > 0) {
                sb.append(',');
            }
            sb.append(id);
        });
        return sb.toString();
    }

    /** 列表序列化为逗号分隔字符串，空集合返回 null 以便把列清空。 */
    public static String join(Collection<String> values) {
        if (values == null || values.isEmpty()) {
            return null;
        }
        Set<String> distinct = new LinkedHashSet<>();
        values.forEach(value -> {
            if (value != null && !value.isBlank()) {
                distinct.add(value.trim());
            }
        });
        return distinct.isEmpty() ? null : String.join(",", distinct);
    }

    /**
     * 迭代式通配匹配。star 记录最近一个 {@code *} 在模式中的位置，
     * mark 记录失配时值指针的回溯点；无星号时退化为一次线性比较。
     */
    private static boolean globMatch(String pattern, String value) {
        int p = 0;
        int v = 0;
        int star = -1;
        int mark = 0;
        while (v < value.length()) {
            if (p < pattern.length() && pattern.charAt(p) == value.charAt(v)) {
                p++;
                v++;
            } else if (p < pattern.length() && pattern.charAt(p) == '*') {
                star = p++;
                mark = v;
            } else if (star >= 0) {
                p = star + 1;
                v = ++mark;
            } else {
                return false;
            }
        }
        while (p < pattern.length() && pattern.charAt(p) == '*') {
            p++;
        }
        return p == pattern.length();
    }
}
