package com.nexusiam.policy.dsl;

import java.time.LocalDate;
import java.time.LocalDateTime;
import java.time.LocalTime;
import java.time.temporal.ChronoUnit;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collection;
import java.util.Collections;
import java.util.List;
import java.util.Locale;
import java.util.Map;

/**
 * 策略求值的类型归一化与比较规则。
 *
 * <p>身份场景下属性来源多样（数据库列、JSON 扩展字段、HTTP 头、上游 IdP 断言），
 * 因此这里对数字/字符串/布尔做宽松归一，并对 null 采取「比较结果为 false」的安全语义。</p>
 */
public final class PolicyValues {

    private PolicyValues() {
    }

    public static boolean isNull(Object value) {
        return value == null;
    }

    public static String asString(Object value) {
        if (value == null) {
            return null;
        }
        if (value instanceof String s) {
            return s;
        }
        if (value instanceof Double d) {
            return d == Math.floor(d) && !Double.isInfinite(d)
                    ? String.valueOf(d.longValue())
                    : String.valueOf(d);
        }
        if (value instanceof LocalDateTime dt) {
            return dt.toString();
        }
        return String.valueOf(value);
    }

    public static Double asNumber(Object value) {
        if (value == null) {
            return null;
        }
        if (value instanceof Number n) {
            return n.doubleValue();
        }
        if (value instanceof Boolean b) {
            return b ? 1.0 : 0.0;
        }
        if (value instanceof String s) {
            String trimmed = s.trim();
            if (trimmed.isEmpty()) {
                return null;
            }
            try {
                return Double.valueOf(trimmed);
            } catch (NumberFormatException e) {
                return null;
            }
        }
        return null;
    }

    public static Boolean asBoolean(Object value) {
        if (value == null) {
            return null;
        }
        if (value instanceof Boolean b) {
            return b;
        }
        if (value instanceof Number n) {
            return n.doubleValue() != 0;
        }
        if (value instanceof String s) {
            String t = s.trim().toLowerCase(Locale.ROOT);
            if (t.isEmpty()) {
                return null;
            }
            return switch (t) {
                case "true", "1", "yes", "y", "on" -> Boolean.TRUE;
                case "false", "0", "no", "n", "off" -> Boolean.FALSE;
                default -> null;
            };
        }
        return null;
    }

    /** 真值判定：null 为 false，布尔取自身，数字非零为 true，字符串非空且非 "false" 为 true，集合非空为 true。 */
    public static boolean truthy(Object value) {
        if (value == null) {
            return false;
        }
        Boolean bool = asBoolean(value);
        if (bool != null) {
            return bool;
        }
        if (value instanceof Collection<?> c) {
            return !c.isEmpty();
        }
        if (value instanceof Map<?, ?> m) {
            return !m.isEmpty();
        }
        if (value instanceof Object[] arr) {
            return arr.length > 0;
        }
        String s = asString(value);
        return s != null && !s.isBlank();
    }

    /** 相等比较：大小写敏感的字符串比较，数字按数值比较，null 仅与 null 相等。 */
    public static boolean equals(Object left, Object right) {
        if (left == null || right == null) {
            return left == null && right == null;
        }
        if (left instanceof CidrSet cidr) {
            return cidr.matches(right);
        }
        if (right instanceof CidrSet cidr) {
            return cidr.matches(left);
        }
        if (left instanceof Boolean || right instanceof Boolean) {
            Boolean lb = asBoolean(left);
            Boolean rb = asBoolean(right);
            if (lb != null && rb != null) {
                return lb.equals(rb);
            }
        }
        if (isNumericLike(left) && isNumericLike(right)) {
            Double ln = asNumber(left);
            Double rn = asNumber(right);
            if (ln != null && rn != null) {
                return ln.doubleValue() == rn.doubleValue();
            }
        }
        if (left instanceof Collection<?> lc && right instanceof Collection<?> rc) {
            return asStringSet(lc).equals(asStringSet(rc));
        }
        if (left instanceof Collection<?> || right instanceof Collection<?>) {
            return contains(left, right) || contains(right, left);
        }
        return asString(left).equals(asString(right));
    }

    /**
     * 有序比较。任一侧为 null 或不可比较时返回 null（调用方按 false 处理）。
     */
    public static Integer compare(Object left, Object right) {
        if (left == null || right == null) {
            return null;
        }
        if (isNumericLike(left) && isNumericLike(right)) {
            Double ln = asNumber(left);
            Double rn = asNumber(right);
            if (ln != null && rn != null) {
                return Double.compare(ln, rn);
            }
        }
        LocalDateTime ld = asDateTime(left);
        LocalDateTime rd = asDateTime(right);
        if (ld != null && rd != null) {
            return ld.compareTo(rd);
        }
        if (left instanceof Boolean || right instanceof Boolean) {
            Boolean lb = asBoolean(left);
            Boolean rb = asBoolean(right);
            if (lb != null && rb != null) {
                return Boolean.compare(lb, rb);
            }
            return null;
        }
        if (left instanceof String && right instanceof String) {
            return ((String) left).compareTo((String) right);
        }
        if (left instanceof Comparable<?> c && left.getClass().isInstance(right)) {
            @SuppressWarnings({"unchecked", "rawtypes"})
            int result = ((Comparable) c).compareTo(right);
            return result;
        }
        return null;
    }

    private static boolean isNumericLike(Object value) {
        if (value instanceof Number) {
            return true;
        }
        return value instanceof String s && asNumber(s) != null;
    }

    /** 把任意值展开为集合视图。字符串按逗号切分（单元素时即其自身）。 */
    public static List<Object> asCollection(Object value) {
        if (value == null) {
            return Collections.emptyList();
        }
        if (value instanceof Collection<?> c) {
            return new ArrayList<>(c);
        }
        if (value instanceof Map<?, ?> m) {
            return new ArrayList<>(m.keySet());
        }
        if (value instanceof Object[] arr) {
            return new ArrayList<>(Arrays.asList(arr));
        }
        if (value instanceof String s) {
            String trimmed = s.trim();
            if (trimmed.isEmpty()) {
                return Collections.emptyList();
            }
            if (trimmed.startsWith("[") && trimmed.endsWith("]")) {
                trimmed = trimmed.substring(1, trimmed.length() - 1);
            }
            if (trimmed.contains(",")) {
                List<Object> parts = new ArrayList<>();
                for (String part : trimmed.split(",")) {
                    String clean = part.trim().replaceAll("^[\"']|[\"']$", "");
                    if (!clean.isEmpty()) {
                        parts.add(clean);
                    }
                }
                return parts;
            }
            return new ArrayList<>(List.of(trimmed));
        }
        return new ArrayList<>(List.of(value));
    }

    private static java.util.Set<String> asStringSet(Collection<?> collection) {
        java.util.Set<String> set = new java.util.LinkedHashSet<>();
        for (Object item : collection) {
            if (item != null) {
                set.add(asString(item).trim().toLowerCase(Locale.ROOT));
            }
        }
        return set;
    }

    /** 集合成员判定，字符串大小写不敏感。 */
    public static boolean contains(Object haystack, Object needle) {
        if (haystack == null || needle == null) {
            return false;
        }
        if (haystack instanceof CidrSet cidr) {
            return cidr.matches(needle);
        }
        if (needle instanceof CidrSet cidr) {
            return cidr.matches(haystack);
        }
        /*
         * 子串语义只属于「标量字符串 vs 标量字符串」。asCollection 会把标量 String 折成单元素列表，
         * 与「字面量数组里恰好只有一个字符串」形态相同，于是 resource in ["/api/admin"]
         * 被当成 "/api/admin".contains(resource)——空串、"/api"、"adm" 全部命中，授权范围被放大。
         * 判定必须在折叠成列表之前按原始类型执行。
         */
        if (haystack instanceof String scalar && needle instanceof String) {
            return scalar.toLowerCase(Locale.ROOT).contains(asString(needle).toLowerCase(Locale.ROOT));
        }
        List<Object> items = asCollection(haystack);
        String target = asString(needle).trim().toLowerCase(Locale.ROOT);
        Double targetNumber = asNumber(needle);
        for (Object item : items) {
            if (item == null) {
                continue;
            }
            String candidate = asString(item).trim().toLowerCase(Locale.ROOT);
            if (candidate.equals(target)) {
                return true;
            }
            if (targetNumber != null) {
                Double candidateNumber = asNumber(item);
                if (candidateNumber != null && candidateNumber.equals(targetNumber)) {
                    return true;
                }
            }
        }
        return false;
    }

    public static boolean containsAny(Object haystack, Object needles) {
        for (Object needle : asCollection(needles)) {
            if (contains(haystack, needle)) {
                return true;
            }
        }
        return false;
    }

    public static boolean containsAll(Object haystack, Object needles) {
        List<Object> required = asCollection(needles);
        if (required.isEmpty()) {
            return false;
        }
        for (Object needle : required) {
            if (!contains(haystack, needle)) {
                return false;
            }
        }
        return true;
    }

    /**
     * {@code left in right} 的成员判定。右值是被检索的集合，
     * 左值为集合时按「任一元素命中」处理，使 {@code subject.orgIds in [20, 30]} 按任一元素命中判定。
     */
    public static boolean in(Object haystack, Object needle) {
        if (needle == null) {
            return false;
        }
        if (contains(haystack, needle)) {
            return true;
        }
        if (needle instanceof Collection<?> || needle instanceof Map<?, ?> || needle instanceof Object[]) {
            for (Object item : asCollection(needle)) {
                if (item != null && contains(haystack, item)) {
                    return true;
                }
            }
        }
        return false;
    }

    /** haystack 是否命中任一通配符模式（大小写不敏感，* 匹配任意串，? 匹配单字符）。 */
    public static boolean matchesAny(Object haystack, Object patterns) {
        if (haystack == null || patterns == null) {
            return false;
        }
        if (patterns instanceof CidrSet cidr) {
            return cidr.matches(haystack);
        }
        if (haystack instanceof Collection<?> || haystack instanceof Map<?, ?>
                || haystack instanceof Object[]) {
            for (Object item : asCollection(haystack)) {
                if (item != null && matchesAny(item, patterns)) {
                    return true;
                }
            }
            return false;
        }
        String value = asString(haystack).toLowerCase(Locale.ROOT);
        for (Object pattern : asCollection(patterns)) {
            if (pattern == null) {
                continue;
            }
            if (glob(asString(pattern).toLowerCase(Locale.ROOT), value)) {
                return true;
            }
        }
        return false;
    }

    /** 通配符匹配，支持 * 与 ?，线性时间实现。 */
    public static boolean glob(String pattern, String value) {
        if (pattern == null || value == null) {
            return false;
        }
        if (pattern.indexOf('*') < 0 && pattern.indexOf('?') < 0) {
            return pattern.equals(value);
        }
        int p = 0;
        int v = 0;
        int starPattern = -1;
        int starValue = -1;
        while (v < value.length()) {
            if (p < pattern.length() && (pattern.charAt(p) == '?' || pattern.charAt(p) == value.charAt(v))) {
                p++;
                v++;
            } else if (p < pattern.length() && pattern.charAt(p) == '*') {
                starPattern = p++;
                starValue = v;
            } else if (starPattern >= 0) {
                p = starPattern + 1;
                v = ++starValue;
            } else {
                return false;
            }
        }
        while (p < pattern.length() && pattern.charAt(p) == '*') {
            p++;
        }
        return p == pattern.length();
    }

    public static LocalDateTime asDateTime(Object value) {
        if (value == null) {
            return null;
        }
        if (value instanceof LocalDateTime dt) {
            return dt;
        }
        if (value instanceof LocalDate d) {
            return d.atStartOfDay();
        }
        if (value instanceof LocalTime t) {
            return LocalDateTime.of(LocalDate.EPOCH, t);
        }
        if (value instanceof java.util.Date d) {
            return LocalDateTime.ofInstant(d.toInstant(), java.time.ZoneId.systemDefault());
        }
        if (value instanceof Number n) {
            return LocalDateTime.ofEpochSecond(n.longValue(), 0, java.time.ZoneOffset.ofHours(8));
        }
        if (value instanceof String s) {
            String trimmed = s.trim();
            if (trimmed.isEmpty()) {
                return null;
            }
            try {
                return LocalDateTime.parse(trimmed.replace(' ', 'T'));
            } catch (Exception ignored) {
                try {
                    return LocalDate.parse(trimmed).atStartOfDay();
                } catch (Exception ignored2) {
                    return null;
                }
            }
        }
        return null;
    }

    /** 两个时间点相差的整天数（绝对值）；若传入数字则按数值差解释。 */
    public static long daysBetween(Object left, Object right) {
        LocalDateTime ld = asDateTime(left);
        LocalDateTime rd = asDateTime(right);
        if (ld != null && rd != null) {
            return Math.abs(ChronoUnit.DAYS.between(ld, rd));
        }
        Double ln = asNumber(left);
        Double rn = asNumber(right);
        if (ln != null && rn != null) {
            return Math.round(Math.abs(ln - rn));
        }
        return 0L;
    }

    public static String lower(Object value) {
        String s = asString(value);
        return s == null ? null : s.toLowerCase(Locale.ROOT);
    }

    public static String upper(Object value) {
        String s = asString(value);
        return s == null ? null : s.toUpperCase(Locale.ROOT);
    }

    public static int length(Object value) {
        if (value == null) {
            return 0;
        }
        if (value instanceof Collection<?> c) {
            return c.size();
        }
        if (value instanceof Map<?, ?> m) {
            return m.size();
        }
        if (value instanceof Object[] arr) {
            return arr.length;
        }
        if (value instanceof String s) {
            if (s.contains(",")) {
                return asCollection(s).size();
            }
            return s.length();
        }
        return asString(value).length();
    }
}
