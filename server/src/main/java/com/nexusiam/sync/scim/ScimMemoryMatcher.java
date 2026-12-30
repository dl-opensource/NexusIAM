package com.nexusiam.sync.scim;

import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;

/**
 * 在内存中的 SCIM 报文上求值 {@link ScimFilter}。
 *
 * <p>用途只有一个：PATCH 的值路径定位。{@code emails[type eq "work"].value = "x"} 需要先
 * 在「当前报文」上找出命中的数组元素下标，再决定是替换、追加还是报 400 {@code noTarget}，
 * 这一步无法用 SQL 完成，因此有一份与 {@link ScimQueryBuilder} 语义一致的内存实现。</p>
 *
 * <p>字符串比较一律大小写不敏感，与 MySQL 默认的 {@code utf8mb4_0900_ai_ci} 排序规则保持一致，
 * 避免「SQL 过滤命中、PATCH 定位落空」这类分裂行为。</p>
 */
public final class ScimMemoryMatcher {

    /** 未带 URN 前缀时也归属企业扩展的根属性名。 */
    private static final Set<String> ENTERPRISE_ROOTS =
            Set.of("employeenumber", "costcenter", "organization", "division", "department", "manager");

    /** NexusIAM 自有扩展的根属性名。 */
    private static final Set<String> NEXUSIAM_ROOTS = Set.of("orgids");

    private ScimMemoryMatcher() {
    }

    /** 在整个资源报文上求值。 */
    public static boolean matches(ScimFilter filter, Map<String, Object> resource) {
        if (filter == null) {
            return true;
        }
        return switch (filter) {
            case ScimFilter.And and -> and.terms().stream().allMatch(term -> matches(term, resource));
            case ScimFilter.Or or -> or.terms().stream().anyMatch(term -> matches(term, resource));
            case ScimFilter.Not not -> !matches(not.inner(), resource);
            case ScimFilter.Compare compare -> {
                Object actual = readPath(resource, compare.path());
                yield compareValues(actual, compare.op(), compare.value(), compare.path());
            }
            case ScimFilter.Present present -> isPresent(readPath(resource, present.path()));
            case ScimFilter.ValuePath valuePath -> !matchingElements(resource, valuePath.attrName(),
                    valuePath.valueFilter(), valuePath.subAttribute()).isEmpty();
            case ScimFilter.ValuePathCompare compare -> !matchingElements(resource, compare.attrName(),
                    compare.selector(), compare.subAttribute(), compare.op(), compare.value()).isEmpty();
        };
    }

    /**
     * 找出多值属性中命中值路径的元素下标。
     *
     * @param subAttribute 值路径之后的子属性，可为 null
     * @param op           子属性上的外层比较运算符，null 表示只要求「存在」
     * @param value        外层比较值
     */
    public static List<Integer> matchingElements(Map<String, Object> resource, String attribute,
                                                 ScimFilter selector, String subAttribute) {
        return matchingElements(resource, attribute, selector, subAttribute, null, null);
    }

    public static List<Integer> matchingElements(Map<String, Object> resource, String attribute,
                                                 ScimFilter selector, String subAttribute,
                                                 String op, Object value) {
        List<Object> elements = elementsOf(resource, attribute);
        List<Integer> hits = new java.util.ArrayList<>();
        for (int i = 0; i < elements.size(); i++) {
            Map<String, Object> element = ScimGuard.asMap(elements.get(i));
            if (element == null) {
                continue;
            }
            if (selector != null && !matchesSelector(selector, element)) {
                continue;
            }
            if (subAttribute == null) {
                hits.add(i);
                continue;
            }
            Object actual = readIgnoreCase(element, subAttribute);
            if (op == null) {
                if (isPresent(actual)) {
                    hits.add(i);
                }
            } else if (compareValues(actual, op, value, attribute + "." + subAttribute)) {
                hits.add(i);
            }
        }
        return hits;
    }

    /** 值路径方括号里的选择器：属性名是「元素字段名」，直接在元素上取值。 */
    public static boolean matchesSelector(ScimFilter selector, Map<String, Object> element) {
        return switch (selector) {
            case ScimFilter.And and -> and.terms().stream().allMatch(term -> matchesSelector(term, element));
            case ScimFilter.Or or -> or.terms().stream().anyMatch(term -> matchesSelector(term, element));
            case ScimFilter.Not not -> !matchesSelector(not.inner(), element);
            case ScimFilter.Compare compare -> compareValues(readElementField(element, compare.path()),
                    compare.op(), compare.value(), compare.path());
            case ScimFilter.Present present -> isPresent(readElementField(element, present.path()));
            default -> false;
        };
    }

    /** 元素字段读取，容忍 {@code emails.type} 这种带属性名前缀的写法。 */
    private static Object readElementField(Map<String, Object> element, String rawField) {
        String field = rawField == null ? null : rawField.toLowerCase(Locale.ROOT);
        if (field != null && field.contains(".")) {
            field = field.substring(field.indexOf('.') + 1);
        }
        return readIgnoreCase(element, field);
    }

    // ============================== 取值 ==============================

    /** 读取任意 SCIM 路径，自动穿透企业扩展 / 自有扩展的 URN 容器键。 */
    public static Object readPath(Map<String, Object> resource, String normalizedPath) {
        if (resource == null || normalizedPath == null || normalizedPath.isBlank()) {
            return null;
        }
        Object direct = readNested(resource, normalizedPath);
        if (direct != null) {
            return direct;
        }
        int dot = normalizedPath.indexOf('.');
        String root = dot < 0 ? normalizedPath : normalizedPath.substring(0, dot);
        if (ENTERPRISE_ROOTS.contains(root)) {
            return readNested(extensionContainer(resource, ScimConstants.SCHEMA_ENTERPRISE_USER), normalizedPath);
        }
        if (NEXUSIAM_ROOTS.contains(root)) {
            return readNested(extensionContainer(resource, ScimConstants.SCHEMA_NEXUSIAM_USER), normalizedPath);
        }
        return null;
    }

    private static Map<String, Object> extensionContainer(Map<String, Object> resource, String urn) {
        Map<String, Object> container = ScimGuard.asMap(resource.get(urn));
        return container == null ? Map.of() : container;
    }

    /** 按点号逐层下钻，键名大小写不敏感。 */
    private static Object readNested(Map<String, Object> source, String normalizedPath) {
        Map<String, Object> current = source;
        Object value = null;
        for (String segment : normalizedPath.split("\\.")) {
            if (current == null) {
                return null;
            }
            value = readIgnoreCase(current, segment);
            current = ScimGuard.asMap(value);
        }
        return value;
    }

    private static Object readIgnoreCase(Map<String, Object> source, String key) {
        if (source == null || key == null) {
            return null;
        }
        Object exact = source.get(key);
        if (exact != null) {
            return exact;
        }
        for (Map.Entry<String, Object> entry : source.entrySet()) {
            if (entry.getKey() != null && entry.getKey().equalsIgnoreCase(key)) {
                return entry.getValue();
            }
        }
        return null;
    }

    /** 取出多值属性的元素列表；不存在或不是数组时返回空列表。 */
    public static List<Object> elementsOf(Map<String, Object> resource, String normalizedAttribute) {
        Object value = readPath(resource, normalizedAttribute);
        List<Object> list = ScimGuard.asList(value);
        return list == null ? List.of() : list;
    }

    // ============================== 比较 ==============================

    /** 与 {@link ScimQueryBuilder} 同语义的比较；不支持的运算符按不匹配处理。 */
    public static boolean compareValues(Object actual, String op, Object expected, String path) {
        if (op == null) {
            return false;
        }
        if ("pr".equals(op)) {
            return isPresent(actual);
        }
        if (expected == null) {
            return switch (op) {
                case "eq" -> actual == null;
                case "ne" -> actual != null;
                default -> throw ScimException.invalidValue(
                        "Only 'eq' and 'ne' support a null comparison value on '" + path + "'");
            };
        }
        if (actual == null) {
            // 缺失值只在 ne 下成立，与 SQL 端 (col IS NULL OR col <> ?) 一致
            return "ne".equals(op);
        }
        Boolean expectedFlag = ScimGuard.asBoolean(expected);
        Boolean actualFlag = ScimGuard.asBoolean(actual);
        if (expectedFlag != null && actualFlag != null && isBooleanish(actual)) {
            return switch (op) {
                case "eq" -> expectedFlag.equals(actualFlag);
                case "ne" -> !expectedFlag.equals(actualFlag);
                default -> throw ScimException.invalidFilter(
                        "Operator '" + op + "' is not supported on a boolean attribute: " + path);
            };
        }
        Double expectedNumber = asNumber(expected);
        Double actualNumber = asNumber(actual);
        if (expectedNumber != null && actualNumber != null) {
            int cmp = Double.compare(actualNumber, expectedNumber);
            return switch (op) {
                case "eq" -> cmp == 0;
                case "ne" -> cmp != 0;
                case "gt" -> cmp > 0;
                case "ge" -> cmp >= 0;
                case "lt" -> cmp < 0;
                case "le" -> cmp <= 0;
                default -> false;
            };
        }
        String actualText = String.valueOf(actual);
        String expectedText = String.valueOf(expected);
        return switch (op) {
            case "eq" -> actualText.equalsIgnoreCase(expectedText);
            case "ne" -> !actualText.equalsIgnoreCase(expectedText);
            case "co" -> actualText.toLowerCase(Locale.ROOT).contains(expectedText.toLowerCase(Locale.ROOT));
            case "sw" -> actualText.toLowerCase(Locale.ROOT).startsWith(expectedText.toLowerCase(Locale.ROOT));
            case "ew" -> actualText.toLowerCase(Locale.ROOT).endsWith(expectedText.toLowerCase(Locale.ROOT));
            case "gt" -> actualText.compareToIgnoreCase(expectedText) > 0;
            case "ge" -> actualText.compareToIgnoreCase(expectedText) >= 0;
            case "lt" -> actualText.compareToIgnoreCase(expectedText) < 0;
            case "le" -> actualText.compareToIgnoreCase(expectedText) <= 0;
            default -> throw ScimException.invalidFilter("Unsupported operator '" + op + "' on '" + path + "'");
        };
    }

    /** {@code pr}：非 null、非空串、非空集合。 */
    public static boolean isPresent(Object value) {
        if (value == null) {
            return false;
        }
        if (value instanceof String text) {
            return !text.isBlank();
        }
        if (value instanceof java.util.Collection<?> collection) {
            return !collection.isEmpty();
        }
        if (value instanceof Map<?, ?> map) {
            return !map.isEmpty();
        }
        return true;
    }

    private static boolean isBooleanish(Object value) {
        return value instanceof Boolean;
    }

    private static Double asNumber(Object value) {
        if (value instanceof Number number) {
            return number.doubleValue();
        }
        if (value instanceof Boolean) {
            return null;
        }
        String text = String.valueOf(value).trim();
        if (text.isEmpty()) {
            return null;
        }
        try {
            return Double.valueOf(text);
        } catch (NumberFormatException e) {
            return null;
        }
    }
}
