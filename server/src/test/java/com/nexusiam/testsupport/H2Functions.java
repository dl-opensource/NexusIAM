package com.nexusiam.testsupport;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;

/**
 * 测试内置 H2 上补的 MySQL 函数，通过 {@code CREATE ALIAS} 注册成同名 SQL 函数。
 *
 * <p>{@code FIND_IN_SET}、{@code JSON_EXTRACT}、{@code JSON_UNQUOTE} 是 MySQL 内置函数，H2 不提供
 * （H2 的 JSON 函数只对 JSON 类型的列生效，而测试 DDL 将 JSON 列降为 TEXT）。因此在测试库注册三个纯函数，
 * 而不是将 6 处 mapper 的 SQL 改为 Java 过滤：业务代码与生产完全一致，差异仅存在于测试内置库。</p>
 *
 * <p>约束：每个别名只映射一个「参数个数固定」的 Java 方法（H2 要求重载方法参数个数不同），
 * 因此这里每个方法名都只有一种签名。</p>
 */
public final class H2Functions {

    private static final ObjectMapper MAPPER = new ObjectMapper();

    private H2Functions() {
    }

    /**
     * {@code FIND_IN_SET(needle, 'a,b,c')}：返回 1 起的下标，未找到返回 0。
     * 与 MySQL 一致按逗号切分、不做 trim（本仓的使用场景均为权限码等不含空格的短串）。
     */
    public static Integer findInSet(String needle, String list) {
        if (needle == null || list == null || list.isEmpty()) {
            return 0;
        }
        String[] parts = list.split(",", -1);
        for (int i = 0; i < parts.length; i++) {
            if (parts[i].equals(needle)) {
                return i + 1;
            }
        }
        return 0;
    }

    /**
     * {@code JSON_EXTRACT(jsonText, '$.a.b')}：返回命中节点的 <b>JSON 文本</b>（字符串值带引号），
     * 未命中或不是合法 JSON 返回 {@code null}。
     *
     * <p>路径只支持本仓实际出现的写法：{@code $}、{@code .key}、{@code ."quoted key"}、{@code [n]}。
     * 通配符与递归下降明确不支持（返回 null），不猜。</p>
     */
    public static String jsonExtract(String json, String path) {
        if (json == null || path == null) {
            return null;
        }
        String text = json.trim();
        if (text.isEmpty() || path.isEmpty() || path.charAt(0) != '$') {
            return null;
        }
        try {
            JsonNode node = walk(MAPPER.readTree(text), path);
            if (node == null || node.isMissingNode() || node.isNull()) {
                return null;
            }
            return node.toString();
        } catch (Exception e) {
            // 列中可能存有非法 JSON（存量异常数据），MySQL 在该情形下同样抛错或返回 NULL
            return null;
        }
    }

    /** {@code JSON_UNQUOTE(...)}：去掉 JSON 字符串值的外层引号并还原转义；非字符串原样返回。 */
    public static String jsonUnquote(String value) {
        if (value == null) {
            return null;
        }
        String trimmed = value.trim();
        if (trimmed.length() >= 2 && trimmed.charAt(0) == '"' && trimmed.charAt(trimmed.length() - 1) == '"') {
            try {
                return MAPPER.readValue(trimmed, String.class);
            } catch (Exception e) {
                return trimmed.substring(1, trimmed.length() - 1);
            }
        }
        return value;
    }

    private static JsonNode walk(JsonNode root, String path) {
        JsonNode current = root;
        int index = 1;
        while (index < path.length()) {
            char c = path.charAt(index);
            if (c == '.') {
                index++;
                String key;
                if (index < path.length() && path.charAt(index) == '"') {
                    int end = path.indexOf('"', index + 1);
                    if (end < 0) {
                        return null;
                    }
                    key = path.substring(index + 1, end);
                    index = end + 1;
                } else {
                    int start = index;
                    while (index < path.length() && path.charAt(index) != '.' && path.charAt(index) != '[') {
                        index++;
                    }
                    key = path.substring(start, index);
                }
                if (current == null || !current.isObject()) {
                    return null;
                }
                current = current.get(key);
            } else if (c == '[') {
                int end = path.indexOf(']', index);
                if (end < 0) {
                    return null;
                }
                String token = path.substring(index + 1, end).trim();
                index = end + 1;
                if (!token.chars().allMatch(Character::isDigit) || token.isEmpty()) {
                    return null;
                }
                if (current == null || !current.isArray()) {
                    return null;
                }
                current = current.get(Integer.parseInt(token));
            } else {
                return null;
            }
        }
        return current;
    }
}
