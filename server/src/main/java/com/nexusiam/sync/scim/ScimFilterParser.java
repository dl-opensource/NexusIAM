package com.nexusiam.sync.scim;

import java.util.ArrayList;
import java.util.List;
import java.util.Locale;
import java.util.Set;

/**
 * SCIM filter / path 的递归下降解析器（RFC 7643 §3.4.2.2，RFC 7644 §3.5.2）。
 *
 * <p>支持的比较运算符：{@code eq ne co sw ew gt ge lt le pr}；逻辑运算符：{@code and or not}；
 * 括号分组；带引号且支持转义的字符串值；数值与布尔字面量；以及值路径过滤
 * {@code emails[type eq "work"].value}。</p>
 *
 * <p>解析结果只包含归一化后的属性名与已解析的标量值，<b>不含任何原始 SQL 文本</b>；
 * 属性名到列名的映射与占位符绑定全部发生在 {@link ScimQueryBuilder} 中。</p>
 */
public final class ScimFilterParser {

    /** 小写化后的 Schema URN 前缀，解析时剥掉，让调用方只看到短属性名。 */
    private static final String URN_CORE_USER = ScimConstants.SCHEMA_CORE_USER.toLowerCase(Locale.ROOT);
    private static final String URN_CORE_GROUP = ScimConstants.SCHEMA_CORE_GROUP.toLowerCase(Locale.ROOT);
    private static final String URN_ENTERPRISE = ScimConstants.SCHEMA_ENTERPRISE_USER.toLowerCase(Locale.ROOT);
    private static final String URN_NEXUSIAM = ScimConstants.SCHEMA_NEXUSIAM_USER.toLowerCase(Locale.ROOT);

    private static final Set<String> COMPARE_OPS = Set.of("eq", "ne", "co", "sw", "ew", "gt", "ge", "lt", "le");

    private ScimFilterParser() {
    }

    /** PATCH / valuePath 用到的属性路径。 */
    public record ScimPath(String attribute, String subAttribute, ScimFilter valueFilter) {

        public boolean hasValuePath() {
            return valueFilter != null;
        }

        /** 归一化后的完整路径，例如 {@code name.givenname}。 */
        public String fullPath() {
            return subAttribute == null ? attribute : attribute + "." + subAttribute;
        }
    }

    public static ScimFilter parseFilter(String raw) {
        if (raw == null || raw.isBlank()) {
            return null;
        }
        String filter = raw.trim();
        if (filter.length() > ScimConstants.MAX_FILTER_LENGTH) {
            throw ScimException.invalidFilter("filter exceeds " + ScimConstants.MAX_FILTER_LENGTH + " characters");
        }
        Parser parser = new Parser(filter);
        ScimFilter result = parser.parseOr();
        parser.skipWhitespace();
        if (!parser.atEnd()) {
            throw ScimException.invalidFilter("Unexpected token at position " + parser.position()
                    + " in filter: " + filter);
        }
        return result;
    }

    /** 解析 PATCH 的 {@code path}，或列表请求里的 {@code sortBy}。 */
    public static ScimPath parsePath(String raw) {
        if (raw == null || raw.isBlank()) {
            return null;
        }
        Parser parser = new Parser(raw.trim());
        return parser.readPath();
    }

    /** 把带 URN 前缀的属性路径归一化成小写短名，供属性表查找。 */
    public static String normalizeAttribute(String rawPath) {
        if (rawPath == null) {
            return null;
        }
        String lower = rawPath.trim().toLowerCase(Locale.ROOT);
        if (lower.startsWith(URN_ENTERPRISE)) {
            String rest = lower.substring(URN_ENTERPRISE.length());
            return rest.isEmpty() ? "enterprise" : stripDot(rest);
        }
        if (lower.startsWith(URN_NEXUSIAM)) {
            String rest = lower.substring(URN_NEXUSIAM.length());
            return rest.isEmpty() ? "nexusiam" : stripDot(rest);
        }
        if (lower.startsWith(URN_CORE_USER)) {
            return stripDot(lower.substring(URN_CORE_USER.length()));
        }
        if (lower.startsWith(URN_CORE_GROUP)) {
            return stripDot(lower.substring(URN_CORE_GROUP.length()));
        }
        return lower;
    }

    private static String stripDot(String value) {
        return value.startsWith(".") ? value.substring(1) : value;
    }

    // ============================== 解析器 ==============================

    private static final class Parser {

        private final String input;
        private int index;

        Parser(String input) {
            this.input = input;
        }

        int position() {
            return index;
        }

        boolean atEnd() {
            return index >= input.length();
        }

        void skipWhitespace() {
            while (index < input.length() && Character.isWhitespace(input.charAt(index))) {
                index++;
            }
        }

        ScimPath readPath() {
            skipWhitespace();
            String attribute = normalizeAttribute(readAttributeToken());
            ScimFilter valueFilter = null;
            String subAttribute = null;
            skipWhitespace();
            if (!atEnd() && peek() == '[') {
                index++;
                valueFilter = parseOr();
                skipWhitespace();
                if (atEnd() || peek() != ']') {
                    throw ScimException.invalidPath("Unbalanced '[' in path: " + input);
                }
                index++;
                skipWhitespace();
            }
            if (!atEnd() && peek() == '.') {
                index++;
                subAttribute = readAttributeToken().toLowerCase(Locale.ROOT);
            } else if (!atEnd() && isPathChar(peek()) && valueFilter != null) {
                // "emails[type eq "work"]value" —— 少数客户端会省略点号
                subAttribute = readAttributeToken().toLowerCase(Locale.ROOT);
            }
            if (attribute == null || attribute.isEmpty()) {
                throw ScimException.invalidPath("Empty attribute name in path: " + input);
            }
            skipWhitespace();
            if (!atEnd()) {
                throw ScimException.invalidPath("Unexpected trailing text in path: " + input);
            }
            return new ScimPath(attribute, subAttribute, valueFilter);
        }

        private ScimFilter parseOr() {
            List<ScimFilter> terms = new ArrayList<>();
            terms.add(parseAnd());
            while (matchKeyword("or")) {
                terms.add(parseAnd());
            }
            return terms.size() == 1 ? terms.get(0) : new ScimFilter.Or(List.copyOf(terms));
        }

        private ScimFilter parseAnd() {
            List<ScimFilter> terms = new ArrayList<>();
            terms.add(parseUnary());
            while (matchKeyword("and")) {
                terms.add(parseUnary());
            }
            return terms.size() == 1 ? terms.get(0) : new ScimFilter.And(List.copyOf(terms));
        }

        private ScimFilter parseUnary() {
            skipWhitespace();
            if (matchKeyword("not")) {
                skipWhitespace();
                if (atEnd() || peek() != '(') {
                    throw ScimException.invalidFilter("'not' must be followed by a parenthesised filter");
                }
                return new ScimFilter.Not(parseGroup());
            }
            if (!atEnd() && peek() == '(') {
                return parseGroup();
            }
            return parseAtom();
        }

        private ScimFilter parseGroup() {
            index++; // '('
            ScimFilter inner = parseOr();
            skipWhitespace();
            if (atEnd() || peek() != ')') {
                throw ScimException.invalidFilter("Unbalanced '(' in filter: " + input);
            }
            index++;
            return inner;
        }

        private ScimFilter parseAtom() {
            skipWhitespace();
            String attribute = normalizeAttribute(readAttributeToken());
            if (attribute == null || attribute.isEmpty()) {
                throw ScimException.invalidFilter("Missing attribute name at position " + index);
            }
            ScimFilter valueFilter = null;
            String subAttribute = null;
            skipWhitespace();
            if (!atEnd() && peek() == '[') {
                index++;
                valueFilter = parseOr();
                skipWhitespace();
                if (atEnd() || peek() != ']') {
                    throw ScimException.invalidFilter("Unbalanced '[' in filter: " + input);
                }
                index++;
                skipWhitespace();
                if (!atEnd() && peek() == '.') {
                    index++;
                    subAttribute = readAttributeToken().toLowerCase(Locale.ROOT);
                }
                if (subAttribute == null) {
                    return new ScimFilter.ValuePath(attribute, valueFilter, null);
                }
                String op = readOperator();
                if ("pr".equals(op)) {
                    return new ScimFilter.ValuePath(attribute, valueFilter, subAttribute);
                }
                return new ScimFilter.ValuePathCompare(attribute, valueFilter, subAttribute, op, readValue());
            }
            if (!atEnd() && peek() == '.') {
                index++;
                subAttribute = readAttributeToken().toLowerCase(Locale.ROOT);
            }
            String op = readOperator();
            if ("pr".equals(op)) {
                return new ScimFilter.Present(attribute, subAttribute);
            }
            return new ScimFilter.Compare(attribute, subAttribute, op, readValue());
        }

        private String readOperator() {
            skipWhitespace();
            String token = readWord();
            if (token == null) {
                throw ScimException.invalidFilter("Missing comparison operator at end of filter: " + input);
            }
            String lower = token.toLowerCase(Locale.ROOT);
            if ("pr".equals(lower)) {
                return "pr";
            }
            if (!COMPARE_OPS.contains(lower)) {
                throw ScimException.invalidFilter("Unsupported operator '" + token
                        + "', expected one of eq ne co sw ew pr gt ge lt le");
            }
            return lower;
        }

        private Object readValue() {
            skipWhitespace();
            if (atEnd()) {
                throw ScimException.invalidFilter("Missing comparison value at end of filter");
            }
            char c = peek();
            if (c == '"') {
                return readQuotedString();
            }
            if (c == '-' || Character.isDigit(c)) {
                return readNumber();
            }
            String word = readWord();
            if (word == null) {
                throw ScimException.invalidFilter("Missing comparison value at position " + index);
            }
            String lower = word.toLowerCase(Locale.ROOT);
            return switch (lower) {
                case "true" -> Boolean.TRUE;
                case "false" -> Boolean.FALSE;
                case "null" -> null;
                default -> word;
            };
        }

        private Object readNumber() {
            int start = index;
            if (peek() == '-') {
                index++;
            }
            boolean floating = false;
            while (!atEnd() && (Character.isDigit(peek()) || peek() == '.')) {
                if (peek() == '.') {
                    floating = true;
                }
                index++;
            }
            if (!atEnd() && (peek() == 'e' || peek() == 'E')) {
                int mark = index;
                index++;
                if (!atEnd() && (peek() == '+' || peek() == '-')) {
                    index++;
                }
                if (atEnd() || !Character.isDigit(peek())) {
                    index = mark;
                } else {
                    floating = true;
                    while (!atEnd() && Character.isDigit(peek())) {
                        index++;
                    }
                }
            }
            String text = input.substring(start, index);
            try {
                return floating ? Double.valueOf(text) : Long.valueOf(text);
            } catch (NumberFormatException e) {
                throw ScimException.invalidFilter("Malformed numeric value: " + text);
            }
        }

        private String readQuotedString() {
            index++; // 开引号
            StringBuilder sb = new StringBuilder();
            while (true) {
                if (atEnd()) {
                    throw ScimException.invalidFilter("Unterminated quoted string in filter: " + input);
                }
                char c = input.charAt(index++);
                if (c == '"') {
                    return sb.toString();
                }
                if (c != '\\') {
                    sb.append(c);
                    continue;
                }
                if (atEnd()) {
                    throw ScimException.invalidFilter("Trailing escape character in filter: " + input);
                }
                char esc = input.charAt(index++);
                switch (esc) {
                    case '"' -> sb.append('"');
                    case '\\' -> sb.append('\\');
                    case '/' -> sb.append('/');
                    case 'b' -> sb.append('\b');
                    case 'f' -> sb.append('\f');
                    case 'n' -> sb.append('\n');
                    case 'r' -> sb.append('\r');
                    case 't' -> sb.append('\t');
                    case 'u' -> {
                        if (index + 4 > input.length()) {
                            throw ScimException.invalidFilter("Truncated \\u escape in filter: " + input);
                        }
                        String hex = input.substring(index, index + 4);
                        index += 4;
                        try {
                            sb.append((char) Integer.parseInt(hex, 16));
                        } catch (NumberFormatException e) {
                            throw ScimException.invalidFilter("Malformed \\u escape: \\" + hex);
                        }
                    }
                    default -> throw ScimException.invalidFilter("Unsupported escape sequence: \\" + esc);
                }
            }
        }

        private String readAttributeToken() {
            skipWhitespace();
            int start = index;
            while (!atEnd() && isPathChar(peek())) {
                index++;
            }
            if (start == index) {
                return null;
            }
            return input.substring(start, index);
        }

        /** 读一个「词」：路径字符序列。关键字判定交给调用方。 */
        private String readWord() {
            skipWhitespace();
            int start = index;
            while (!atEnd() && isPathChar(peek())) {
                index++;
            }
            if (start == index) {
                return null;
            }
            return input.substring(start, index);
        }

        private boolean matchKeyword(String keyword) {
            int mark = index;
            String word = readWord();
            if (word != null && keyword.equalsIgnoreCase(word) && !word.contains(".")) {
                return true;
            }
            index = mark;
            return false;
        }

        private char peek() {
            return input.charAt(index);
        }

        private boolean isPathChar(char c) {
            return Character.isLetterOrDigit(c) || c == '_' || c == '-' || c == '$' || c == ':' || c == '.';
        }
    }
}
