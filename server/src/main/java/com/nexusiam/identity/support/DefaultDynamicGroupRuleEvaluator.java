package com.nexusiam.identity.support;

import com.nexusiam.common.api.BizException;
import com.nexusiam.common.api.ErrorCode;
import com.nexusiam.common.util.JsonUtils;
import org.springframework.stereotype.Component;

import java.math.BigDecimal;
import java.util.ArrayList;
import java.util.Collection;
import java.util.List;
import java.util.Map;

/**
 * 默认规则求值器：支持文本表达式（==、!=、>、>=、<、<=、in、not in、contains、
 * starts_with、ends_with、matches、exists，&& / || / ! / 括号组合）
 * 以及结构化 JSON 规则（{"logic":"AND","nodes":[...]}）。
 */
@Component
public class DefaultDynamicGroupRuleEvaluator implements DynamicGroupRuleEvaluator {

    @Override
    public boolean matches(String rule, Map<String, Object> userContext) {
        if (rule == null || rule.isBlank()) {
            return false;
        }
        String trimmed = rule.trim();
        Map<String, Object> ctx = userContext == null ? Map.of() : userContext;
        if (trimmed.startsWith("{")) {
            Map<String, Object> node = JsonUtils.toMap(trimmed);
            if (node.isEmpty()) {
                throw new BizException(ErrorCode.BAD_REQUEST, "动态组规则 JSON 解析失败");
            }
            return evalJsonNode(node, ctx);
        }
        try {
            List<Token> tokens = tokenize(trimmed);
            Parser parser = new Parser(tokens);
            AstNode ast = parser.parseOr();
            parser.expectEof();
            return eval(ast, ctx);
        } catch (BizException e) {
            throw e;
        } catch (Exception e) {
            throw new BizException(ErrorCode.BAD_REQUEST, "动态组规则表达式解析失败: " + e.getMessage());
        }
    }

    // ============================== JSON 规则 ==============================

    @SuppressWarnings("unchecked")
    private boolean evalJsonNode(Map<String, Object> node, Map<String, Object> ctx) {
        if (node.containsKey("field")) {
            String field = String.valueOf(node.get("field"));
            String operator = String.valueOf(node.getOrDefault("operator", "EQ"));
            return evalCondition(field, operator.toUpperCase(), node.get("value"), ctx);
        }
        String logic = String.valueOf(node.getOrDefault("logic", "AND")).toUpperCase();
        Object children = node.get("nodes") != null ? node.get("nodes") : node.get("conditions");
        if (!(children instanceof Collection<?> list) || list.isEmpty()) {
            throw new BizException(ErrorCode.BAD_REQUEST, "动态组规则节点缺少 nodes/logic");
        }
        boolean isAnd = !"OR".equals(logic);
        for (Object child : list) {
            if (!(child instanceof Map<?, ?> childMap)) {
                throw new BizException(ErrorCode.BAD_REQUEST, "动态组规则子节点格式非法");
            }
            boolean result = evalJsonNode((Map<String, Object>) childMap, ctx);
            if (isAnd && !result) {
                return false;
            }
            if (!isAnd && result) {
                return true;
            }
        }
        return isAnd;
    }

    private boolean evalCondition(String field, String operator, Object value, Map<String, Object> ctx) {
        Object actual = resolveField(field, ctx);
        return switch (operator) {
            case "EQ", "==" -> looseEquals(actual, value);
            case "NE", "!=" -> !looseEquals(actual, value);
            case "GT", ">" -> actual != null && value != null && compare(actual, value) > 0;
            case "GE", ">=" -> actual != null && value != null && compare(actual, value) >= 0;
            case "LT", "<" -> actual != null && value != null && compare(actual, value) < 0;
            case "LE", "<=" -> actual != null && value != null && compare(actual, value) <= 0;
            case "IN" -> inList(actual, value);
            case "NOT_IN" -> !inList(actual, value);
            case "CONTAINS" -> contains(actual, value);
            case "STARTS_WITH" -> actual != null && value != null && str(actual).startsWith(str(value));
            case "ENDS_WITH" -> actual != null && value != null && str(actual).endsWith(str(value));
            case "MATCHES" -> actual != null && value != null && str(actual).matches(str(value));
            case "EXISTS" -> actual != null && (!"false".equalsIgnoreCase(String.valueOf(value)));
            default -> throw new BizException(ErrorCode.BAD_REQUEST, "不支持的规则运算符: " + operator);
        };
    }

    private Object resolveField(String field, Map<String, Object> ctx) {
        String[] parts = field.split("\\.");
        Object current = ctx;
        for (String part : parts) {
            if (current instanceof Map<?, ?> map) {
                current = map.get(part);
            } else {
                return null;
            }
        }
        return current;
    }

    private boolean looseEquals(Object a, Object b) {
        if (a == null || b == null) {
            return a == null && b == null;
        }
        if (a instanceof Number && b instanceof Number) {
            return new BigDecimal(a.toString()).compareTo(new BigDecimal(b.toString())) == 0;
        }
        if (a instanceof Boolean || b instanceof Boolean) {
            return Boolean.parseBoolean(str(a)) == Boolean.parseBoolean(str(b));
        }
        if (a instanceof Collection<?> ca) {
            return ca.stream().anyMatch(item -> looseEquals(item, b));
        }
        return str(a).equals(str(b));
    }

    @SuppressWarnings({"unchecked", "rawtypes"})
    private int compare(Object a, Object b) {
        if (a == null || b == null) {
            throw new BizException(ErrorCode.BAD_REQUEST, "规则比较的值缺失，无法进行大小比较");
        }
        try {
            if (a instanceof Number || b instanceof Number || isNumeric(str(a)) && isNumeric(str(b))) {
                return new BigDecimal(str(a).trim()).compareTo(new BigDecimal(str(b).trim()));
            }
        } catch (NumberFormatException ignored) {
            // 落到字符串比较
        }
        if (a instanceof Comparable ca && a.getClass().isInstance(b)) {
            return ca.compareTo(b);
        }
        return str(a).compareTo(str(b));
    }

    private boolean inList(Object actual, Object value) {
        Collection<?> candidates = asCollection(value);
        if (candidates == null) {
            return looseEquals(actual, value);
        }
        return candidates.stream().anyMatch(item -> looseEquals(actual, item));
    }

    private boolean contains(Object actual, Object value) {
        if (actual == null || value == null) {
            return false;
        }
        Collection<?> collection = asCollection(actual);
        if (collection != null) {
            return collection.stream().anyMatch(item -> looseEquals(item, value));
        }
        return str(actual).contains(str(value));
    }

    private Collection<?> asCollection(Object value) {
        if (value instanceof Collection<?> c) {
            return c;
        }
        if (value instanceof Object[] arr) {
            return List.of(arr);
        }
        if (value instanceof String s && s.startsWith("[") && s.endsWith("]")) {
            List<Object> parsed = JsonUtils.parse(s, new com.fasterxml.jackson.core.type.TypeReference<List<Object>>() {
            });
            return parsed;
        }
        return null;
    }

    private boolean isNumeric(String s) {
        if (s == null || s.isBlank()) {
            return false;
        }
        try {
            new BigDecimal(s.trim());
            return true;
        } catch (NumberFormatException e) {
            return false;
        }
    }

    private String str(Object o) {
        return o == null ? null : String.valueOf(o);
    }

    // ============================== 文本表达式 ==============================

    private enum TokenType { IDENT, STRING, NUMBER, OP, LPAREN, RPAREN, LBRACKET, RBRACKET, COMMA }

    private record Token(TokenType type, String text) {
    }

    private sealed interface AstNode {
    }

    private record OrNode(List<AstNode> children) implements AstNode {
    }

    private record AndNode(List<AstNode> children) implements AstNode {
    }

    private record NotNode(AstNode child) implements AstNode {
    }

    private record Condition(String field, String operator, Object value) implements AstNode {
    }

    private List<Token> tokenize(String input) {
        List<Token> tokens = new ArrayList<>();
        int i = 0;
        int n = input.length();
        while (i < n) {
            char c = input.charAt(i);
            if (Character.isWhitespace(c)) {
                i++;
                continue;
            }
            switch (c) {
                case '(' -> {
                    tokens.add(new Token(TokenType.LPAREN, "("));
                    i++;
                }
                case ')' -> {
                    tokens.add(new Token(TokenType.RPAREN, ")"));
                    i++;
                }
                case '[' -> {
                    tokens.add(new Token(TokenType.LBRACKET, "["));
                    i++;
                }
                case ']' -> {
                    tokens.add(new Token(TokenType.RBRACKET, "]"));
                    i++;
                }
                case ',' -> {
                    tokens.add(new Token(TokenType.COMMA, ","));
                    i++;
                }
                case '=' -> {
                    if (i + 1 < n && input.charAt(i + 1) == '=') {
                        tokens.add(new Token(TokenType.OP, "=="));
                        i += 2;
                    } else {
                        tokens.add(new Token(TokenType.OP, "=="));
                        i++;
                    }
                }
                case '!' -> {
                    if (i + 1 < n && input.charAt(i + 1) == '=') {
                        tokens.add(new Token(TokenType.OP, "!="));
                        i += 2;
                    } else {
                        tokens.add(new Token(TokenType.OP, "!"));
                        i++;
                    }
                }
                case '>' , '<' -> {
                    if (i + 1 < n && input.charAt(i + 1) == '=') {
                        tokens.add(new Token(TokenType.OP, c + "="));
                        i += 2;
                    } else {
                        tokens.add(new Token(TokenType.OP, String.valueOf(c)));
                        i++;
                    }
                }
                case '&' -> {
                    if (i + 1 < n && input.charAt(i + 1) == '&') {
                        tokens.add(new Token(TokenType.OP, "&&"));
                        i += 2;
                    } else {
                        throw new BizException(ErrorCode.BAD_REQUEST, "规则表达式中存在非法字符 &");
                    }
                }
                case '|' -> {
                    if (i + 1 < n && input.charAt(i + 1) == '|') {
                        tokens.add(new Token(TokenType.OP, "||"));
                        i += 2;
                    } else {
                        throw new BizException(ErrorCode.BAD_REQUEST, "规则表达式中存在非法字符 |");
                    }
                }
                case '"', '\'' -> {
                    int end = i + 1;
                    StringBuilder sb = new StringBuilder();
                    while (end < n) {
                        char sc = input.charAt(end);
                        if (sc == '\\' && end + 1 < n) {
                            sb.append(input.charAt(end + 1));
                            end += 2;
                            continue;
                        }
                        if (sc == c) {
                            break;
                        }
                        sb.append(sc);
                        end++;
                    }
                    if (end >= n) {
                        throw new BizException(ErrorCode.BAD_REQUEST, "规则表达式存在未闭合的引号");
                    }
                    tokens.add(new Token(TokenType.STRING, sb.toString()));
                    i = end + 1;
                }
                default -> {
                    if (Character.isDigit(c) || (c == '-' && i + 1 < n && Character.isDigit(input.charAt(i + 1)))) {
                        int end = i + 1;
                        while (end < n && (Character.isDigit(input.charAt(end)) || input.charAt(end) == '.')) {
                            end++;
                        }
                        tokens.add(new Token(TokenType.NUMBER, input.substring(i, end)));
                        i = end;
                    } else if (Character.isLetter(c) || c == '_') {
                        int end = i;
                        while (end < n && (Character.isLetterOrDigit(input.charAt(end))
                                || input.charAt(end) == '_' || input.charAt(end) == '.')) {
                            end++;
                        }
                        tokens.add(new Token(TokenType.IDENT, input.substring(i, end)));
                        i = end;
                    } else {
                        throw new BizException(ErrorCode.BAD_REQUEST, "规则表达式存在非法字符: " + c);
                    }
                }
            }
        }
        return tokens;
    }

    private boolean eval(AstNode node, Map<String, Object> ctx) {
        return switch (node) {
            case OrNode or -> or.children().stream().anyMatch(child -> eval(child, ctx));
            case AndNode and -> and.children().stream().allMatch(child -> eval(child, ctx));
            case NotNode not -> !eval(not.child(), ctx);
            case Condition cond -> evalCondition(cond.field(), normalizeOp(cond.operator()), cond.value(), ctx);
        };
    }

    private String normalizeOp(String op) {
        return switch (op.toLowerCase()) {
            case "==", "=" , "eq" -> "EQ";
            case "!=", "ne" -> "NE";
            case ">", "gt" -> "GT";
            case ">=", "ge" -> "GE";
            case "<", "lt" -> "LT";
            case "<=", "le" -> "LE";
            case "in" -> "IN";
            case "not_in" -> "NOT_IN";
            case "contains" -> "CONTAINS";
            case "starts_with" -> "STARTS_WITH";
            case "ends_with" -> "ENDS_WITH";
            case "matches" -> "MATCHES";
            case "exists" -> "EXISTS";
            default -> op.toUpperCase();
        };
    }

    private static final class Parser {

        private final List<Token> tokens;
        private int pos;

        private Parser(List<Token> tokens) {
            this.tokens = tokens;
        }

        private Token peek() {
            return pos < tokens.size() ? tokens.get(pos) : null;
        }

        private Token next() {
            Token token = peek();
            if (token == null) {
                throw new BizException(ErrorCode.BAD_REQUEST, "规则表达式意外结束");
            }
            pos++;
            return token;
        }

        private boolean isWord(String word) {
            Token token = peek();
            return token != null && token.type() == TokenType.IDENT && token.text().equalsIgnoreCase(word);
        }

        private boolean isOp(String op) {
            Token token = peek();
            return token != null && token.type() == TokenType.OP && token.text().equals(op);
        }

        void expectEof() {
            if (peek() != null) {
                throw new BizException(ErrorCode.BAD_REQUEST, "规则表达式存在多余内容: " + peek().text());
            }
        }

        AstNode parseOr() {
            List<AstNode> children = new ArrayList<>();
            children.add(parseAnd());
            while (isOp("||") || isWord("or")) {
                next();
                children.add(parseAnd());
            }
            return children.size() == 1 ? children.get(0) : new OrNode(children);
        }

        private AstNode parseAnd() {
            List<AstNode> children = new ArrayList<>();
            children.add(parseNot());
            while (isOp("&&") || isWord("and")) {
                next();
                children.add(parseNot());
            }
            return children.size() == 1 ? children.get(0) : new AndNode(children);
        }

        private AstNode parseNot() {
            // 前缀 not / ! 一律视为逻辑取反；"not in" 属于条件运算符，在 parseCondition 中处理
            if (isOp("!") || isWord("not")) {
                next();
                return new NotNode(parseNot());
            }
            return parsePrimary();
        }

        private AstNode parsePrimary() {
            Token token = peek();
            if (token == null) {
                throw new BizException(ErrorCode.BAD_REQUEST, "规则表达式意外结束");
            }
            if (token.type() == TokenType.LPAREN) {
                next();
                AstNode inner = parseOr();
                Token close = next();
                if (close.type() != TokenType.RPAREN) {
                    throw new BizException(ErrorCode.BAD_REQUEST, "规则表达式括号不匹配");
                }
                return inner;
            }
            return parseCondition();
        }

        private AstNode parseCondition() {
            Token field = next();
            if (field.type() != TokenType.IDENT) {
                throw new BizException(ErrorCode.BAD_REQUEST, "规则条件必须以字段名开头: " + field.text());
            }
            Token op = next();
            String operator;
            if (op.type() == TokenType.OP) {
                operator = op.text();
            } else if (op.type() == TokenType.IDENT) {
                String word = op.text().toLowerCase();
                switch (word) {
                    case "in", "contains", "starts_with", "ends_with", "matches", "exists" -> operator = word;
                    case "not" -> {
                        Token in = next();
                        if (in.type() != TokenType.IDENT || !in.text().equalsIgnoreCase("in")) {
                            throw new BizException(ErrorCode.BAD_REQUEST, "not 之后必须跟 in");
                        }
                        operator = "not_in";
                    }
                    default -> throw new BizException(ErrorCode.BAD_REQUEST, "不支持的规则运算符: " + op.text());
                }
            } else {
                throw new BizException(ErrorCode.BAD_REQUEST, "规则条件缺少运算符: " + op.text());
            }
            if ("exists".equals(operator)) {
                return new Condition(field.text(), operator, null);
            }
            if ("in".equals(operator) || "not_in".equals(operator)) {
                return new Condition(field.text(), operator, parseList());
            }
            return new Condition(field.text(), operator, parseValue());
        }

        private List<Object> parseList() {
            Token open = next();
            if (open.type() != TokenType.LBRACKET) {
                // 允许 in "a,b,c" 的简写
                if (open.type() == TokenType.STRING) {
                    List<Object> items = new ArrayList<>();
                    for (String part : open.text().split(",")) {
                        items.add(part.trim());
                    }
                    return items;
                }
                throw new BizException(ErrorCode.BAD_REQUEST, "in 运算符后必须是 [值列表]");
            }
            List<Object> items = new ArrayList<>();
            if (peek() != null && peek().type() == TokenType.RBRACKET) {
                next();
                return items;
            }
            while (true) {
                items.add(parseValue());
                Token token = next();
                if (token.type() == TokenType.RBRACKET) {
                    return items;
                }
                if (token.type() != TokenType.COMMA) {
                    throw new BizException(ErrorCode.BAD_REQUEST, "值列表分隔符非法: " + token.text());
                }
            }
        }

        private Object parseValue() {
            Token token = next();
            return switch (token.type()) {
                case STRING -> token.text();
                case NUMBER -> new BigDecimal(token.text());
                case IDENT -> switch (token.text().toLowerCase()) {
                    case "true" -> Boolean.TRUE;
                    case "false" -> Boolean.FALSE;
                    case "null" -> null;
                    default -> token.text();
                };
                default -> throw new BizException(ErrorCode.BAD_REQUEST, "规则值非法: " + token.text());
            };
        }
    }
}
