package com.nexusiam.policy.dsl;

import java.util.ArrayList;
import java.util.List;
import java.util.Map;

/**
 * 策略 DSL 词法分析器。手写实现，产出带行列号的 Token 流，
 * 非法字符不会中断扫描，而是累积成错误列表一次性返回。
 */
public final class PolicyLexer {

    private static final Map<String, TokenType> KEYWORDS = Map.ofEntries(
            Map.entry("and", TokenType.AND),
            Map.entry("or", TokenType.OR),
            Map.entry("not", TokenType.NOT),
            Map.entry("in", TokenType.IN),
            Map.entry("contains", TokenType.CONTAINS),
            Map.entry("containsany", TokenType.CONTAINS_ANY),
            Map.entry("containsall", TokenType.CONTAINS_ALL),
            Map.entry("matches", TokenType.MATCHES),
            Map.entry("between", TokenType.BETWEEN),
            Map.entry("cidr", TokenType.CIDR),
            Map.entry("true", TokenType.TRUE),
            Map.entry("false", TokenType.FALSE),
            Map.entry("null", TokenType.NULL)
    );

    private final String source;
    private final List<DslError> errors = new ArrayList<>();
    private int pos;
    private int line = 1;
    private int column = 1;
    private Token previous;

    public PolicyLexer(String source) {
        this.source = source == null ? "" : source.replace("\r\n", "\n").replace('\r', '\n');
    }

    public List<DslError> errors() {
        return errors;
    }

    public List<Token> tokenize() {
        List<Token> tokens = new ArrayList<>();
        while (pos < source.length()) {
            char c = source.charAt(pos);
            if (c == '\n') {
                advance();
                continue;
            }
            if (Character.isWhitespace(c)) {
                advance();
                continue;
            }
            if (c == '#' || (c == '/' && peek(1) == '/')) {
                skipLineComment();
                continue;
            }
            if (c == '/' && peek(1) == '*') {
                skipBlockComment();
                continue;
            }
            Token token = nextToken();
            if (token != null) {
                tokens.add(token);
                previous = token;
            }
        }
        tokens.add(new Token(TokenType.EOF, "", null, line, column));
        if (!errors.isEmpty()) {
            throw new PolicySyntaxException(errors);
        }
        return tokens;
    }

    private Token nextToken() {
        int startLine = line;
        int startColumn = column;
        char c = source.charAt(pos);

        if (c == '"' || c == '\'') {
            return readString(c, startLine, startColumn);
        }
        if (Character.isDigit(c)) {
            return readNumber(startLine, startColumn);
        }
        if (isIdentStart(c)) {
            return readIdentOrKeyword(startLine, startColumn);
        }

        char n = peek(1);
        switch (c) {
            case '.' -> {
                advance();
                return new Token(TokenType.DOT, ".", null, startLine, startColumn);
            }
            case ',' -> {
                advance();
                return new Token(TokenType.COMMA, ",", null, startLine, startColumn);
            }
            case ':' -> {
                advance();
                return new Token(TokenType.COLON, ":", null, startLine, startColumn);
            }
            case '{' -> {
                advance();
                return new Token(TokenType.LBRACE, "{", null, startLine, startColumn);
            }
            case '}' -> {
                advance();
                return new Token(TokenType.RBRACE, "}", null, startLine, startColumn);
            }
            case '[' -> {
                advance();
                return new Token(TokenType.LBRACK, "[", null, startLine, startColumn);
            }
            case ']' -> {
                advance();
                return new Token(TokenType.RBRACK, "]", null, startLine, startColumn);
            }
            case '(' -> {
                advance();
                return new Token(TokenType.LPAREN, "(", null, startLine, startColumn);
            }
            case ')' -> {
                advance();
                return new Token(TokenType.RPAREN, ")", null, startLine, startColumn);
            }
            case '=' -> {
                if (n == '=') {
                    advance();
                    advance();
                    return new Token(TokenType.EQ, "==", null, startLine, startColumn);
                }
                advance();
                return new Token(TokenType.ASSIGN, "=", null, startLine, startColumn);
            }
            case '!' -> {
                if (n == '=') {
                    advance();
                    advance();
                    return new Token(TokenType.NE, "!=", null, startLine, startColumn);
                }
                advance();
                return new Token(TokenType.NOT, "!", null, startLine, startColumn);
            }
            case '>' -> {
                if (n == '=') {
                    advance();
                    advance();
                    return new Token(TokenType.GE, ">=", null, startLine, startColumn);
                }
                advance();
                return new Token(TokenType.GT, ">", null, startLine, startColumn);
            }
            case '<' -> {
                if (n == '=') {
                    advance();
                    advance();
                    return new Token(TokenType.LE, "<=", null, startLine, startColumn);
                }
                if (n == '>') {
                    advance();
                    advance();
                    return new Token(TokenType.NE, "<>", null, startLine, startColumn);
                }
                advance();
                return new Token(TokenType.LT, "<", null, startLine, startColumn);
            }
            case '&' -> {
                if (n == '&') {
                    advance();
                    advance();
                    return new Token(TokenType.AND, "&&", null, startLine, startColumn);
                }
                break;
            }
            case '|' -> {
                if (n == '|') {
                    advance();
                    advance();
                    return new Token(TokenType.OR, "||", null, startLine, startColumn);
                }
                break;
            }
            case '-' -> {
                advance();
                return new Token(TokenType.MINUS, "-", null, startLine, startColumn);
            }
            default -> {
            }
        }
        errors.add(DslError.error(startLine, startColumn, "无法识别的字符 '" + c + "'"));
        advance();
        return null;
    }

    private Token readString(char quote, int startLine, int startColumn) {
        advance();
        StringBuilder raw = new StringBuilder();
        StringBuilder display = new StringBuilder();
        boolean closed = false;
        while (pos < source.length()) {
            char c = source.charAt(pos);
            if (c == '\\' && pos + 1 < source.length()) {
                char esc = source.charAt(pos + 1);
                String decoded = switch (esc) {
                    case 'n' -> "\n";
                    case 't' -> "\t";
                    case 'r' -> "\r";
                    case 'b' -> "\b";
                    case 'f' -> "\f";
                    case '\\' -> "\\";
                    case '"' -> "\"";
                    case '\'' -> "'";
                    default -> String.valueOf(esc);
                };
                raw.append(decoded);
                display.append('\\').append(esc);
                advance();
                advance();
                continue;
            }
            if (c == quote) {
                advance();
                closed = true;
                break;
            }
            raw.append(c);
            display.append(c);
            advance();
        }
        if (!closed) {
            errors.add(DslError.error(startLine, startColumn, "字符串字面量缺少结束引号 " + quote));
        }
        return new Token(TokenType.STRING, display.toString(), raw.toString(), startLine, startColumn);
    }

    private Token readNumber(int startLine, int startColumn) {
        StringBuilder sb = new StringBuilder();
        boolean decimal = false;
        while (pos < source.length()) {
            char c = source.charAt(pos);
            if (Character.isDigit(c)) {
                sb.append(c);
                advance();
            } else if (c == '.' && !decimal && Character.isDigit(peek(1))) {
                decimal = true;
                sb.append(c);
                advance();
            } else {
                break;
            }
        }
        String text = sb.toString();
        Object value = decimal ? Double.valueOf(text) : Long.valueOf(text);
        return new Token(TokenType.NUMBER, text, value, startLine, startColumn);
    }

    private Token readIdentOrKeyword(int startLine, int startColumn) {
        StringBuilder sb = new StringBuilder();
        while (pos < source.length() && isIdentPart(source.charAt(pos))) {
            sb.append(source.charAt(pos));
            advance();
        }
        String text = sb.toString();
        boolean afterDot = previous != null && previous.type() == TokenType.DOT;
        if (!afterDot) {
            TokenType keyword = KEYWORDS.get(text.toLowerCase(java.util.Locale.ROOT));
            if (keyword != null) {
                Object value = switch (keyword) {
                    case TRUE -> Boolean.TRUE;
                    case FALSE -> Boolean.FALSE;
                    default -> null;
                };
                return new Token(keyword, text, value, startLine, startColumn);
            }
        }
        return new Token(TokenType.IDENT, text, text, startLine, startColumn);
    }

    private void skipLineComment() {
        while (pos < source.length() && source.charAt(pos) != '\n') {
            advance();
        }
    }

    private void skipBlockComment() {
        int startLine = line;
        int startColumn = column;
        advance();
        advance();
        while (pos < source.length()) {
            if (source.charAt(pos) == '*' && peek(1) == '/') {
                advance();
                advance();
                return;
            }
            advance();
        }
        errors.add(DslError.error(startLine, startColumn, "块注释 /* 未闭合"));
    }

    private boolean isIdentStart(char c) {
        return Character.isLetter(c) || c == '_' || c == '$';
    }

    private boolean isIdentPart(char c) {
        return Character.isLetterOrDigit(c) || c == '_' || c == '$';
    }

    private char peek(int offset) {
        int idx = pos + offset;
        return idx < source.length() ? source.charAt(idx) : '\0';
    }

    private void advance() {
        if (pos >= source.length()) {
            return;
        }
        if (source.charAt(pos) == '\n') {
            line++;
            column = 1;
        } else {
            column++;
        }
        pos++;
    }
}
