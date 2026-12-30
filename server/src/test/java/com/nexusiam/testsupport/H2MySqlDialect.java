package com.nexusiam.testsupport;

import java.util.ArrayList;
import java.util.List;
import java.util.Locale;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * 把 MySQL 的 {@code DATE_ADD / DATE_SUB(x, INTERVAL n UNIT)} 改写成 H2 的 {@code DATEADD('UNIT', n, x)}。
 *
 * <p>{@code FIND_IN_SET} 与 {@code JSON_EXTRACT} 是函数调用，可用 H2 同名别名顶替；
 * {@code INTERVAL n DAY} 是 MySQL <b>语法</b>，H2 解析器在 {@code DATE_ADD(x, INTERVAL ...)} 里看到
 * {@code INTERVAL} 即报语法错，别名无法解决。本仓 10 处用到它（访问复核、目录复核、一次性令牌清理、
 * 用户组同步、NHI 密钥轮换）。
 *
 * <p>改写只能落在 SQL 文本层：MyBatis 的 {@code apply(...)} 已把片段拼进最终 SQL，上游没有可替换的
 * 对象。因此按括号配对扫描，只动 {@code date_add(} / {@code date_sub(} 两个词，其余字节不改；
 * 只有函数名紧跟左括号才命中，注释、字符串字面量与列名里的同名词不受影响。</p>
 *
 * <p>生产不走这里：{@link H2MySqlDialectDataSource} 只在测试的内置库上包一层代理。</p>
 */
final class H2MySqlDialect {

    private static final Pattern INTERVAL_ARGUMENT =
            Pattern.compile("(?is)^interval\\s+(.+?)\\s+(day|hour|minute|second|month|year|week)$");

    private H2MySqlDialect() {
    }

    static String rewrite(String sql) {
        if (sql == null || sql.isEmpty()) {
            return sql;
        }
        String lower = sql.toLowerCase(Locale.ROOT);
        if (!lower.contains("date_add(") && !lower.contains("date_sub(")) {
            return sql;
        }
        StringBuilder out = new StringBuilder(sql.length() + 32);
        int cursor = 0;
        while (true) {
            int at = nextFunction(lower, cursor);
            if (at < 0) {
                out.append(sql, cursor, sql.length());
                break;
            }
            int open = lower.indexOf('(', at);
            int close = matchingParen(sql, open);
            if (close < 0) {
                // 括号不配对：原样保留，让数据库把真正的问题报出来
                out.append(sql, cursor, sql.length());
                break;
            }
            out.append(sql, cursor, at);
            boolean subtract = lower.startsWith("date_sub(", at);
            String rewritten = rewriteCall(sql.substring(open + 1, close), subtract);
            out.append(rewritten != null ? rewritten : sql.substring(at, close + 1));
            cursor = close + 1;
        }
        return out.toString();
    }

    /** 找下一个右侧紧跟左括号的 {@code date_add} / {@code date_sub}（且前面不是标识符字符）。 */
    private static int nextFunction(String lower, int from) {
        int add = lower.indexOf("date_add(", from);
        int sub = lower.indexOf("date_sub(", from);
        int at = add < 0 ? sub : (sub < 0 ? add : Math.min(add, sub));
        if (at < 0) {
            return -1;
        }
        if (at > 0 && isIdentifierChar(lower.charAt(at - 1))) {
            return nextFunction(lower, at + 1);
        }
        return at;
    }

    private static boolean isIdentifierChar(char c) {
        return Character.isLetterOrDigit(c) || c == '_' || c == '$' || c == '.';
    }

    private static int matchingParen(String sql, int open) {
        int depth = 0;
        char quote = 0;
        for (int i = open; i < sql.length(); i++) {
            char c = sql.charAt(i);
            if (quote != 0) {
                if (c == quote) {
                    quote = 0;
                }
                continue;
            }
            if (c == '\'' || c == '"' || c == '`') {
                quote = c;
            } else if (c == '(') {
                depth++;
            } else if (c == ')') {
                depth--;
                if (depth == 0) {
                    return i;
                }
            }
        }
        return -1;
    }

    /** {@code base, INTERVAL n UNIT} → {@code DATEADD('UNIT', n, base)}；不认识的形式返回 null（原样保留）。 */
    private static String rewriteCall(String arguments, boolean subtract) {
        List<String> parts = splitTopLevel(arguments);
        if (parts.size() != 2) {
            return null;
        }
        String base = parts.get(0).trim();
        Matcher matcher = INTERVAL_ARGUMENT.matcher(parts.get(1).trim());
        if (base.isEmpty() || !matcher.matches()) {
            return null;
        }
        String amount = matcher.group(1).trim();
        String unit = matcher.group(2).toUpperCase(Locale.ROOT);
        if (subtract) {
            // 写成 -(x) 而不是 -x：amount 可能是列名或带别名的表达式，括号保证优先级不出错
            amount = "-(" + amount + ")";
        }
        return "DATEADD('" + unit + "', " + amount + ", " + base + ")";
    }

    /** 只在最外层按逗号切；{@code COALESCE(a, b)} 这类嵌套逗号不算分隔符。 */
    private static List<String> splitTopLevel(String text) {
        List<String> parts = new ArrayList<>(2);
        int depth = 0;
        char quote = 0;
        int start = 0;
        for (int i = 0; i < text.length(); i++) {
            char c = text.charAt(i);
            if (quote != 0) {
                if (c == quote) {
                    quote = 0;
                }
                continue;
            }
            if (c == '\'' || c == '"' || c == '`') {
                quote = c;
            } else if (c == '(') {
                depth++;
            } else if (c == ')') {
                depth--;
            } else if (c == ',' && depth == 0) {
                parts.add(text.substring(start, i));
                start = i + 1;
            }
        }
        parts.add(text.substring(start));
        return parts;
    }
}
