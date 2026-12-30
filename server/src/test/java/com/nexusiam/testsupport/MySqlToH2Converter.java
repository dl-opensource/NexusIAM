package com.nexusiam.testsupport;

import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * 把 {@code db/schema/*.sql} 里那份 MySQL DDL 就地翻译成 H2（{@code MODE=MySQL}）能执行的等价 DDL。
 *
 * <p>采用运行时翻译而不是另写一份 H2 建表脚本：两份 DDL 会漂移成「生产有一列、测试库没有」，
 * 且只有测试点到那条 SQL 时才报错。唯一事实源仍是 {@code db/schema}，方言差异在这里补。
 * 规则只覆盖本仓 DDL 实际用到的四种写法，不做通用 SQL 翻译器：</p>
 * <ol>
 *   <li><b>表选项</b>：去掉 {@code ENGINE=InnoDB} 与 {@code DEFAULT CHARSET=utf8mb4}（H2 没有这两项，
 *       留着就是语法错误）。</li>
 *   <li><b>列类型</b>：{@code JSON → TEXT}、{@code MEDIUMTEXT/LONGTEXT → TEXT}、{@code MEDIUMBLOB/LONGBLOB → BLOB}、
 *       去掉 {@code UNSIGNED}。
 *       <p>JSON 必须降成 TEXT：H2 的 JSON 列写入字符串时把整段文本当成一个 JSON <b>字符串值</b>，
 *       读出来是带外层引号与转义的 {@code "{\"k\":1}"}，而 MySQL 读出 {@code {"k":1}}，
 *       会让所有 {@code attributes}/{@code extra} 的读取方出错。降成 TEXT 后读写都是原样文本，
 *       与 MySQL 侧应用代码用法一致。</p></li>
 *   <li><b>前缀索引</b>：{@code KEY idx_x (col(191)) → KEY idx_x (col)}。H2 不支持索引前缀长度；
 *       这几处都是 TEXT/VARCHAR(512+) 上的前缀，去掉长度只是让索引变大，语义不变。</li>
 *   <li><b>函数唯一索引</b>：{@code UNIQUE KEY uk (a, b, (IF(deleted = 0, 0, NULL)))} 这类写法 H2 不认
 *       （索引里不允许表达式）。改写成「计算列 + 普通唯一键」：
 *       <pre>
 *   __alive TINYINT GENERATED ALWAYS AS (CASE WHEN deleted = 0 THEN 0 ELSE NULL END),
 *   UNIQUE KEY uk (a, b, __alive)
 *       </pre>
 *       语义完全一致：H2 的唯一索引同样把 NULL 视为互不相同，于是墓碑行（{@code deleted <> 0}）
 *       彼此不冲突、可以有任意多条，而在用行的 {@code __alive} 恒为 0，唯一性照常强制。
 *       表达式按「首次出现顺序」命名 {@code __alive} / {@code __alive2}，因此
 *       {@code (IF(is_default = 1 AND deleted = 0, 1, NULL))} 这种第二种表达式也能各得其所。</li>
 * </ol>
 *
 * <p>多出来的计算列只存在于测试的内置库里：MyBatis-Plus 的插入/更新都带显式列名，
 * 读取也按实体字段映射，多一列不影响任何映射。生产库没有这一列。</p>
 */
final class MySqlToH2Converter {

    /** 列定义行：{@code     attributes JSON DEFAULT NULL}，只认行首「列名 + 类型」的位置。 */
    private static final Pattern JSON_COLUMN = Pattern.compile("(?im)^([ \\t]*`?\\w+`?[ \\t]+)JSON(?=[ \\t]|,|$)");
    private static final Pattern INDEX_PREFIX_LENGTH = Pattern.compile("(\\w+)[ \\t]*\\([ \\t]*\\d+[ \\t]*\\)");
    private static final Pattern FUNCTIONAL_INDEX = Pattern.compile("\\(IF\\(([^()]+?),[ \\t]*([^,()]+?),[ \\t]*NULL\\)\\)");

    private static final String ALIVE_COLUMN = "__alive";

    private MySqlToH2Converter() {
    }

    /** 转换一个完整的 DDL 文件。 */
    static String convert(String sql) {
        if (sql == null || sql.isBlank()) {
            return sql;
        }
        String text = sql.replace("\r\n", "\n").replace('\r', '\n');
        if (!text.isEmpty() && text.charAt(0) == '\uFEFF') {
            text = text.substring(1);
        }
        text = JSON_COLUMN.matcher(text).replaceAll("$1TEXT");
        text = text.replace("MEDIUMTEXT", "TEXT")
                .replace("LONGTEXT", "TEXT")
                .replace("MEDIUMBLOB", "BLOB")
                .replace("LONGBLOB", "BLOB")
                .replace(" UNSIGNED", "")
                .replace("ENGINE=InnoDB DEFAULT CHARSET=utf8mb4", "")
                .replace(" DEFAULT CHARSET=utf8mb4", "");
        return convertCreateBlocks(text);
    }

    /**
     * 逐条 CREATE TABLE 处理：前缀索引去长度、函数索引换计算列。
     *
     * <p>按「行首 CREATE TABLE 到行首右括号」切块，而不是按分号切：本仓的建表语句里不会出现分号，
     * 但注释与列注释里会有各种标点，行首匹配比语句解析稳。</p>
     */
    private static String convertCreateBlocks(String text) {
        String[] lines = text.split("\n", -1);
        List<String> out = new ArrayList<>(lines.length + 16);
        List<String> block = null;
        for (String line : lines) {
            if (block == null && line.trim().toUpperCase(Locale.ROOT).startsWith("CREATE TABLE")) {
                block = new ArrayList<>();
            }
            if (block == null) {
                out.add(line);
                continue;
            }
            block.add(stripIndexPrefixLength(line));
            if (line.startsWith(")")) {
                out.addAll(convertBlock(block));
                block = null;
            }
        }
        if (block != null) {
            // 文件在 CREATE TABLE 中途结束：原样吐回去，让 H2 用一条清楚的语法错误把问题暴露出来
            out.addAll(block);
        }
        return String.join("\n", out);
    }

    private static String stripIndexPrefixLength(String line) {
        String trimmed = line.trim().toUpperCase(Locale.ROOT);
        if (!(trimmed.startsWith("KEY ") || trimmed.startsWith("UNIQUE KEY ")
                || trimmed.startsWith("PRIMARY KEY ") || trimmed.startsWith("INDEX "))) {
            return line;
        }
        return INDEX_PREFIX_LENGTH.matcher(line).replaceAll("$1");
    }

    private static List<String> convertBlock(List<String> block) {
        String joined = String.join("\n", block);
        Map<String, String> columns = new LinkedHashMap<>();
        Matcher matcher = FUNCTIONAL_INDEX.matcher(joined);
        StringBuilder rewritten = new StringBuilder();
        while (matcher.find()) {
            String expression = matcher.group(1).trim();
            String value = matcher.group(2).trim();
            String column = columns.computeIfAbsent(expression,
                    key -> columns.isEmpty() ? ALIVE_COLUMN : ALIVE_COLUMN + (columns.size() + 1));
            matcher.appendReplacement(rewritten, Matcher.quoteReplacement(column));
            columns.put(expression, column);
            columns.put("__value_of:" + expression, value);
        }
        matcher.appendTail(rewritten);
        if (columns.isEmpty()) {
            return block;
        }
        List<String> lines = List.of(rewritten.toString().split("\n", -1));
        List<String> result = new ArrayList<>(lines.size() + columns.size());
        boolean inserted = false;
        for (String line : lines) {
            if (!inserted && line.trim().toUpperCase(Locale.ROOT).startsWith("PRIMARY KEY")) {
                result.addAll(aliveColumns(columns));
                inserted = true;
            }
            result.add(line);
        }
        if (!inserted) {
            // 没有主键的表：计算列放到最后一个列定义之后也合法，但本仓 DDL 全部有 PRIMARY KEY，
            // 走到这里说明 DDL 变了，直接在块尾补上仍然比丢掉唯一约束好
            int before = result.size() - 1;
            result.addAll(Math.max(0, before), aliveColumns(columns));
        }
        return result;
    }

    private static List<String> aliveColumns(Map<String, String> columns) {
        List<String> defs = new ArrayList<>();
        for (Map.Entry<String, String> entry : columns.entrySet()) {
            if (entry.getKey().startsWith("__value_of:")) {
                continue;
            }
            String expression = entry.getKey();
            String value = columns.get("__value_of:" + expression);
            defs.add("    " + entry.getValue() + " TINYINT GENERATED ALWAYS AS (CASE WHEN "
                    + expression + " THEN " + value + " ELSE NULL END),");
        }
        return defs;
    }
}
