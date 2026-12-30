package com.nexusiam.bootstrap;

import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.boot.ApplicationArguments;
import org.springframework.boot.ApplicationRunner;
import org.springframework.core.annotation.Order;
import org.springframework.core.env.Environment;
import org.springframework.core.io.Resource;
import org.springframework.core.io.support.PathMatchingResourcePatternResolver;
import org.springframework.boot.context.properties.bind.Bindable;
import org.springframework.boot.context.properties.bind.Binder;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.stereotype.Component;

import java.io.IOException;
import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * 存量库列保障：使新增列在已安装的库上同样存在。
 *
 * <p>schema 脚本一律 {@code CREATE TABLE IF NOT EXISTS}，纯净库建表即取得全部列，但<b>已存在的表
 * 不会被脚本改动</b>，新增列在存量库上永久缺失。表现不是启动失败，而是运行期 {@code bad SQL grammar}
 * （写入该列的 INSERT 全部失败）。
 *
 * <p>不引入版本化迁移框架，而是<b>以 schema 文件自身为期望列的唯一真值</b>：解析每张表的列定义，
 * 与 {@code information_schema} 比对，只补缺失的列。纯净库与存量库读同一份 DDL，不会产生不一致，
 * 向 schema 增加列即自动覆盖，无需维护第二份清单。
 *
 * <p>操作范围严格受限：只 {@code ADD COLUMN}，不改类型、不删列、不动索引与数据。补列失败（例如应用账号
 * 没有 ALTER 权限）只记 ERROR 并附上手工 SQL，不阻断启动，保留登录排查的条件。
 *
 * <p>顺序早于 {@link DataBootstrap}（{@code @Order(10)}）：播种本身会写入这些列。</p>
 */
@Slf4j
@Component
@Order(5)
@RequiredArgsConstructor
public class SchemaBootstrap implements ApplicationRunner {

    private static final Pattern CREATE_TABLE =
            Pattern.compile("CREATE\\s+TABLE\\s+IF\\s+NOT\\s+EXISTS\\s+`?([A-Za-z0-9_]+)`?\\s*\\(",
                    Pattern.CASE_INSENSITIVE);

    /** 表体里这些行是键与约束，不是列。 */
    private static final Pattern KEY_LINE = Pattern.compile(
            "^(PRIMARY\\s+KEY|UNIQUE\\s+KEY|UNIQUE|KEY|INDEX|FULLTEXT|SPATIAL|CONSTRAINT|FOREIGN\\s+KEY|CHECK)\\b",
            Pattern.CASE_INSENSITIVE);

    private static final Pattern COLUMN_LINE =
            Pattern.compile("^`?([A-Za-z_][A-Za-z0-9_]*)`?\\s+(\\S.*)$", Pattern.DOTALL);

    private static final Pattern NOT_NULL = Pattern.compile("\\bNOT\\s+NULL\\b", Pattern.CASE_INSENSITIVE);
    private static final Pattern HAS_DEFAULT = Pattern.compile("\\bDEFAULT\\b", Pattern.CASE_INSENSITIVE);
    private static final Pattern AUTO_INCREMENT = Pattern.compile("\\bAUTO_INCREMENT\\b", Pattern.CASE_INSENSITIVE);

    private final JdbcTemplate jdbcTemplate;
    private final Environment environment;

    /** 一张表的期望列：列名（小写）→ 原始定义片段。保持 DDL 里的顺序，便于日志对照。包内可见只为单测。 */
    record ExpectedColumn(String table, String column, String definition) {
    }

    @Override
    public void run(ApplicationArguments args) {
        List<ExpectedColumn> expected;
        try {
            expected = parseExpectedColumns();
        } catch (IOException ex) {
            log.error("读取 schema 脚本失败，跳过存量库列保障：{}", ex.getMessage());
            return;
        }
        if (expected.isEmpty()) {
            return;
        }

        Map<String, Set<String>> actual = actualColumns();
        if (actual.isEmpty()) {
            log.warn("information_schema 读不到任何表，跳过存量库列保障");
            return;
        }

        int added = 0;
        int skipped = 0;
        for (ExpectedColumn col : expected) {
            Set<String> columns = actual.get(col.table());
            if (columns == null) {
                // 表不存在：建表脚本会按完整 DDL 建出来，这里不介入。
                continue;
            }
            if (columns.contains(col.column())) {
                continue;
            }
            String ddl = "ALTER TABLE " + col.table() + " ADD COLUMN " + col.column() + " " + col.definition();
            if (!safeToAdd(col.definition())) {
                log.error("存量库缺列 {}.{}，但该列 NOT NULL 且无 DEFAULT，无法安全自动补加。请手工处理：{}",
                        col.table(), col.column(), ddl);
                skipped++;
                continue;
            }
            try {
                jdbcTemplate.execute(ddl);
                columns.add(col.column());
                added++;
                log.info("存量库补列 {}.{}", col.table(), col.column());
            } catch (RuntimeException ex) {
                log.error("存量库补列 {}.{} 失败（应用账号可能没有 ALTER 权限）。请手工执行：{} —— 原因：{}",
                        col.table(), col.column(), ddl, ex.getMessage());
                skipped++;
            }
        }

        if (added == 0 && skipped == 0) {
            log.debug("存量库列保障：{} 个期望列全部就位", expected.size());
        } else {
            log.info("存量库列保障完成：补齐 {} 列，跳过 {} 列", added, skipped);
        }
    }

    /**
     * 能否安全地补到一张可能已有数据的表上。可空列与带 DEFAULT 的列由 MySQL 自行填充既有行；
     * 自增列无法补加；NOT NULL 且无 DEFAULT 的列在严格模式下补加会失败或写入隐式零值，一律交人工。
     * static 且包内可见只为单测直接调用，不依赖实例状态。
     */
    static boolean safeToAdd(String definition) {
        if (AUTO_INCREMENT.matcher(definition).find()) {
            return false;
        }
        return !NOT_NULL.matcher(definition).find() || HAS_DEFAULT.matcher(definition).find();
    }

    /** 库里实际存在的表与列，全部小写归一（列名在 MySQL 里大小写不敏感）。 */
    private Map<String, Set<String>> actualColumns() {
        Map<String, Set<String>> out = new LinkedHashMap<>();
        try {
            jdbcTemplate.query(
                    "SELECT TABLE_NAME, COLUMN_NAME FROM information_schema.COLUMNS WHERE TABLE_SCHEMA = DATABASE()",
                    rs -> {
                        out.computeIfAbsent(rs.getString(1).toLowerCase(Locale.ROOT), k -> new LinkedHashSet<>())
                                .add(rs.getString(2).toLowerCase(Locale.ROOT));
                    });
        } catch (RuntimeException ex) {
            log.error("读取 information_schema 失败，跳过存量库列保障：{}", ex.getMessage());
            return Collections.emptyMap();
        }
        return out;
    }

    /**
     * 期望列取自 {@code spring.sql.init.schema-locations}，与纯净库建表同一份清单，不另立配置。
     * 读不到该配置时回落到目录扫描。
     */
    private List<ExpectedColumn> parseExpectedColumns() throws IOException {
        List<String> locations = Binder.get(environment)
                .bind("spring.sql.init.schema-locations", Bindable.listOf(String.class))
                .orElseGet(() -> List.of("classpath*:db/schema/*.sql"));
        PathMatchingResourcePatternResolver resolver = new PathMatchingResourcePatternResolver();
        List<ExpectedColumn> out = new ArrayList<>();
        Set<String> seen = new LinkedHashSet<>();
        for (String location : locations) {
            for (Resource resource : resolver.getResources(location)) {
                if (!resource.exists()) {
                    continue;
                }
                String sql;
                try (InputStream in = resource.getInputStream()) {
                    sql = new String(in.readAllBytes(), StandardCharsets.UTF_8);
                }
                for (ExpectedColumn col : parseScript(sql)) {
                    if (seen.add(col.table() + "." + col.column())) {
                        out.add(col);
                    }
                }
            }
        }
        return out;
    }

    /** 解析一份 schema 脚本里的全部列定义。 */
    static List<ExpectedColumn> parseScript(String rawSql) {
        String sql = stripComments(rawSql);
        List<ExpectedColumn> out = new ArrayList<>();
        Matcher matcher = CREATE_TABLE.matcher(sql);
        while (matcher.find()) {
            String table = matcher.group(1).toLowerCase(Locale.ROOT);
            int open = sql.indexOf('(', matcher.end() - 1);
            int close = matchingParen(sql, open);
            if (close < 0) {
                continue;
            }
            for (String part : splitTopLevel(sql.substring(open + 1, close))) {
                String line = part.trim();
                if (line.isEmpty() || KEY_LINE.matcher(line).find()) {
                    continue;
                }
                Matcher column = COLUMN_LINE.matcher(line);
                if (!column.matches()) {
                    continue;
                }
                String name = column.group(1).toLowerCase(Locale.ROOT);
                String definition = column.group(2).trim().replaceAll("\\s+", " ");
                out.add(new ExpectedColumn(table, name, definition));
            }
        }
        return out;
    }

    /**
     * 去掉 {@code --} 行注释与块注释，但<b>不动字符串字面量里的内容</b>：列注释里出现 {@code --}
     * 或 {@code /*} 是正常文案。
     */
    private static String stripComments(String sql) {
        StringBuilder out = new StringBuilder(sql.length());
        boolean quoted = false;
        for (int i = 0; i < sql.length(); i++) {
            char ch = sql.charAt(i);
            if (quoted) {
                out.append(ch);
                if (ch == '\'') {
                    if (i + 1 < sql.length() && sql.charAt(i + 1) == '\'') {
                        out.append('\'');
                        i++;
                    } else {
                        quoted = false;
                    }
                }
                continue;
            }
            if (ch == '\'') {
                quoted = true;
                out.append(ch);
                continue;
            }
            if (ch == '-' && i + 1 < sql.length() && sql.charAt(i + 1) == '-') {
                while (i < sql.length() && sql.charAt(i) != '\n') {
                    i++;
                }
                out.append('\n');
                continue;
            }
            if (ch == '/' && i + 1 < sql.length() && sql.charAt(i + 1) == '*') {
                int end = sql.indexOf("*/", i + 2);
                i = end < 0 ? sql.length() : end + 1;
                out.append(' ');
                continue;
            }
            out.append(ch);
        }
        return out.toString();
    }

    /** 与 {@code open} 处左括号配对的右括号下标，跳过字符串字面量。 */
    private static int matchingParen(String sql, int open) {
        int depth = 0;
        boolean quoted = false;
        for (int i = open; i < sql.length(); i++) {
            char ch = sql.charAt(i);
            if (quoted) {
                if (ch == '\'') {
                    if (i + 1 < sql.length() && sql.charAt(i + 1) == '\'') {
                        i++;
                    } else {
                        quoted = false;
                    }
                }
                continue;
            }
            if (ch == '\'') {
                quoted = true;
            } else if (ch == '(') {
                depth++;
            } else if (ch == ')') {
                depth--;
                if (depth == 0) {
                    return i;
                }
            }
        }
        return -1;
    }

    /** 按顶层逗号切分表体：括号内（类型精度、函数索引）与字符串内的逗号不算分隔。 */
    private static List<String> splitTopLevel(String body) {
        List<String> out = new ArrayList<>();
        StringBuilder buf = new StringBuilder();
        int depth = 0;
        boolean quoted = false;
        for (int i = 0; i < body.length(); i++) {
            char ch = body.charAt(i);
            if (quoted) {
                buf.append(ch);
                if (ch == '\'') {
                    if (i + 1 < body.length() && body.charAt(i + 1) == '\'') {
                        buf.append('\'');
                        i++;
                    } else {
                        quoted = false;
                    }
                }
                continue;
            }
            if (ch == '\'') {
                quoted = true;
                buf.append(ch);
            } else if (ch == '(') {
                depth++;
                buf.append(ch);
            } else if (ch == ')') {
                depth--;
                buf.append(ch);
            } else if (ch == ',' && depth == 0) {
                out.add(buf.toString());
                buf.setLength(0);
            } else {
                buf.append(ch);
            }
        }
        if (!buf.isEmpty()) {
            out.add(buf.toString());
        }
        return out;
    }
}