package com.nexusiam.bootstrap;

import com.nexusiam.bootstrap.SchemaBootstrap.ExpectedColumn;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.springframework.core.io.Resource;
import org.springframework.core.io.support.PathMatchingResourcePatternResolver;

import java.io.IOException;
import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.HashSet;
import java.util.List;
import java.util.Set;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * 存量库列保障的解析契约。
 *
 * <p>纯净库不执行任何操作、存量库执行 ALTER，两条路径都需要 MySQL，不在单测中实际执行。易错点在
 * <b>解析</b>：期望列的唯一真值是 schema DDL 自身，漏解析一列会使该列在存量库上永久缺失，表现为
 * 运行期 bad SQL grammar 而非启动失败。因此用真实的 10 份 schema 脚本固定表数与列数，
 * 并单独覆盖若干易错语法。</p>
 */
class SchemaBootstrapTest {

    private static List<ExpectedColumn> parseRealSchema() throws IOException {
        List<ExpectedColumn> out = new ArrayList<>();
        for (Resource resource : new PathMatchingResourcePatternResolver().getResources("classpath*:db/schema/*.sql")) {
            try (InputStream in = resource.getInputStream()) {
                out.addAll(SchemaBootstrap.parseScript(new String(in.readAllBytes(), StandardCharsets.UTF_8)));
            }
        }
        return out;
    }

    @Test
    @DisplayName("真实 schema 脚本解析出全部表与列，无重复、无空定义")
    void realSchemaParsesCompletely() throws IOException {
        List<ExpectedColumn> columns = parseRealSchema();
        Set<String> tables = new HashSet<>();
        Set<String> keys = new HashSet<>();
        for (ExpectedColumn col : columns) {
            tables.add(col.table());
            assertTrue(keys.add(col.table() + "." + col.column()), "重复解析出 " + col.table() + "." + col.column());
            assertFalse(col.definition().isBlank(), col.table() + "." + col.column() + " 的定义为空");
            assertFalse(col.definition().contains("\n"), "定义应当已归一成单行");
        }
        // 计数变化表示 schema 增删了表或列：该断言失败时须确认为有意改动，而非解析退化
        assertEquals(89, tables.size(), "schema 表数已变更");
        assertEquals(1668, columns.size(), "schema 列数已变更");
    }

    @Test
    @DisplayName("本次新增的 theme_preset 在期望列里——存量库靠它补列")
    void themePresetIsAmongTheExpectedColumns() throws IOException {
        ExpectedColumn preset = parseRealSchema().stream()
                .filter(col -> "nxi_brand_config".equals(col.table()) && "theme_preset".equals(col.column()))
                .findFirst().orElse(null);
        assertNotNull(preset, "theme_preset 没被解析出来，存量库不会补这一列");
        assertTrue(preset.definition().startsWith("VARCHAR(32)"), preset.definition());
        assertTrue(SchemaBootstrap.safeToAdd(preset.definition()), "可空列必须能安全补加");
    }

    @Test
    @DisplayName("键与约束不是列：函数索引里的括号与逗号不能把表体切错")
    void keysAndConstraintsAreNotColumns() {
        String sql = """
                CREATE TABLE IF NOT EXISTS `nxi_demo` (
                    `id` BIGINT NOT NULL AUTO_INCREMENT,
                    `code` VARCHAR(64) NOT NULL,
                    `amount` DECIMAL(18, 4) DEFAULT 0,
                    `deleted` TINYINT NOT NULL DEFAULT 0,
                    PRIMARY KEY (`id`),
                    UNIQUE KEY `uk_demo_code` (`code`, (IF(`deleted` = 0, 0, NULL))),
                    KEY `idx_demo_amount` (`amount`),
                    CONSTRAINT `ck_demo_amount` CHECK (`amount` >= 0)
                ) ENGINE=InnoDB;
                """;
        List<ExpectedColumn> columns = SchemaBootstrap.parseScript(sql);
        assertEquals(List.of("id", "code", "amount", "deleted"), columns.stream().map(ExpectedColumn::column).toList());
        assertEquals("DECIMAL(18, 4) DEFAULT 0", columns.get(2).definition(), "类型精度里的逗号不能当分隔符");
    }

    @Test
    @DisplayName("列注释里的 -- 与 /* 是文案，不是注释")
    void commentMarkersInsideLiteralsSurvive() {
        String sql = """
                CREATE TABLE IF NOT EXISTS `nxi_demo` (
                    `note` VARCHAR(255) DEFAULT NULL COMMENT '取值 -- 见文档 /* 草稿 */',
                    `escaped` VARCHAR(8) DEFAULT 'it''s' COMMENT '单引号转义',
                    `after` INT DEFAULT 1 -- 这一行才是真注释
                );
                """;
        List<ExpectedColumn> columns = SchemaBootstrap.parseScript(sql);
        assertEquals(List.of("note", "escaped", "after"), columns.stream().map(ExpectedColumn::column).toList());
        assertTrue(columns.get(0).definition().contains("-- 见文档 /* 草稿 */"), columns.get(0).definition());
        assertTrue(columns.get(1).definition().contains("'it''s'"), columns.get(1).definition());
        assertFalse(columns.get(2).definition().contains("真注释"), columns.get(2).definition());
    }

    @Test
    @DisplayName("块注释与表尾 ENGINE 子句都不影响解析")
    void blockCommentsAndTableOptionsAreIgnored() {
        String sql = """
                /* 品牌与登录页模板
                   多行块注释 */
                CREATE TABLE IF NOT EXISTS nxi_demo (
                    id BIGINT NOT NULL AUTO_INCREMENT,
                    name VARCHAR(64) DEFAULT NULL
                ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COMMENT='示例';
                """;
        List<ExpectedColumn> columns = SchemaBootstrap.parseScript(sql);
        assertEquals(2, columns.size());
        assertEquals("nxi_demo", columns.get(0).table());
        assertEquals("name", columns.get(1).column());
    }

    @Test
    @DisplayName("只补可空列或带默认值的列；NOT NULL 无默认值与自增列交人工")
    void onlySafeColumnsAreAutoAdded() {
        assertTrue(SchemaBootstrap.safeToAdd("VARCHAR(32) DEFAULT NULL"));
        assertTrue(SchemaBootstrap.safeToAdd("JSON DEFAULT NULL"));
        assertTrue(SchemaBootstrap.safeToAdd("TINYINT NOT NULL DEFAULT 0"));
        assertTrue(SchemaBootstrap.safeToAdd("INT NULL"));
        assertFalse(SchemaBootstrap.safeToAdd("VARCHAR(64) NOT NULL"));
        assertFalse(SchemaBootstrap.safeToAdd("BIGINT NOT NULL AUTO_INCREMENT"));
    }
}