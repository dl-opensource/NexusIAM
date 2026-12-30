package com.nexusiam.testsupport;

import org.springframework.core.io.ByteArrayResource;
import org.springframework.core.io.ClassPathResource;
import org.springframework.core.io.support.EncodedResource;
import org.springframework.jdbc.datasource.init.ScriptUtils;

import javax.sql.DataSource;
import java.nio.charset.StandardCharsets;
import java.sql.Connection;
import java.sql.SQLException;
import java.sql.Statement;
import java.util.List;

/**
 * 在测试内置库中建表：读取 {@code db/schema} 下的 10 个 MySQL DDL，
 * 经 {@link MySqlToH2Converter} 转换后逐文件执行。
 *
 * <h2>为什么在 DataSource 的工厂方法里建表</h2>
 *
 * <p>建表必须早于任何 MyBatis / JdbcTemplate 调用。App 启动期有若干 {@code @PostConstruct}
 * 与 {@code ApplicationRunner} 已经查询表（播种、权限目录校验），将建表挂到 {@code ApplicationRunner}
 * 或 {@code CommandLineRunner} 上会取决于它们的执行顺序；挂在 DataSource 的工厂方法中，
 * 取得 DataSource 即表示表已存在，与执行顺序无关。</p>
 *
 * <p>纯函数别名（{@code FIND_IN_SET} / {@code JSON_EXTRACT} / {@code JSON_UNQUOTE}）一并注册，
 * 同属建库步骤。</p>
 */
final class H2Schema {

    /** 与 {@code application.yml} 里 {@code spring.sql.init.schema-locations} 保持同一份清单与顺序。 */
    private static final List<String> SCRIPTS = List.of(
            "db/schema/01_core_identity.sql",
            "db/schema/02_protocol_app.sql",
            "db/schema/03_mfa_session.sql",
            "db/schema/04_authz_policy.sql",
            "db/schema/05_nhi_agent.sql",
            "db/schema/06_audit_ueba.sql",
            "db/schema/07_brand_template.sql",
            "db/schema/08_platform.sql",
            "db/schema/09_seed_reference.sql",
            "db/schema/10_open_api.sql");

    private static final List<String> ALIASES = List.of(
            "CREATE ALIAS IF NOT EXISTS FIND_IN_SET FOR "
                    + "\"com.nexusiam.testsupport.H2Functions.findInSet\"",
            "CREATE ALIAS IF NOT EXISTS JSON_EXTRACT FOR "
                    + "\"com.nexusiam.testsupport.H2Functions.jsonExtract\"",
            "CREATE ALIAS IF NOT EXISTS JSON_UNQUOTE FOR "
                    + "\"com.nexusiam.testsupport.H2Functions.jsonUnquote\"");

    private H2Schema() {
    }

    static void initialize(DataSource dataSource) {
        try (Connection connection = dataSource.getConnection()) {
            registerAliases(connection);
            for (String script : SCRIPTS) {
                execute(connection, script);
            }
        } catch (SQLException e) {
            throw new IllegalStateException("测试内置库初始化失败: " + e.getMessage(), e);
        }
    }

    private static void registerAliases(Connection connection) throws SQLException {
        try (Statement statement = connection.createStatement()) {
            for (String alias : ALIASES) {
                statement.execute(alias);
            }
        } catch (SQLException e) {
            // 别名注册失败会使 FIND_IN_SET / JSON_EXTRACT 在后续以「函数不存在」的形式更晚失败且更难定位，
            // 因此此处直接失败并指明失败对象是别名而非建表
            throw new SQLException("注册测试内置库的 MySQL 兼容函数失败: " + e.getMessage(), e);
        }
    }

    private static void execute(Connection connection, String location) throws SQLException {
        ClassPathResource resource = new ClassPathResource(location);
        String ddl;
        try {
            ddl = resource.getContentAsString(StandardCharsets.UTF_8);
        } catch (Exception e) {
            throw new IllegalStateException("读取建表脚本失败: " + location, e);
        }
        String converted = MySqlToH2Converter.convert(ddl);
        EncodedResource encoded = new EncodedResource(
                new ByteArrayResource(converted.getBytes(StandardCharsets.UTF_8)), StandardCharsets.UTF_8);
        try {
            ScriptUtils.executeSqlScript(connection, encoded);
        } catch (Exception e) {
            throw new IllegalStateException("执行建表脚本失败 " + location + ": " + e.getMessage(), e);
        }
    }
}
