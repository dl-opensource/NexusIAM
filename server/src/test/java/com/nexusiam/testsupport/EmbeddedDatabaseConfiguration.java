package com.nexusiam.testsupport;

import com.zaxxer.hikari.HikariConfig;
import com.zaxxer.hikari.HikariDataSource;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;

/**
 * 集成测试的进程内数据库：一个 H2（MySQL 兼容模式），不连外部 MySQL。
 *
 * <p>只在测试类路径上（{@code src/test}），生产交付物不含本类与 H2 驱动。它让软删除唯一性、
 * 带条件的核销 UPDATE、租户隔离这类必须真库真 SQL 才能验证的改动，在没有 MySQL / Redis / 容器的
 * 机器上也能自动回归。选 H2 的理由：纯 Java 无原生二进制、自带 {@code MODE=MySQL} 可配合
 * {@link MySqlToH2Converter} 直接吃本仓 MySQL DDL、内存库随进程消亡不残留数据。
 *
 * <p>自己声明 DataSource：{@code DataSourceAutoConfiguration} 的条件是容器里还没有 DataSource，
 * 本类先注册一个，{@code spring.datasource.*}（指向 MySQL）整体失效，测试不会建 MySQL 连接池，
 * 也不会连到生产库；生产配置无需改动。</p>
 *
 * <p>建表在这里的工厂方法内完成（见 {@link H2Schema} 的说明），并把连接包上
 * {@link H2MySqlDialectDataSource} 以保证 {@code DATE_ADD} 这类 MySQL 语法可用。</p>
 *
 * <p><b>边界</b>：H2 不是 MySQL。JSON 列被降成 TEXT、索引前缀长度被去掉、部分 MySQL 函数靠别名补上。
 * 所以这里验证的是应用逻辑与约束语义，<b>不能</b>验证 MySQL 专属 DDL 本身是否可执行——
 * {@code db/schema} 下那 10 个建表脚本仍须在真 MySQL 上过一遍。</p>
 */
@Configuration(proxyBeanMethods = false)
public class EmbeddedDatabaseConfiguration {

    /**
     * H2 内存库连接串。
     *
     * <ul>
     *   <li>{@code DB_CLOSE_DELAY=-1}：连接池回收全部连接后库仍存在（Hikari 缩容时不会丢失数据）；</li>
     *   <li>{@code MODE=MySQL}：让 {@code ON DUPLICATE KEY UPDATE}、{@code LIMIT ?,?}、
     *       {@code LAST_INSERT_ID()} 这些本仓用到的写法按 MySQL 语义工作；</li>
     *   <li>{@code DATABASE_TO_LOWER=TRUE}：H2 默认把未加引号的标识符转大写，而本仓 SQL 全小写；
     *       开这一项让元数据查询（{@code information_schema} 里按表名匹配）与 MySQL 一致；</li>
     *   <li>{@code CASE_INSENSITIVE_IDENTIFIERS=TRUE}：大小写混写的 SQL 同样可执行，减少测试中的意外差异。</li>
     * </ul>
     */
    static final String JDBC_URL = "jdbc:h2:mem:nexusiam-it;DB_CLOSE_DELAY=-1;MODE=MySQL"
            + ";DATABASE_TO_LOWER=TRUE;CASE_INSENSITIVE_IDENTIFIERS=TRUE";

    @Bean(destroyMethod = "close")
    public H2MySqlDialectDataSource dataSource() {
        HikariDataSource pool = new HikariDataSource(hikari());
        try {
            H2Schema.initialize(pool);
        } catch (RuntimeException e) {
            // 建表失败时必须关闭连接池：Hikari 的后台线程会使启动失败表现为进程挂起
            pool.close();
            throw e;
        }
        return new H2MySqlDialectDataSource(pool);
    }

    private static HikariConfig hikari() {
        HikariConfig config = new HikariConfig();
        config.setPoolName("nexusiam-it-h2");
        config.setDriverClassName("org.h2.Driver");
        config.setJdbcUrl(JDBC_URL);
        config.setUsername("sa");
        config.setPassword("");
        // 测试是单节点、低并发：4 条连接足够，也不需要跟生产一样的长超时
        config.setMaximumPoolSize(4);
        config.setMinimumIdle(1);
        config.setConnectionTimeout(5_000);
        return config;
    }
}
