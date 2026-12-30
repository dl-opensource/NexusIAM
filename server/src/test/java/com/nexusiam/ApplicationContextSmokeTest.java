package com.nexusiam;

import com.nexusiam.identity.mapper.InvitationMapper;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.test.autoconfigure.actuate.observability.AutoConfigureObservability;
import org.springframework.context.ApplicationContext;
import org.springframework.core.env.Environment;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.test.context.TestPropertySource;

import javax.sql.DataSource;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * 集成测试台架的可用性验证：{@code com.nexusiam.testsupport} 能在<b>没有 MySQL、没有 Redis、没有容器</b>的
 * 前提下把整个应用上下文拉起来，且真实的 89 张表都建出来了。
 *
 * <p>这件事之所以成立，是因为台架本身就是一套完整的进程内运行时：
 * {@code EmbeddedDatabaseConfiguration} 用 H2 跑 {@code db/schema} 下那份真实 MySQL DDL
 * （经 {@code MySqlToH2Converter} 翻译，函数式唯一索引换成计算列但唯一性语义不变），
 * {@code InMemoryCacheConfiguration} 把两个 Redis 模板与 Spring Session 换成堆内实现。
 * 于是软删除唯一性、带条件的核销 UPDATE、租户隔离这类<b>必须有真库真 SQL 才能验证</b>的改动，
 * 有了可自动化回归的落点——除此之外全仓测试文件都是纯 Mockito 单测。</p>
 *
 * <p>台架的两个 {@code @Configuration} 靠组件扫描被拾起：{@code NexusIamApplication} 在
 * {@code com.nexusiam} 包上，测试期 {@code target/test-classes} 也在类路径上，所以不需要 {@code @Import}。
 * 本测试是这条装配链唯一的实证——它一旦起不来，说明台架没被扫到。</p>
 *
 * <p><b>边界要说清楚</b>：H2 不是 MySQL。JSON 列被降成 TEXT、索引前缀长度被去掉、
 * 部分 MySQL 函数靠别名或 DataSource 包装补上。所以这里能验证的是<b>应用逻辑与约束语义</b>，
 * 不能验证 MySQL 专属 DDL 本身是否可执行——{@code db/schema} 下那 10 个建表脚本仍须在真 MySQL 上过一遍
 * （本项目没有运行期迁移器，那些脚本就是 schema 的唯一出处）。</p>
 */
@SpringBootTest
// Spring Boot 的测试台架默认把 management.defaults.metrics.export.enabled 置为 false，
// 所有 MeterRegistry 导出器（含 Prometheus）都不会装配。不打开这一项，
// 「/actuator/prometheus 能用」就永远验不到——上下文仍起得来，端点却是 404。
@AutoConfigureObservability(metrics = true, tracing = false)
@TestPropertySource(properties = {
        // 建表交给 EmbeddedDatabaseConfiguration 在 DataSource 工厂里做（那里能做方言翻译）；
        // Boot 默认的 sql.init 会拿 MySQL DDL 直接打 H2。这项在自动配置解析期就要生效，
        // @TestPropertySource 的内联属性正好在那之前入位。
        "spring.sql.init.enabled=false",
        // 排掉真正发起 Lettuce 连接的那一个自动配置，以及会建 Redis 会话仓储的那一个。
        // 只「提供同类型 Bean」不够：spring.data.redis.* 里的 host 仍然可能被读到并建连。
        "spring.autoconfigure.exclude="
                + "org.springframework.boot.autoconfigure.data.redis.RedisAutoConfiguration,"
                + "org.springframework.boot.autoconfigure.session.SessionAutoConfiguration",
        // 没有 Redis 可探，留着一个必然 DOWN 的健康项只会让 /actuator/health 失真。
        "management.health.redis.enabled=false",
        // 只作用于本进程的 H2 与堆内缓存，不触达任何真实系统。
        "nexusiam.bootstrap.admin-password=Zq7vBootStrap2026!"
})
class ApplicationContextSmokeTest {

    @Autowired
    private DataSource dataSource;

    @Autowired
    private JdbcTemplate jdbcTemplate;

    @Autowired
    private org.springframework.data.redis.core.StringRedisTemplate redisTemplate;

    @Autowired
    private ApplicationContext applicationContext;

    @Autowired
    private Environment environment;

    @Test
    @DisplayName("上下文能起来，且拿到 DataSource 就意味着表已存在")
    void contextLoadsWithSchemaReady() {
        assertNotNull(dataSource);
        assertTrue(redisTemplate.getClass().getSimpleName().startsWith("InMemory"),
                "Redis 必须已被堆内实现替换，否则测试会去连真实 Redis，实际: "
                        + redisTemplate.getClass().getName());

        Integer tables = jdbcTemplate.queryForObject(
                "SELECT COUNT(*) FROM information_schema.tables WHERE table_schema = 'PUBLIC'",
                Integer.class);
        assertNotNull(tables);
        assertTrue(tables >= 80, "真实 schema 应当建出 80 张以上的表，实际: " + tables);
    }

    @Test
    @DisplayName("函数式唯一索引的语义在 H2 侧被保留：在用行唯一、墓碑行可重复")
    void softDeleteUniqueSemanticsSurviveTranslation() {
        insertTenant(9001, 0);

        // 同一 code 再插一条在用行必须被唯一约束挡住
        boolean rejected = false;
        try {
            insertTenant(9002, 0);
        } catch (org.springframework.dao.DataIntegrityViolationException e) {
            rejected = true;
        }
        assertTrue(rejected, "在用行的 code 唯一性必须仍然强制");

        // 墓碑行之间不冲突：软删除后键可以复用，这是那批函数式唯一索引的目的
        jdbcTemplate.update("UPDATE nxi_tenant SET deleted = 1 WHERE id = 9001");
        insertTenant(9003, 0);
        jdbcTemplate.update("UPDATE nxi_tenant SET deleted = 1 WHERE id = 9003");
        insertTenant(9004, 0);

        assertEquals(1, count("deleted = 0"));
        assertEquals(2, count("deleted = 1"));
    }

    /**
     * 邀请码的配额闸门是一条带条件的 UPDATE，纯单元测试只能断言谓词的字面量。
     * 这里让真库去执行它 —— 「谓词写对了」与「谓词能跑且真的挡住第 N+1 次」是两件事。
     */
    @Test
    @DisplayName("核销 SQL 在真库上按配额、状态、失效时间与租户挡住超发")
    void invitationConsumePredicateEnforcesTheQuota() {
        insertInvitation(9101, 9101, "smoke-quota", 2, "ACTIVE", null);
        assertEquals(1, consume(9101, "smoke-quota"));
        assertEquals(1, consume(9101, "smoke-quota"));
        assertEquals(0, consume(9101, "smoke-quota"), "配额 2 用完后第三次必须影响 0 行");
        assertEquals(0, consume(9102, "smoke-quota"), "别的租户不能核销这张码");

        insertInvitation(9102, 9101, "smoke-unlimited", 0, "ACTIVE", null);
        for (int i = 0; i < 5; i++) {
            assertEquals(1, consume(9101, "smoke-unlimited"), "quota=0 是不限次数");
        }

        insertInvitation(9103, 9101, "smoke-disabled", 9, "DISABLED", null);
        assertEquals(0, consume(9101, "smoke-disabled"));

        insertInvitation(9104, 9101, "smoke-expired", 9, "ACTIVE",
                java.sql.Timestamp.valueOf(java.time.LocalDateTime.now().minusMinutes(1)));
        assertEquals(0, consume(9101, "smoke-expired"));

        insertInvitation(9105, 9101, "smoke-tomb", 9, "ACTIVE", null);
        jdbcTemplate.update("UPDATE nxi_invitation SET deleted = 1 WHERE id = 9105");
        assertEquals(0, consume(9101, "smoke-tomb"));
        // 软删除之后同一个 (tenant_id, code) 必须能重新发一张，这是那条函数式唯一索引的目的
        insertInvitation(9106, 9101, "smoke-tomb", 9, "ACTIVE", null);
        assertEquals(1, consume(9101, "smoke-tomb"));
    }

    @Test
    @DisplayName("Prometheus 抓取端点已装配，且指标带上应用名——多实例部署时靠它区分来源")
    void prometheusRegistryIsWiredAndTagged() {
        io.micrometer.prometheusmetrics.PrometheusMeterRegistry registry =
                applicationContext.getBean(io.micrometer.prometheusmetrics.PrometheusMeterRegistry.class);
        String scrape = registry.scrape();
        assertTrue(scrape.contains("# TYPE"), "抓取结果不是 Prometheus 文本格式");
        assertTrue(scrape.contains("jvm_"), "JVM 指标应当自动绑定");
        assertTrue(scrape.contains("application=\"nexusiam\""),
                "公共标签缺失，多实例的指标会在 Prometheus 里混成一条");
        String exposed = environment.getProperty("management.endpoints.web.exposure.include", "");
        assertTrue(exposed.contains("prometheus"),
                "注册表在但端点没暴露，/actuator/prometheus 会 404。实际: " + exposed);
    }

    private void insertInvitation(long id, long tenantId, String code, int quota, String status,
                                  java.sql.Timestamp expireAt) {
        jdbcTemplate.update("INSERT INTO nxi_invitation (id, tenant_id, code, name, quota, status, expire_at) "
                + "VALUES (?, ?, ?, ?, ?, ?, ?)", id, tenantId, code, "smoke", quota, status, expireAt);
    }

    /** 与 {@code InvitationMapper.consumeAtomically} 同一条语句，谓词直接取那份常量，不另抄一份。 */
    private int consume(long tenantId, String code) {
        return jdbcTemplate.update("UPDATE nxi_invitation SET used_count = used_count + 1 "
                + "WHERE tenant_id = ? AND code = ? AND " + InvitationMapper.USABLE_PREDICATE, tenantId, code);
    }

    private void insertTenant(long id, int deleted) {
        jdbcTemplate.update("INSERT INTO nxi_tenant (id, code, name, deleted) VALUES (?, ?, ?, ?)",
                id, "smoke-dup", "smoke", deleted);
    }

    private int count(String predicate) {
        Integer n = jdbcTemplate.queryForObject(
                "SELECT COUNT(*) FROM nxi_tenant WHERE code = 'smoke-dup' AND " + predicate, Integer.class);
        return n == null ? 0 : n;
    }
}