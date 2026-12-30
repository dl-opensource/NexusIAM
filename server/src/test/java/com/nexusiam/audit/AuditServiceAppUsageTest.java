package com.nexusiam.audit;

import com.nexusiam.common.tenant.TenantContext;
import com.nexusiam.crypto.SmCryptoService;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.mockito.ArgumentCaptor;
import org.springframework.jdbc.core.JdbcTemplate;

import java.time.LocalDateTime;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.times;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

/**
 * 按应用聚合的用量查询。固定的是<b>隔离</b>：{@code tenant_id} 与 {@code app_id} 两个条件都必须存在。
 *
 * <p>只按 app_id 过滤不足：app_id 是 {@code nxi_app} 的自增主键，而审计行中的 app_id
 * 由写入方在写入时解析，平台管理员代操作与跨租户同步都可能使同一数值出现在其它租户的流水中。
 * 缺少 tenant_id 条件时，租户管理员导出用量会读到其它租户的事件。</p>
 *
 * <p>另一项约束是分组表达式不接受外部输入：三个表达式均为本类内部的固定字面量，
 * 入口不暴露列名参数，因此不需要 {@code countGroupBy} 那样的白名单。</p>
 */
class AuditServiceAppUsageTest {

    private static final long TENANT = 7L;
    private static final long APP_ID = 42L;
    private static final LocalDateTime FROM = LocalDateTime.of(2026, 12, 22, 0, 0);

    private JdbcTemplate jdbcTemplate;
    private AuditService service;

    @BeforeEach
    void setUp() {
        jdbcTemplate = mock(JdbcTemplate.class);
        service = new AuditService(jdbcTemplate, mock(SmCryptoService.class));
        when(jdbcTemplate.queryForObject(anyString(), eq(Long.class), any(), any(), any())).thenReturn(9L);
        when(jdbcTemplate.queryForList(anyString(), any(Object.class), any(Object.class), any(Object.class))).thenReturn(List.of());
    }

    @AfterEach
    void tearDown() {
        TenantContext.clear();
    }

    @Test
    @DisplayName("总数查询同时带 tenant_id 与 app_id，绑定顺序是租户、应用、起始时刻")
    void theTotalQueryIsScopedToBothTenantAndApp() {
        service.appUsage(TENANT, APP_ID, FROM);

        ArgumentCaptor<String> sql = ArgumentCaptor.forClass(String.class);
        ArgumentCaptor<Object> binds = ArgumentCaptor.forClass(Object.class);
        verify(jdbcTemplate).queryForObject(sql.capture(), eq(Long.class),
                binds.capture(), binds.capture(), binds.capture());

        assertTrue(sql.getValue().contains("tenant_id = ?"), sql.getValue());
        assertTrue(sql.getValue().contains("app_id = ?"), sql.getValue());
        assertTrue(sql.getValue().contains("created_at >= ?"), sql.getValue());
        assertEquals(List.of(TENANT, APP_ID, FROM), binds.getAllValues());
    }

    @Test
    @DisplayName("三个分组查询各自都带两个过滤条件，分组表达式是固定字面量")
    void everyGroupQueryIsScopedAndUsesFixedExpressions() {
        service.appUsage(TENANT, APP_ID, FROM);

        ArgumentCaptor<String> sql = ArgumentCaptor.forClass(String.class);
        verify(jdbcTemplate, times(3))
                .queryForList(sql.capture(), any(Object.class), any(Object.class), any(Object.class));

        List<String> statements = sql.getAllValues();
        assertEquals(3, statements.size());
        for (String statement : statements) {
            assertTrue(statement.contains("tenant_id = ?"), statement);
            assertTrue(statement.contains("app_id = ?"), statement);
            assertTrue(statement.contains("created_at >= ?"), statement);
        }
        assertTrue(statements.stream().anyMatch(s -> s.contains("GROUP BY event_type")));
        assertTrue(statements.stream().anyMatch(s -> s.contains("GROUP BY result")));
        assertTrue(statements.stream().anyMatch(s -> s.contains("GROUP BY DATE(created_at)")));
    }

    @Test
    @DisplayName("分组结果按计数降序读进 LinkedHashMap，键为 null 的行跳过而不是写成 \"null\"")
    void groupRowsAreReadInOrderAndNullKeysAreSkipped() {
        List<Map<String, Object>> rows = new ArrayList<>();
        rows.add(row("token.issued", 5L));
        rows.add(row(null, 3L));
        rows.add(row("sso.login", 2L));
        when(jdbcTemplate.queryForList(anyString(), any(Object.class), any(Object.class), any(Object.class))).thenReturn(rows);

        AuditService.AppUsage usage = service.appUsage(TENANT, APP_ID, FROM);

        assertEquals(9L, usage.total());
        assertEquals(List.of("token.issued", "sso.login"), new ArrayList<>(usage.byEventType().keySet()));
        assertEquals(5L, usage.byEventType().get("token.issued"));
        assertFalse(usage.byEventType().containsKey("null"), "null 键不该变成一个叫 \"null\" 的事件类型");
        // 三个分组查询用的是同一份 stub，因此三份内容相同——这里只验证读法，不验证分组语义
        assertEquals(usage.byEventType(), usage.byResult());
        assertEquals(usage.byEventType(), usage.byDay());
    }

    @Test
    @DisplayName("计数为 null 时总数按 0 报，而不是 NPE：空窗口是正常状态")
    void anEmptyWindowReportsZero() {
        when(jdbcTemplate.queryForObject(anyString(), eq(Long.class), any(), any(), any())).thenReturn(null);

        assertEquals(0L, service.appUsage(TENANT, APP_ID, FROM).total());
    }

    @Test
    @DisplayName("tenantId 传 null 时回落到当前生效租户，绝不变成全平台聚合")
    void aNullTenantFallsBackToTheEffectiveTenant() {
        TenantContext.set(TenantContext.Ctx.builder().tenantId(TENANT).tenantCode("acme").build());

        service.appUsage(null, APP_ID, FROM);

        ArgumentCaptor<Object> binds = ArgumentCaptor.forClass(Object.class);
        verify(jdbcTemplate).queryForObject(anyString(), eq(Long.class),
                binds.capture(), binds.capture(), binds.capture());
        assertEquals(TENANT, binds.getAllValues().get(0));
    }

    private static Map<String, Object> row(String key, Long count) {
        Map<String, Object> row = new LinkedHashMap<>();
        row.put("k", key);
        row.put("c", count);
        return row;
    }
}