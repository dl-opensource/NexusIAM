package com.nexusiam.openapi.service;

import com.nexusiam.app.mapper.AppMapper;
import com.nexusiam.common.api.BizException;
import com.nexusiam.common.api.ErrorCode;
import com.nexusiam.common.tenant.TenantContext;
import com.nexusiam.identity.service.TenantService;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.ObjectProvider;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.test.util.ReflectionTestUtils;

import java.sql.Timestamp;
import java.time.LocalDateTime;
import java.util.LinkedHashMap;
import java.util.Map;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.verifyNoInteractions;
import static org.mockito.Mockito.when;

/**
 * 认证阶段对平台租户的例外处理。
 *
 * <p>平台租户（{@code tenant_id = 0}）是目录同步的主准入路径，而 {@code nxi_tenant} 中没有这一行
 * （{@code DataBootstrap} 创建的是真实租户，平台级只播种权限/角色/密钥）。按普通租户查表会返回
 * 租户不存在: 0，平台级应用在认证阶段即被拒绝，整组接口不可达，
 * 而对外仅表现为 403/4008，不指向认证层。</p>
 */
class OpenApiTokenServiceTest {

    private JdbcTemplate jdbcTemplate;
    private OpenApiTokenService service;

    @BeforeEach
    @SuppressWarnings("unchecked")
    void setUp() {
        jdbcTemplate = mock(JdbcTemplate.class);
        service = new OpenApiTokenService(mock(ObjectProvider.class), mock(AppMapper.class), jdbcTemplate);
    }

    @Test
    @DisplayName("平台租户 (tenant_id = 0) 不查租户表，直接取固定编码 platform")
    void platformTenantIsNotLookedUpInTheTenantTable() {
        String code = ReflectionTestUtils.invokeMethod(service, "requireActiveTenantCode",
                (long) TenantContext.PLATFORM_TENANT_ID);

        assertEquals(TenantService.PLATFORM_TENANT_CODE, code);
        verifyNoInteractions(jdbcTemplate);
    }

    /*
     * 到期必须在认证阶段自行判定：TenantResolveFilter 解析不到该令牌所属的租户。
     * 开放 API 的正常用法是应用携带令牌访问平台域名、不带 X-Tenant-Code，过滤器因此用
     * 默认租户做到期判定，判定对象错误。归属租户只有 requireActiveTenantCode 才确定。
     */
    @Test
    @DisplayName("已到期但状态仍为 ACTIVE 的租户，不得作为可用租户")
    void expiredTenantIsRejectedEvenWhenStatusIsActive() {
        stubTenant("acme", "ACTIVE", LocalDateTime.now().minusMinutes(1));

        BizException ex = assertThrows(BizException.class,
                () -> ReflectionTestUtils.invokeMethod(service, "requireActiveTenantCode", 5L));

        assertEquals(ErrorCode.TENANT_EXPIRED.getCode(), ex.getCode());
    }

    @Test
    @DisplayName("到期与停用同时成立时返回到期：续期恢复与人工解封是两种处置")
    void expiryWinsOverSuspensionInTheMessage() {
        // TenantExpiryTask 会将到期租户置为 SUSPENDED，两个条件因此经常同时成立
        stubTenant("acme", "SUSPENDED", LocalDateTime.now().minusDays(1));

        BizException ex = assertThrows(BizException.class,
                () -> ReflectionTestUtils.invokeMethod(service, "requireActiveTenantCode", 5L));

        assertEquals(ErrorCode.TENANT_EXPIRED.getCode(), ex.getCode());
    }

    @Test
    @DisplayName("驱动返回 Timestamp 时同样判到期：这条判定不依赖具体 JDBC 实现")
    void expiryWorksForTimestampColumnValues() {
        when(jdbcTemplate.queryForMap(anyString(), any()))
                .thenReturn(row("acme", "ACTIVE", Timestamp.valueOf(LocalDateTime.now().minusSeconds(30))));

        BizException ex = assertThrows(BizException.class,
                () -> ReflectionTestUtils.invokeMethod(service, "requireActiveTenantCode", 5L));

        assertEquals(ErrorCode.TENANT_EXPIRED.getCode(), ex.getCode());
    }

    @Test
    @DisplayName("停用但未到期的租户仍被拦截：该判定不得被到期判定覆盖")
    void suspendedTenantIsStillRejected() {
        stubTenant("acme", "SUSPENDED", LocalDateTime.now().plusDays(30));

        BizException ex = assertThrows(BizException.class,
                () -> ReflectionTestUtils.invokeMethod(service, "requireActiveTenantCode", 5L));

        assertEquals(ErrorCode.TENANT_FORBIDDEN.getCode(), ex.getCode());
    }

    @Test
    @DisplayName("不限期（expire_at 为空）与未来到期的租户都放行")
    void activeTenantWithoutExpiryPasses() {
        stubTenant("acme", "ACTIVE", null);
        assertEquals("acme", ReflectionTestUtils.invokeMethod(service, "requireActiveTenantCode", 5L));

        stubTenant("acme", "ACTIVE", LocalDateTime.now().plusDays(1));
        assertEquals("acme", ReflectionTestUtils.invokeMethod(service, "requireActiveTenantCode", 5L));
    }

    private void stubTenant(String code, String status, LocalDateTime expireAt) {
        when(jdbcTemplate.queryForMap(anyString(), any())).thenReturn(row(code, status, expireAt));
    }

    private static Map<String, Object> row(String code, String status, Object expireAt) {
        Map<String, Object> row = new LinkedHashMap<>();
        row.put("code", code);
        row.put("status", status);
        row.put("expire_at", expireAt);
        return row;
    }
}
