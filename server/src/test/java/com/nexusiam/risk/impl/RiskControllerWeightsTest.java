package com.nexusiam.risk.impl;

import com.nexusiam.audit.AuditEvent;
import com.nexusiam.audit.AuditService;
import com.nexusiam.brand.impl.system.SystemConfigService;
import com.nexusiam.common.api.BizException;
import com.nexusiam.common.api.ErrorCode;
import com.nexusiam.common.api.R;
import com.nexusiam.common.tenant.TenantContext;
import com.nexusiam.identity.principal.UserPrincipal;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.mockito.ArgumentCaptor;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.core.context.SecurityContextHolder;

import java.util.List;
import java.util.Map;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyLong;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

/**
 * GET/PUT /api/v1/risk/weights 的控制器层约束（纯 Mockito，不起 Spring MVC）。
 *
 * <p>约束：GET 报告叠加后的生效值而非原始 YAML（否则控制台显示值与引擎使用值不一致）；
 * 既有响应键全部保留；写入经过双层校验的第二层 requirePermission("risk:write")；
 * 租户一律取自登录上下文（含平台管理员切换租户），不接受请求参数；校验不通过不落库。</p>
 */
class RiskControllerWeightsTest {

    private static final Long TENANT = 7L;

    private SystemConfigService configService;
    private AuditService auditService;
    private RiskController controller;

    @BeforeEach
    void setUp() {
        configService = mock(SystemConfigService.class);
        auditService = mock(AuditService.class);
        RiskSettingsResolver resolver = new RiskSettingsResolver(new RiskProperties(), configService, auditService);
        controller = new RiskController(mock(RiskEngineImpl.class), resolver,
                mock(IpReputationService.class), mock(GeoLocationService.class));
        loginAsTenantAdmin(TENANT, List.of("risk:read", "risk:write"));
    }

    @AfterEach
    void tearDown() {
        SecurityContextHolder.clearContext();
        TenantContext.clear();
    }

    private void loginAsTenantAdmin(Long tenantId, List<String> permissions) {
        UserPrincipal principal = UserPrincipal.builder()
                .id(31L)
                .tenantId(tenantId)
                .username("secadmin")
                .tenantAdmin(true)
                .permissionCodes(permissions)
                .build();
        SecurityContextHolder.getContext().setAuthentication(
                new UsernamePasswordAuthenticationToken(principal, null, List.of()));
        TenantContext.set(TenantContext.Ctx.builder()
                .tenantId(tenantId).userId(31L).username("secadmin").build());
    }

    private void stored(String json) {
        when(configService.getString(TENANT, RiskSettingsResolver.CONFIG_KEY, null)).thenReturn(json);
    }

    @SuppressWarnings("unchecked")
    private static Map<String, Object> thresholdsOf(Map<String, Object> weights) {
        return (Map<String, Object>) weights.get("thresholds");
    }

    // ==================== GET：报告生效值 ====================

    @Test
    @DisplayName("GET /weights 报告叠加后的生效值，defaults/overrides 纯增量扩展")
    void getWeightsReportsEffectiveValues() {
        stored("{\"newDevice\":40,\"thresholds\":{\"critical\":95}}");

        Map<String, Object> data = controller.weights().getData();

        assertEquals(40, data.get("newDevice"));
        assertEquals(40, thresholdsOf(data).get("medium"));
        assertEquals(70, thresholdsOf(data).get("high"));
        assertEquals(95, thresholdsOf(data).get("critical"));
        assertEquals(true, data.get("enabled"));

        Map<?, ?> defaults = (Map<?, ?>) data.get("defaults");
        assertEquals(25, defaults.get("newDevice"));
        assertEquals(90, ((Map<?, ?>) defaults.get("thresholds")).get("critical"));

        Map<?, ?> overrides = (Map<?, ?>) data.get("overrides");
        assertEquals(40, overrides.get("newDevice"));
        assertEquals(Map.of("critical", 95), overrides.get("thresholds"));
        assertFalse(overrides.containsKey("enabled"));
    }

    @Test
    @DisplayName("无覆盖时 GET /weights 的既有键与取值保持不变（回归约束）")
    void getWeightsWithoutOverridesKeepsLegacyShape() {
        Map<String, Object> data = controller.weights().getData();

        assertEquals(25, data.get("newDevice"));
        assertEquals(15, data.get("newIp"));
        assertEquals(35, data.get("foreignCountry"));
        assertEquals(60, data.get("impossibleTravel"));
        assertEquals(20, data.get("vpnProxy"));
        assertEquals(15, data.get("oddHour"));
        assertEquals(30, data.get("failureBurst"));
        assertEquals(20, data.get("dormantAccount"));
        assertEquals(20, data.get("nonCompliantDevice"));
        assertEquals(10, data.get("watchList"));
        assertEquals(-30, data.get("trustedDeviceCredit"));
        assertEquals(-25, data.get("allowListCredit"));
        assertEquals(100, data.get("denyListFloorScore"));
        assertEquals(40, thresholdsOf(data).get("medium"));
        assertEquals(70, thresholdsOf(data).get("high"));
        assertEquals(90, thresholdsOf(data).get("critical"));
        assertEquals(true, data.get("enabled"));
        assertTrue(((Map<?, ?>) data.get("overrides")).isEmpty());
        // 键顺序同样保持不变：既有控制台按 LinkedHashMap 顺序渲染
        assertEquals(List.of("newDevice", "newIp", "foreignCountry", "impossibleTravel", "vpnProxy",
                        "oddHour", "failureBurst", "dormantAccount", "nonCompliantDevice", "watchList",
                        "trustedDeviceCredit", "allowListCredit", "denyListFloorScore", "thresholds",
                        "enabled", "defaults", "overrides"),
                List.copyOf(data.keySet()));
    }

    // ==================== PUT：双层校验与租户隔离 ====================

    @Test
    @DisplayName("缺少 risk:write 权限点时 PUT 被拒（过滤器链之外的第二层校验），不落库")
    void putRequiresRiskWritePermission() {
        loginAsTenantAdmin(TENANT, List.of("risk:read"));
        RiskSettingsResolver.WeightsUpdateRequest req = new RiskSettingsResolver.WeightsUpdateRequest();
        req.setNewDevice(40);

        BizException ex = assertThrows(BizException.class, () -> controller.updateWeights(req));

        assertEquals(ErrorCode.FORBIDDEN.getCode(), ex.getCode());
        assertTrue(ex.getMessage().contains("risk:write"));
        verify(configService, never()).save(anyLong(), any());
        verify(configService, never()).delete(anyLong(), anyLong());
    }

    @Test
    @DisplayName("未认证时 PUT 直接拒绝，不访问配置表")
    void putWithoutAuthenticationRejected() {
        SecurityContextHolder.clearContext();
        TenantContext.clear();

        BizException ex = assertThrows(BizException.class,
                () -> controller.updateWeights(new RiskSettingsResolver.WeightsUpdateRequest()));

        assertEquals(ErrorCode.UNAUTHENTICATED.getCode(), ex.getCode());
        verify(configService, never()).save(anyLong(), any());
    }

    @Test
    @DisplayName("PUT 用登录上下文的租户写覆盖并留审计，响应即新生效值")
    void putSavesTenantScopedAndAudits() {
        RiskSettingsResolver.WeightsUpdateRequest req = new RiskSettingsResolver.WeightsUpdateRequest();
        req.setNewDevice(40);

        R<Map<String, Object>> response = controller.updateWeights(req);

        verify(configService).idOf(TENANT, RiskSettingsResolver.CONFIG_KEY);
        ArgumentCaptor<SystemConfigService.SaveRequest> captor =
                ArgumentCaptor.forClass(SystemConfigService.SaveRequest.class);
        verify(configService).save(eq(TENANT), captor.capture());
        assertEquals(RiskSettingsResolver.CONFIG_KEY, captor.getValue().getConfigKey());

        ArgumentCaptor<AuditEvent> auditCaptor = ArgumentCaptor.forClass(AuditEvent.class);
        verify(auditService).record(auditCaptor.capture());
        assertEquals(TENANT, auditCaptor.getValue().getTenantId());
        assertEquals("risk.weights.update", auditCaptor.getValue().getAction());

        assertEquals(40, response.getData().get("newDevice"));
        assertEquals(40, ((Map<?, ?>) response.getData().get("overrides")).get("newDevice"));
    }

    @Test
    @DisplayName("平台管理员切换租户期间，PUT 落在切换目标租户而非自身归属租户")
    void putFollowsActingTenantForPlatformAdmin() {
        UserPrincipal principal = UserPrincipal.builder()
                .id(1L).tenantId(1L).username("root").platformAdmin(true).build();
        SecurityContextHolder.getContext().setAuthentication(
                new UsernamePasswordAuthenticationToken(principal, null, List.of()));
        TenantContext.set(TenantContext.Ctx.builder()
                .tenantId(1L).actingTenantId(5L).userId(1L).username("root").platformAdmin(true).build());
        RiskSettingsResolver.WeightsUpdateRequest req = new RiskSettingsResolver.WeightsUpdateRequest();
        req.setNewIp(20);

        controller.updateWeights(req);

        verify(configService).idOf(5L, RiskSettingsResolver.CONFIG_KEY);
        verify(configService).save(eq(5L), any());
        verify(configService, never()).save(eq(1L), any());
    }

    @Test
    @DisplayName("PUT 校验不通过（阈值顺序/正数减分）直接拒绝，不落库不留审计")
    void putRejectsInvalidValues() {
        RiskSettingsResolver.WeightsUpdateRequest badOrder = new RiskSettingsResolver.WeightsUpdateRequest();
        RiskSettingsResolver.WeightsUpdateRequest.Thresholds thresholds =
                new RiskSettingsResolver.WeightsUpdateRequest.Thresholds();
        thresholds.setHigh(30);
        badOrder.setThresholds(thresholds);
        BizException orderEx = assertThrows(BizException.class, () -> controller.updateWeights(badOrder));
        assertEquals(ErrorCode.BAD_REQUEST.getCode(), orderEx.getCode());
        assertTrue(orderEx.getMessage().contains("medium < high < critical"));

        RiskSettingsResolver.WeightsUpdateRequest positiveCredit = new RiskSettingsResolver.WeightsUpdateRequest();
        positiveCredit.setTrustedDeviceCredit(30);
        BizException creditEx = assertThrows(BizException.class, () -> controller.updateWeights(positiveCredit));
        assertEquals(ErrorCode.BAD_REQUEST.getCode(), creditEx.getCode());

        verify(configService, never()).save(anyLong(), any());
        verify(configService, never()).delete(anyLong(), anyLong());
        verify(auditService, never()).record(any());
    }

    @Test
    @DisplayName("PUT 空请求体（null）被拒；{} 是合法的全部恢复默认")
    void putNullBodyRejectedButEmptyObjectResets() {
        BizException ex = assertThrows(BizException.class, () -> controller.updateWeights(null));
        assertEquals(ErrorCode.BAD_REQUEST.getCode(), ex.getCode());

        when(configService.idOf(TENANT, RiskSettingsResolver.CONFIG_KEY)).thenReturn(42L);
        R<Map<String, Object>> response = controller.updateWeights(new RiskSettingsResolver.WeightsUpdateRequest());

        verify(configService).delete(TENANT, 42L);
        assertEquals(25, response.getData().get("newDevice"));
        assertTrue(((Map<?, ?>) response.getData().get("overrides")).isEmpty());
    }
}