package com.nexusiam.risk.impl;

import com.nexusiam.audit.AuditCategory;
import com.nexusiam.audit.AuditEvent;
import com.nexusiam.audit.AuditResult;
import com.nexusiam.audit.AuditSeverity;
import com.nexusiam.audit.AuditService;
import com.nexusiam.brand.impl.system.SystemConfigService;
import com.nexusiam.common.api.BizException;
import com.nexusiam.common.api.ErrorCode;
import com.nexusiam.common.event.IdentityEvents;
import com.nexusiam.common.tenant.TenantContext;
import com.nexusiam.common.util.JsonUtils;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.mockito.ArgumentCaptor;
import org.springframework.security.core.context.SecurityContextHolder;

import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;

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
import static org.mockito.Mockito.verifyNoInteractions;
import static org.mockito.Mockito.when;

/**
 * 租户级风险模型覆盖的解析与写入校验（纯 Mockito，无 Spring 上下文/DB）。
 *
 * <p>固化认证链路上的几条关键约束：</p>
 * <ol>
 *   <li>没有覆盖时，生效值与部署默认逐键一致，存量部署的行为不得漂移；</li>
 *   <li>存储值缺失/损坏/类型不符/超范围时按键回退默认，不抛异常中断登录；</li>
 *   <li>阈值叠加后必须仍满足 medium &lt; high &lt; critical，非法顺序整体回退，
 *       否则一个非法文档会使全租户登录静默判为 LOW；</li>
 *   <li>写入时校验范围与符号：减分项必须是负值或 0，保底分为 0-100 的下限；</li>
 *   <li>租户 A 的覆盖不影响租户 B；写入按旧生效值 → 新生效值留审计。</li>
 * </ol>
 */
class RiskSettingsResolverTest {

    private static final Long TENANT = 7L;

    private RiskProperties properties;
    private SystemConfigService configService;
    private AuditService auditService;
    private RiskSettingsResolver resolver;

    @BeforeEach
    void setUp() {
        properties = new RiskProperties();
        configService = mock(SystemConfigService.class);
        auditService = mock(AuditService.class);
        resolver = new RiskSettingsResolver(properties, configService, auditService);
    }

    @AfterEach
    void tearDown() {
        // Surefire 复用 JVM，线程局部上下文必须清除，避免泄漏到下一个测试类
        SecurityContextHolder.clearContext();
        TenantContext.clear();
    }

    private void stored(String json) {
        when(configService.getString(TENANT, RiskSettingsResolver.CONFIG_KEY, null)).thenReturn(json);
    }

    // ==================== 读取：无覆盖即部署默认 ====================

    @Test
    @DisplayName("没有任何覆盖时，生效值与部署默认逐键一致，overridden 为空")
    void noOverrideReturnsDeploymentDefaults() {
        RiskSettingsResolver.EffectiveSettings effective = resolver.resolve(TENANT);

        assertEquals(resolver.defaults(), effective);
        assertTrue(effective.getOverridden().isEmpty());
        assertEquals(properties.getNewDeviceWeight(), effective.getNewDeviceWeight());
        assertEquals(properties.getTrustedDeviceCredit(), effective.getTrustedDeviceCredit());
        assertEquals(properties.getDenyListFloorScore(), effective.getDenyListFloorScore());
        assertEquals(properties.getMediumRiskThreshold(), effective.getMediumRiskThreshold());
        assertEquals(properties.getHighRiskThreshold(), effective.getHighRiskThreshold());
        assertEquals(properties.getCriticalRiskThreshold(), effective.getCriticalRiskThreshold());
        assertEquals(properties.isEnabled(), effective.isEnabled());
        verify(configService).getString(TENANT, RiskSettingsResolver.CONFIG_KEY, null);
    }

    @Test
    @DisplayName("weightsMap 保持 GET /weights 的既有键与顺序（既有控制台页面按这些键取值）")
    void weightsMapKeepsLegacyShapeAndOrder() {
        Map<String, Object> expected = new LinkedHashMap<>();
        expected.put("newDevice", 25);
        expected.put("newIp", 15);
        expected.put("foreignCountry", 35);
        expected.put("impossibleTravel", 60);
        expected.put("vpnProxy", 20);
        expected.put("oddHour", 15);
        expected.put("failureBurst", 30);
        expected.put("dormantAccount", 20);
        expected.put("nonCompliantDevice", 20);
        expected.put("watchList", 10);
        expected.put("trustedDeviceCredit", -30);
        expected.put("allowListCredit", -25);
        expected.put("denyListFloorScore", 100);
        Map<String, Object> thresholds = new LinkedHashMap<>();
        thresholds.put("medium", 40);
        thresholds.put("high", 70);
        thresholds.put("critical", 90);
        expected.put("thresholds", thresholds);
        expected.put("enabled", true);

        Map<String, Object> actual = resolver.weightsMap(resolver.resolve(TENANT));

        assertEquals(expected, actual);
        assertEquals(List.copyOf(expected.keySet()), List.copyOf(actual.keySet()));
    }

    // ==================== 读取：覆盖生效 ====================

    @Test
    @DisplayName("覆盖文档中的键生效，未覆盖的键沿用默认，overridden 精确列出覆盖键")
    void overrideChangesEffectiveValues() {
        stored("{\"newDevice\":40,\"thresholds\":{\"medium\":30,\"high\":60},\"enabled\":false}");

        RiskSettingsResolver.EffectiveSettings effective = resolver.resolve(TENANT);

        assertEquals(40, effective.getNewDeviceWeight());
        assertEquals(30, effective.getMediumRiskThreshold());
        assertEquals(60, effective.getHighRiskThreshold());
        assertEquals(90, effective.getCriticalRiskThreshold());
        assertFalse(effective.isEnabled());
        assertEquals(15, effective.getNewIpWeight());
        assertEquals(Set.of("newDevice", "thresholds.medium", "thresholds.high", "enabled"),
                effective.getOverridden());

        Map<String, Object> overrides = resolver.overridesMap(effective);
        assertEquals(40, overrides.get("newDevice"));
        assertEquals(Map.of("medium", 30, "high", 60), overrides.get("thresholds"));
        assertEquals(false, overrides.get("enabled"));
        assertFalse(overrides.containsKey("newIp"));
    }

    @Test
    @DisplayName("减分覆盖保持负号，保底分覆盖为 0-100 的下限值")
    void creditsKeepNegativeSignAndFloorStaysFloor() {
        stored("{\"trustedDeviceCredit\":-50,\"allowListCredit\":-10,\"denyListFloorScore\":60}");

        RiskSettingsResolver.EffectiveSettings effective = resolver.resolve(TENANT);

        assertEquals(-50, effective.getTrustedDeviceCredit());
        assertEquals(-10, effective.getAllowListCredit());
        assertEquals(60, effective.getDenyListFloorScore());
    }

    @Test
    @DisplayName("区间边界值合法：权重 0/100、减分 -100/0、保底分 0、阈值 0<1<100")
    void boundaryValuesAreAccepted() {
        stored("{\"newDevice\":0,\"impossibleTravel\":100,\"trustedDeviceCredit\":-100,"
                + "\"allowListCredit\":0,\"denyListFloorScore\":0,"
                + "\"thresholds\":{\"medium\":0,\"high\":1,\"critical\":100}}");

        RiskSettingsResolver.EffectiveSettings effective = resolver.resolve(TENANT);

        assertEquals(0, effective.getNewDeviceWeight());
        assertEquals(100, effective.getImpossibleTravelWeight());
        assertEquals(-100, effective.getTrustedDeviceCredit());
        assertEquals(0, effective.getAllowListCredit());
        assertEquals(0, effective.getDenyListFloorScore());
        assertEquals(0, effective.getMediumRiskThreshold());
        assertEquals(1, effective.getHighRiskThreshold());
        assertEquals(100, effective.getCriticalRiskThreshold());
    }

    // ==================== 读取：非法数据一律降级，不抛异常 ====================

    @Test
    @DisplayName("JSON 损坏/数组/空串/null 字面量都整体回退部署默认，不抛异常")
    void malformedJsonFallsBackToDefaults() {
        for (String bad : List.of("{{{not-json", "[1,2,3]", "", "null")) {
            stored(bad);
            assertEquals(resolver.defaults(), resolver.resolve(TENANT), "存储值: " + bad);
        }
    }

    @Test
    @DisplayName("类型不符的键（字符串/布尔/小数/超 int 长整型）逐键回退默认，合法键仍生效")
    void wrongTypeValuesFallBackPerKey() {
        stored("{\"newDevice\":\"30\",\"vpnProxy\":true,\"oddHour\":25.5,\"enabled\":\"true\","
                + "\"impossibleTravel\":9999999999,\"trustedDeviceCredit\":-20}");

        RiskSettingsResolver.EffectiveSettings effective = resolver.resolve(TENANT);

        assertEquals(25, effective.getNewDeviceWeight());
        assertEquals(20, effective.getVpnProxyWeight());
        assertEquals(15, effective.getOddHourWeight());
        assertTrue(effective.isEnabled());
        assertEquals(60, effective.getImpossibleTravelWeight());
        assertEquals(-20, effective.getTrustedDeviceCredit());
        assertEquals(Set.of("trustedDeviceCredit"), effective.getOverridden());
        assertEquals(Map.of("trustedDeviceCredit", -20), resolver.overridesMap(effective));
    }

    @Test
    @DisplayName("超范围的键逐键回退默认：正数减分、负权重、101 保底分均不得生效")
    void outOfRangeValuesFallBackPerKey() {
        stored("{\"newDevice\":101,\"newIp\":-1,\"trustedDeviceCredit\":10,"
                + "\"allowListCredit\":-101,\"denyListFloorScore\":101,\"watchList\":0}");

        RiskSettingsResolver.EffectiveSettings effective = resolver.resolve(TENANT);

        assertEquals(25, effective.getNewDeviceWeight());
        assertEquals(15, effective.getNewIpWeight());
        assertEquals(-30, effective.getTrustedDeviceCredit());
        assertEquals(-25, effective.getAllowListCredit());
        assertEquals(100, effective.getDenyListFloorScore());
        assertEquals(0, effective.getWatchListWeight());
        assertEquals(Set.of("watchList"), effective.getOverridden());
    }

    @Test
    @DisplayName("存储阈值破坏 medium<high<critical 时三个阈值整体回退，其余键不受影响")
    void brokenStoredThresholdOrderFallsBackAllThree() {
        stored("{\"newDevice\":40,\"thresholds\":{\"medium\":80}}");

        RiskSettingsResolver.EffectiveSettings effective = resolver.resolve(TENANT);

        assertEquals(40, effective.getNewDeviceWeight());
        assertEquals(40, effective.getMediumRiskThreshold());
        assertEquals(70, effective.getHighRiskThreshold());
        assertEquals(90, effective.getCriticalRiskThreshold());
        assertEquals(Set.of("newDevice"), effective.getOverridden());
    }

    @Test
    @DisplayName("阈值相等同样属于非法顺序（必须严格递增），整体回退默认")
    void equalStoredThresholdsAlsoFallBack() {
        stored("{\"thresholds\":{\"medium\":70,\"high\":70}}");

        RiskSettingsResolver.EffectiveSettings effective = resolver.resolve(TENANT);

        assertEquals(40, effective.getMediumRiskThreshold());
        assertEquals(70, effective.getHighRiskThreshold());
        assertTrue(effective.getOverridden().isEmpty());
    }

    @Test
    @DisplayName("配置读取抛异常时降级为部署默认：评分位于认证链路，不得将异常抛给登录")
    void configReadFailureDegradesToDefaults() {
        when(configService.getString(TENANT, RiskSettingsResolver.CONFIG_KEY, null))
                .thenThrow(new RuntimeException("db down"));

        assertEquals(resolver.defaults(), resolver.resolve(TENANT));
    }

    @Test
    @DisplayName("tenantId 为 null（调度/回调线程）直接返回默认，不访问配置表也不读线程上下文")
    void nullTenantNeverTouchesConfig() {
        assertEquals(resolver.defaults(), resolver.resolve(null));
        verifyNoInteractions(configService);
    }

    @Test
    @DisplayName("租户 A 的覆盖不影响租户 B：B 无覆盖时逐键等于部署默认")
    void tenantOverridesAreIsolated() {
        when(configService.getString(1L, RiskSettingsResolver.CONFIG_KEY, null))
                .thenReturn("{\"newDevice\":70}");

        assertEquals(70, resolver.resolve(1L).getNewDeviceWeight());
        RiskSettingsResolver.EffectiveSettings tenantB = resolver.resolve(2L);
        assertEquals(25, tenantB.getNewDeviceWeight());
        assertTrue(tenantB.getOverridden().isEmpty());
        verify(configService).getString(1L, RiskSettingsResolver.CONFIG_KEY, null);
        verify(configService).getString(2L, RiskSettingsResolver.CONFIG_KEY, null);
    }

    // ==================== 写入：校验不通过不落库 ====================

    private static RiskSettingsResolver.WeightsUpdateRequest request() {
        return new RiskSettingsResolver.WeightsUpdateRequest();
    }

    private BizException assertRejected(RiskSettingsResolver.WeightsUpdateRequest req) {
        BizException ex = assertThrows(BizException.class, () -> resolver.update(TENANT, req));
        assertEquals(ErrorCode.BAD_REQUEST.getCode(), ex.getCode());
        verify(configService, never()).save(anyLong(), any());
        verify(configService, never()).delete(anyLong(), anyLong());
        verifyNoInteractions(auditService);
        return ex;
    }

    @Test
    @DisplayName("写入拒绝超范围权重，中文错误消息指明键与区间")
    void writeRejectsOutOfRangeWeight() {
        RiskSettingsResolver.WeightsUpdateRequest req = request();
        req.setNewDevice(101);
        BizException ex = assertRejected(req);
        assertTrue(ex.getMessage().contains("新设备权重"), ex.getMessage());
        assertTrue(ex.getMessage().contains("0 到 100"), ex.getMessage());

        RiskSettingsResolver.WeightsUpdateRequest negative = request();
        negative.setNewIp(-1);
        assertRejected(negative);
    }

    @Test
    @DisplayName("写入拒绝将减分填为正数：负数=降低风险分，符号错误会使模型方向相反")
    void writeRejectsPositiveCredit() {
        RiskSettingsResolver.WeightsUpdateRequest trusted = request();
        trusted.setTrustedDeviceCredit(5);
        BizException ex = assertRejected(trusted);
        assertTrue(ex.getMessage().contains("可信设备减分"), ex.getMessage());
        assertTrue(ex.getMessage().contains("负值"), ex.getMessage());

        RiskSettingsResolver.WeightsUpdateRequest allow = request();
        allow.setAllowListCredit(1);
        assertRejected(allow);

        RiskSettingsResolver.WeightsUpdateRequest tooNegative = request();
        tooNegative.setTrustedDeviceCredit(-101);
        assertRejected(tooNegative);
    }

    @Test
    @DisplayName("写入拒绝超范围保底分：denyListFloorScore 为 0-100 的下限")
    void writeRejectsOutOfRangeFloor() {
        RiskSettingsResolver.WeightsUpdateRequest high = request();
        high.setDenyListFloorScore(101);
        BizException ex = assertRejected(high);
        assertTrue(ex.getMessage().contains("DENY 名单保底分"), ex.getMessage());

        RiskSettingsResolver.WeightsUpdateRequest negative = request();
        negative.setDenyListFloorScore(-1);
        assertRejected(negative);
    }

    @Test
    @DisplayName("写入拒绝破坏顺序的阈值：仅修改 high=30 也按叠加后的生效值判定（默认 medium=40）")
    void writeRejectsBrokenThresholdOrder() {
        RiskSettingsResolver.WeightsUpdateRequest req = request();
        RiskSettingsResolver.WeightsUpdateRequest.Thresholds thresholds =
                new RiskSettingsResolver.WeightsUpdateRequest.Thresholds();
        thresholds.setHigh(30);
        req.setThresholds(thresholds);
        BizException ex = assertRejected(req);
        assertTrue(ex.getMessage().contains("medium < high < critical"), ex.getMessage());

        RiskSettingsResolver.WeightsUpdateRequest equal = request();
        RiskSettingsResolver.WeightsUpdateRequest.Thresholds equalThresholds =
                new RiskSettingsResolver.WeightsUpdateRequest.Thresholds();
        equalThresholds.setMedium(70);
        equalThresholds.setHigh(70);
        equal.setThresholds(equalThresholds);
        assertRejected(equal);

        RiskSettingsResolver.WeightsUpdateRequest mediumOnly = request();
        RiskSettingsResolver.WeightsUpdateRequest.Thresholds mediumThresholds =
                new RiskSettingsResolver.WeightsUpdateRequest.Thresholds();
        mediumThresholds.setMedium(95);
        mediumOnly.setThresholds(mediumThresholds);
        assertRejected(mediumOnly);
    }

    @Test
    @DisplayName("写入拒绝超范围阈值（0-100）")
    void writeRejectsOutOfRangeThreshold() {
        RiskSettingsResolver.WeightsUpdateRequest req = request();
        RiskSettingsResolver.WeightsUpdateRequest.Thresholds thresholds =
                new RiskSettingsResolver.WeightsUpdateRequest.Thresholds();
        thresholds.setCritical(101);
        req.setThresholds(thresholds);
        BizException ex = assertRejected(req);
        assertTrue(ex.getMessage().contains("CRITICAL 阈值"), ex.getMessage());
    }

    @Test
    @DisplayName("缺少租户上下文的写入直接拒绝，不落库")
    void writeRejectsNullTenant() {
        RiskSettingsResolver.WeightsUpdateRequest req = request();
        req.setNewDevice(40);
        BizException ex = assertThrows(BizException.class, () -> resolver.update(null, req));
        assertEquals(ErrorCode.BAD_REQUEST.getCode(), ex.getCode());
        verifyNoInteractions(configService);
    }

    // ==================== 写入：落库形状与审计 ====================

    @Test
    @DisplayName("仅将请求中出现的键写成 JSON 覆盖文档，分组 risk、类型 JSON、租户显式")
    void writePersistsOnlyProvidedKeysAsJson() {
        RiskSettingsResolver.WeightsUpdateRequest req = request();
        req.setNewDevice(40);
        req.setTrustedDeviceCredit(-50);
        RiskSettingsResolver.WeightsUpdateRequest.Thresholds thresholds =
                new RiskSettingsResolver.WeightsUpdateRequest.Thresholds();
        thresholds.setMedium(30);
        req.setThresholds(thresholds);
        req.setEnabled(false);

        RiskSettingsResolver.EffectiveSettings after = resolver.update(TENANT, req);

        ArgumentCaptor<SystemConfigService.SaveRequest> captor =
                ArgumentCaptor.forClass(SystemConfigService.SaveRequest.class);
        verify(configService).idOf(TENANT, RiskSettingsResolver.CONFIG_KEY);
        verify(configService).save(eq(TENANT), captor.capture());
        SystemConfigService.SaveRequest save = captor.getValue();
        assertEquals(RiskSettingsResolver.CONFIG_GROUP, save.getConfigGroup());
        assertEquals(RiskSettingsResolver.CONFIG_KEY, save.getConfigKey());
        assertEquals("JSON", save.getValueType());
        Map<String, Object> doc = JsonUtils.toMap(save.getConfigValue());
        assertEquals(40, doc.get("newDevice"));
        assertEquals(-50, doc.get("trustedDeviceCredit"));
        assertEquals(Map.of("medium", 30), doc.get("thresholds"));
        assertEquals(false, doc.get("enabled"));
        assertEquals(Set.of("newDevice", "trustedDeviceCredit", "thresholds", "enabled"),
                doc.keySet());

        assertEquals(40, after.getNewDeviceWeight());
        assertEquals(-50, after.getTrustedDeviceCredit());
        assertEquals(30, after.getMediumRiskThreshold());
        assertFalse(after.isEnabled());
        assertEquals(70, after.getHighRiskThreshold());
    }

    @Test
    @DisplayName("已有覆盖行时复用行 id 更新，不违反 uk_sys_config 唯一键")
    void writeReusesExistingRowId() {
        when(configService.idOf(TENANT, RiskSettingsResolver.CONFIG_KEY)).thenReturn(42L);
        RiskSettingsResolver.WeightsUpdateRequest req = request();
        req.setNewDevice(40);

        resolver.update(TENANT, req);

        ArgumentCaptor<SystemConfigService.SaveRequest> captor =
                ArgumentCaptor.forClass(SystemConfigService.SaveRequest.class);
        verify(configService).save(eq(TENANT), captor.capture());
        assertEquals(42L, captor.getValue().getId());
    }

    @Test
    @DisplayName("空请求即全部恢复默认：删除覆盖行而非存入一份 {}")
    void emptyRequestDeletesExistingRow() {
        when(configService.idOf(TENANT, RiskSettingsResolver.CONFIG_KEY)).thenReturn(42L);

        RiskSettingsResolver.EffectiveSettings after = resolver.update(TENANT, request());

        verify(configService).delete(TENANT, 42L);
        verify(configService, never()).save(anyLong(), any());
        assertEquals(resolver.defaults().getNewDeviceWeight(), after.getNewDeviceWeight());
        assertTrue(after.getOverridden().isEmpty());
        verify(auditService).record(any(AuditEvent.class));
    }

    @Test
    @DisplayName("原本没有覆盖行时，空请求是无操作：不 insert 也不 delete")
    void emptyRequestWithoutRowIsNoOp() {
        // idOf 返回 Long：Mockito 默认答案是 0L 而非 null，必须显式设为 null 才代表没有覆盖行
        when(configService.idOf(TENANT, RiskSettingsResolver.CONFIG_KEY)).thenReturn(null);
        RiskSettingsResolver.EffectiveSettings after = resolver.update(TENANT, request());

        verify(configService, never()).save(anyLong(), any());
        verify(configService, never()).delete(anyLong(), anyLong());
        assertTrue(after.getOverridden().isEmpty());
    }

    @Test
    @DisplayName("写入按旧生效值 → 新生效值留审计：CONFIG 类、WARN 级、租户显式、不含敏感值")
    void writeAuditsOldToNewEffectiveValues() {
        stored("{\"newDevice\":40}");
        RiskSettingsResolver.WeightsUpdateRequest req = request();
        req.setNewDevice(55);

        resolver.update(TENANT, req);

        ArgumentCaptor<AuditEvent> captor = ArgumentCaptor.forClass(AuditEvent.class);
        verify(auditService).record(captor.capture());
        AuditEvent event = captor.getValue();
        assertEquals(TENANT, event.getTenantId());
        assertEquals(AuditCategory.CONFIG, event.getCategory());
        assertEquals(IdentityEvents.CONFIG_CHANGED, event.getEventType());
        assertEquals("risk.weights.update", event.getAction());
        assertEquals(AuditResult.SUCCESS, event.getResult());
        assertEquals(AuditSeverity.WARN, event.getSeverity());
        assertEquals("RISK_MODEL", event.getTargetType());
        Map<?, ?> before = (Map<?, ?>) event.getBeforeValue();
        Map<?, ?> after = (Map<?, ?>) event.getAfterValue();
        assertEquals(40, before.get("newDevice"));
        assertEquals(55, after.get("newDevice"));
        assertEquals(15, before.get("newIp"));
        assertEquals(15, after.get("newIp"));
    }

    @Test
    @DisplayName("部分阈值覆盖合法时照常落库：medium=30 叠加默认 70/90 仍严格递增")
    void writeAcceptsPartialThresholdOverride() {
        RiskSettingsResolver.WeightsUpdateRequest req = request();
        RiskSettingsResolver.WeightsUpdateRequest.Thresholds thresholds =
                new RiskSettingsResolver.WeightsUpdateRequest.Thresholds();
        thresholds.setMedium(30);
        req.setThresholds(thresholds);

        RiskSettingsResolver.EffectiveSettings after = resolver.update(TENANT, req);

        assertEquals(30, after.getMediumRiskThreshold());
        assertEquals(70, after.getHighRiskThreshold());
        assertEquals(90, after.getCriticalRiskThreshold());
        verify(configService).save(eq(TENANT), any());
    }
}