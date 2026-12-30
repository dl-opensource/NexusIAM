package com.nexusiam.risk.impl;

import com.nexusiam.audit.AuditService;
import com.nexusiam.brand.impl.system.SystemConfigService;
import com.nexusiam.common.tenant.TenantContext;
import com.nexusiam.device.DeviceService;
import com.nexusiam.identity.spi.UserDirectoryPort;
import com.nexusiam.mfa.impl.mapper.AuthAttemptMapper;
import com.nexusiam.risk.impl.entity.RiskScoreEntity;
import com.nexusiam.risk.impl.mapper.RiskScoreMapper;
import com.nexusiam.risk.spi.RiskEnginePort.RiskAssessment;
import com.nexusiam.risk.spi.RiskEnginePort.RiskContext;
import com.nexusiam.risk.spi.RiskEnginePort.RiskFactor;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.springframework.data.redis.core.StringRedisTemplate;
import org.springframework.security.core.context.SecurityContextHolder;

import java.util.Optional;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.verifyNoInteractions;
import static org.mockito.Mockito.when;

/**
 * 风险引擎按租户生效设置评分（纯 Mockito，不起 Spring、不连库）。
 *
 * <p>核心回归约束：没有任何覆盖时，评分结果与纯部署默认逐字段一致，
 * 存量部署的登录风险判定不得漂移。其余约束：覆盖确实改变分数/等级、
 * 非法存储值降级为默认而不中断登录、减分保持负号、保底分为下限、
 * 引擎开关覆盖在认证路径即时生效、租户 A 的覆盖不影响租户 B。</p>
 */
class RiskEngineTenantOverrideTest {

    private static final Long TENANT_A = 1L;
    private static final Long TENANT_B = 2L;

    private RiskProperties properties;
    private SystemConfigService configService;
    private IpReputationService ipReputationService;
    private GeoLocationService geoLocationService;
    private AuthAttemptMapper authAttemptMapper;
    private RiskScoreMapper riskScoreMapper;
    private DeviceService deviceService;
    private RiskEngineImpl engine;

    @BeforeEach
    void setUp() {
        properties = new RiskProperties();
        configService = mock(SystemConfigService.class);
        ipReputationService = mock(IpReputationService.class);
        geoLocationService = mock(GeoLocationService.class);
        authAttemptMapper = mock(AuthAttemptMapper.class);
        riskScoreMapper = mock(RiskScoreMapper.class);
        deviceService = mock(DeviceService.class);
        RiskSettingsResolver resolver = new RiskSettingsResolver(properties, configService, mock(AuditService.class));
        engine = new RiskEngineImpl(properties, resolver, ipReputationService, geoLocationService,
                authAttemptMapper, riskScoreMapper, deviceService, mock(StringRedisTemplate.class),
                Optional.<UserDirectoryPort>empty(), Runnable::run);
    }

    @AfterEach
    void tearDown() {
        SecurityContextHolder.clearContext();
        TenantContext.clear();
    }

    private void stored(Long tenantId, String json) {
        when(configService.getString(tenantId, RiskSettingsResolver.CONFIG_KEY, null)).thenReturn(json);
    }

    private static RiskEngineImpl.RiskSignals newDeviceSignals() {
        return RiskEngineImpl.RiskSignals.builder().ip("203.0.113.9").newDevice(true).build();
    }

    // ==================== 回归约束：无覆盖即部署默认 ====================

    @Test
    @DisplayName("无覆盖时租户评分与纯部署默认评分逐字段一致（分数/等级/因子/解释文本）")
    void noOverrideMatchesLegacyBehaviour() {
        RiskEngineImpl.RiskSignals signals = RiskEngineImpl.RiskSignals.builder()
                .ip("203.0.113.9").country("US").newDevice(true).newIp(true).oddHour(true)
                .currentHour(3).build();

        RiskAssessment legacy = engine.score(signals);
        RiskAssessment tenant = engine.score(signals, null, 9L);

        // 25(新设备)+15(新IP)+15(异常时段)=55 → MEDIUM，为既定的默认评分行为
        assertEquals(55, legacy.getScore());
        assertEquals(RiskScoring.LEVEL_MEDIUM, legacy.getLevel());
        assertEquals(legacy.getScore(), tenant.getScore());
        assertEquals(legacy.getLevel(), tenant.getLevel());
        assertEquals(legacy.getExplainText(), tenant.getExplainText());
        assertEquals(legacy.getFactors(), tenant.getFactors());
        assertEquals(legacy.getRawSignals(), tenant.getRawSignals());
    }

    @Test
    @DisplayName("无覆盖时带 MFA 阈值的解释文本也与默认行为一致")
    void noOverrideKeepsMfaExplainText() {
        RiskEngineImpl.RiskSignals signals = RiskEngineImpl.RiskSignals.builder()
                .newDevice(true).firstSeenCountry(true).country("US").build();

        RiskAssessment legacy = engine.score(signals, 50);
        RiskAssessment tenant = engine.score(signals, 50, TENANT_B);

        assertEquals(60, legacy.getScore());
        assertEquals(legacy.getExplainText(), tenant.getExplainText());
        assertTrue(tenant.getExplainText().contains("达到 MFA 触发阈值"));
    }

    @Test
    @DisplayName("tenantId 为 null 的直接调用仍使用纯部署默认，不访问配置表")
    void nullTenantScoreUsesDefaults() {
        RiskAssessment assessment = engine.score(newDeviceSignals(), null, (Long) null);

        assertEquals(25, assessment.getScore());
        assertEquals(RiskScoring.LEVEL_LOW, assessment.getLevel());
        verifyNoInteractions(configService);
    }

    // ==================== 覆盖确实改变评分 ====================

    @Test
    @DisplayName("权重覆盖改变分数与等级：新设备 25→70 后同一信号从 LOW 变 HIGH")
    void overrideChangesScoreAndLevel() {
        stored(TENANT_A, "{\"newDevice\":70}");

        RiskAssessment overridden = engine.score(newDeviceSignals(), null, TENANT_A);
        RiskAssessment untouched = engine.score(newDeviceSignals(), null, TENANT_B);

        assertEquals(70, overridden.getScore());
        assertEquals(RiskScoring.LEVEL_HIGH, overridden.getLevel());
        assertEquals(70, overridden.getFactors().get(0).getWeight());
        assertEquals(25, untouched.getScore());
        assertEquals(RiskScoring.LEVEL_LOW, untouched.getLevel());
    }

    @Test
    @DisplayName("阈值覆盖改变等级判定：medium/high 降到 10/20（仍严格递增）后 25 分即 HIGH")
    void thresholdOverrideChangesLevel() {
        stored(TENANT_A, "{\"thresholds\":{\"medium\":10,\"high\":20}}");

        RiskAssessment assessment = engine.score(newDeviceSignals(), null, TENANT_A);

        assertEquals(25, assessment.getScore());
        assertEquals(RiskScoring.LEVEL_HIGH, assessment.getLevel());
    }

    @Test
    @DisplayName("WATCH 名单权重覆盖生效：10→45 后从 LOW 变 MEDIUM")
    void watchListWeightOverride() {
        stored(TENANT_A, "{\"watchList\":45}");
        RiskEngineImpl.RiskSignals signals = RiskEngineImpl.RiskSignals.builder().watchList(true).build();

        assertEquals(10, engine.score(signals, null, TENANT_B).getScore());
        RiskAssessment assessment = engine.score(signals, null, TENANT_A);
        assertEquals(45, assessment.getScore());
        assertEquals(RiskScoring.LEVEL_MEDIUM, assessment.getLevel());
    }

    // ==================== 符号与下限 ====================

    @Test
    @DisplayName("可信设备减分保持负号：默认 25-30→0，覆盖 -10 后 25-10=15；存为正数则回退默认")
    void trustedDeviceCreditStaysNegative() {
        RiskEngineImpl.RiskSignals signals = RiskEngineImpl.RiskSignals.builder()
                .newDevice(true).trustedDevice(true).build();

        RiskAssessment legacy = engine.score(signals, null, TENANT_B);
        assertEquals(0, legacy.getScore());
        assertEquals(RiskScoring.LEVEL_LOW, legacy.getLevel());

        stored(TENANT_A, "{\"trustedDeviceCredit\":-10}");
        RiskAssessment overridden = engine.score(signals, null, TENANT_A);
        assertEquals(15, overridden.getScore());
        RiskFactor credit = overridden.getFactors().stream()
                .filter(f -> "TRUSTED_DEVICE".equals(f.getCode())).findFirst().orElseThrow();
        assertEquals(-10, credit.getWeight());
        assertTrue(credit.getDetail().contains("（-10）"), credit.getDetail());

        stored(TENANT_A, "{\"trustedDeviceCredit\":30}");
        RiskAssessment badStored = engine.score(signals, null, TENANT_A);
        assertEquals(0, badStored.getScore());
    }

    @Test
    @DisplayName("ALLOW 名单减分覆盖生效且保持负号：25-25=0 → 覆盖 -5 后 20")
    void allowListCreditOverride() {
        RiskEngineImpl.RiskSignals signals = RiskEngineImpl.RiskSignals.builder()
                .newDevice(true).allowList(true).build();

        assertEquals(0, engine.score(signals, null, TENANT_B).getScore());

        stored(TENANT_A, "{\"allowListCredit\":-5}");
        assertEquals(20, engine.score(signals, null, TENANT_A).getScore());
    }

    @Test
    @DisplayName("DENY 保底分为下限：默认 100，覆盖 60 后分数落在 60 且等级仍强制 CRITICAL")
    void denyListFloorOverride() {
        RiskEngineImpl.RiskSignals signals = RiskEngineImpl.RiskSignals.builder().denyList(true).build();

        RiskAssessment legacy = engine.score(signals, null, TENANT_B);
        assertEquals(100, legacy.getScore());
        assertEquals(RiskScoring.LEVEL_CRITICAL, legacy.getLevel());

        stored(TENANT_A, "{\"denyListFloorScore\":60}");
        RiskAssessment overridden = engine.score(signals, null, TENANT_A);
        assertEquals(60, overridden.getScore());
        assertEquals(RiskScoring.LEVEL_CRITICAL, overridden.getLevel());
    }

    @Test
    @DisplayName("不可能旅行同样适用保底分：覆盖 60 后原始 60 分不被抬升到 100")
    void impossibleTravelUsesFloorToo() {
        RiskEngineImpl.RiskSignals signals = RiskEngineImpl.RiskSignals.builder()
                .impossibleTravel(true).lastCountry("CN").country("US")
                .travelDistanceKm(9000.0).travelElapsedMinutes(30L).build();

        assertEquals(100, engine.score(signals, null, TENANT_B).getScore());

        stored(TENANT_A, "{\"denyListFloorScore\":60}");
        RiskAssessment overridden = engine.score(signals, null, TENANT_A);
        assertEquals(60, overridden.getScore());
        assertEquals(RiskScoring.LEVEL_CRITICAL, overridden.getLevel());
    }

    @Test
    @DisplayName("拉黑设备的兜底跟随 high 阈值覆盖：high 70→50 后兜底分也从 70 变 50")
    void blockedDeviceFloorFollowsHighThresholdOverride() {
        RiskEngineImpl.RiskSignals signals = RiskEngineImpl.RiskSignals.builder().blockedDevice(true).build();

        RiskAssessment legacy = engine.score(signals, null, TENANT_B);
        assertEquals(70, legacy.getScore());
        assertEquals(RiskScoring.LEVEL_HIGH, legacy.getLevel());

        stored(TENANT_A, "{\"thresholds\":{\"high\":50}}");
        RiskAssessment overridden = engine.score(signals, null, TENANT_A);
        assertEquals(50, overridden.getScore());
        assertEquals(RiskScoring.LEVEL_HIGH, overridden.getLevel());
    }

    // ==================== 非法数据降级 ====================

    @Test
    @DisplayName("存储 JSON 损坏时评分仍使用默认，不抛异常中断登录")
    void malformedStoredDocDoesNotBreakScoring() {
        stored(TENANT_A, "garbage{{not-json");

        RiskAssessment assessment = engine.score(newDeviceSignals(), null, TENANT_A);

        assertEquals(25, assessment.getScore());
        assertEquals(RiskScoring.LEVEL_LOW, assessment.getLevel());
    }

    @Test
    @DisplayName("存储阈值顺序非法时回退默认阈值：60 分仍为 MEDIUM，不被非法阈值抬升为 CRITICAL")
    void brokenStoredThresholdOrderUsesDefaults() {
        stored(TENANT_A, "{\"thresholds\":{\"medium\":99,\"high\":99,\"critical\":99}}");
        RiskEngineImpl.RiskSignals signals = RiskEngineImpl.RiskSignals.builder()
                .newDevice(true).firstSeenCountry(true).country("US").build();

        RiskAssessment assessment = engine.score(signals, null, TENANT_A);

        assertEquals(60, assessment.getScore());
        assertEquals(RiskScoring.LEVEL_MEDIUM, assessment.getLevel());
    }

    // ==================== assess：认证路径 ====================

    @Test
    @DisplayName("引擎开关覆盖为 false 时 assess 直接按最低风险短路，不采集任何信号")
    void enabledOverrideShortCircuitsAssess() {
        stored(TENANT_A, "{\"enabled\":false}");

        RiskAssessment assessment = engine.assess(RiskContext.builder()
                .tenantId(TENANT_A).ip("203.0.113.9").authType("PASSWORD").build());

        assertEquals(0, assessment.getScore());
        assertEquals(RiskScoring.LEVEL_LOW, assessment.getLevel());
        assertEquals("风险引擎已关闭，按最低风险处理", assessment.getExplainText());
        verifyNoInteractions(geoLocationService, ipReputationService, authAttemptMapper, riskScoreMapper);
    }

    @Test
    @DisplayName("assess 按上下文租户套用覆盖：同一 IP 在覆盖租户得 70/HIGH，无覆盖租户得 25/LOW")
    void assessAppliesTenantOverrides() {
        stored(TENANT_A, "{\"newDevice\":70}");
        when(geoLocationService.resolve(anyString(), any()))
                .thenReturn(GeoLocationService.GeoInfo.builder()
                        .country("CN").countryName("中国").source("TEST").build());
        when(ipReputationService.lookup(anyString(), any())).thenReturn(null);
        when(authAttemptMapper.countIpFailures(anyString(), any())).thenReturn(0);

        RiskAssessment overridden = engine.assess(RiskContext.builder()
                .tenantId(TENANT_A).ip("203.0.113.9").authType("PASSWORD").build());
        RiskAssessment untouched = engine.assess(RiskContext.builder()
                .tenantId(TENANT_B).ip("203.0.113.9").authType("PASSWORD").build());

        assertEquals(70, overridden.getScore());
        assertEquals(RiskScoring.LEVEL_HIGH, overridden.getLevel());
        assertEquals(25, untouched.getScore());
        assertEquals(RiskScoring.LEVEL_LOW, untouched.getLevel());
        // userId 为空时不写快照，评分快照表不受本次评估影响
        verify(riskScoreMapper, never()).insert(any(RiskScoreEntity.class));
    }

    @Test
    @DisplayName("explain 与 assess 用同一份生效设置：覆盖租户的解释评分也是 70/HIGH")
    void explainUsesSameEffectiveSettings() {
        stored(TENANT_A, "{\"newDevice\":70}");
        when(geoLocationService.resolve(anyString(), any()))
                .thenReturn(GeoLocationService.GeoInfo.builder()
                        .country("CN").countryName("中国").source("TEST").build());
        when(ipReputationService.lookup(anyString(), any())).thenReturn(null);
        when(authAttemptMapper.countIpFailures(anyString(), any())).thenReturn(0);

        RiskEngineImpl.ExplainResult result = engine.explain(RiskContext.builder()
                .tenantId(TENANT_A).ip("203.0.113.9").authType("EXPLAIN").build(), 50);

        assertEquals(70, result.getScore());
        assertEquals(RiskScoring.LEVEL_HIGH, result.getLevel());
        assertTrue(result.getExplainText().contains("达到 MFA 触发阈值"));
        verify(riskScoreMapper, never()).insert(any(RiskScoreEntity.class));
    }

    @Test
    @DisplayName("租户 A 的覆盖不影响租户 B：B 的分数/等级/因子与部署默认完全一致")
    void engineTenantIsolation() {
        stored(TENANT_A, "{\"newDevice\":70,\"thresholds\":{\"medium\":10}}");

        RiskAssessment tenantA = engine.score(newDeviceSignals(), null, TENANT_A);
        RiskAssessment tenantB = engine.score(newDeviceSignals(), null, TENANT_B);
        RiskAssessment legacy = engine.score(newDeviceSignals());

        assertEquals(70, tenantA.getScore());
        assertEquals(RiskScoring.LEVEL_HIGH, tenantA.getLevel());
        assertEquals(legacy.getScore(), tenantB.getScore());
        assertEquals(legacy.getLevel(), tenantB.getLevel());
        assertEquals(legacy.getFactors(), tenantB.getFactors());
        verify(configService).getString(eq(TENANT_A), eq(RiskSettingsResolver.CONFIG_KEY), any());
        verify(configService).getString(eq(TENANT_B), eq(RiskSettingsResolver.CONFIG_KEY), any());
    }
}