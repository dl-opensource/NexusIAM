package com.nexusiam.risk.impl;

import com.baomidou.mybatisplus.core.MybatisConfiguration;
import com.baomidou.mybatisplus.core.conditions.query.LambdaQueryWrapper;
import com.baomidou.mybatisplus.core.metadata.TableInfoHelper;
import com.nexusiam.audit.AuditEvent;
import com.nexusiam.audit.AuditService;
import com.nexusiam.brand.impl.system.SystemConfigEntity;
import com.nexusiam.brand.impl.system.SystemConfigMapper;
import com.nexusiam.brand.impl.system.SystemConfigService;
import com.nexusiam.common.api.BizException;
import com.nexusiam.common.api.ErrorCode;
import com.nexusiam.common.event.IdentityEventPublisher;
import com.nexusiam.common.tenant.TenantContext;
import com.nexusiam.crypto.DataCryptoService;
import com.nexusiam.identity.principal.UserPrincipal;
import org.apache.ibatis.builder.MapperBuilderAssistant;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.mockito.ArgumentCaptor;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.core.context.SecurityContextHolder;

import java.util.List;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.times;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

/**
 * 覆盖文档在 nxi_system_config 中的租户隔离与写后可见性
 * （真实 SystemConfigService 与 mock Mapper，纯 Mockito，不起 Spring）。
 *
 * <p>项目没有 MyBatis 租户拦截器，隔离依赖每条查询显式带 tenant_id。
 * 本类用真实服务校验 SQL 参数：读 A 只查 A（缺失才回退平台档 0），
 * 不把 B 的行读给 A；写只落在当前租户自身的行上，使用其他租户的行 id
 * 写入会被 requireSameTenant 拒绝。同时约束 save 之后缓存立即失效：
 * 修改后的下一次评分即使用新值，旧覆盖不再沿用 30 秒。</p>
 */
class RiskSettingsTenantIsolationTest {

    private static final Long TENANT_A = 1L;
    private static final Long TENANT_B = 2L;

    private SystemConfigMapper configMapper;
    private AuditService auditService;
    private RiskSettingsResolver resolver;

    /** LambdaQueryWrapper 即时解析列名，脱离 Spring/MyBatis 时需手工初始化表元数据缓存。 */
    @BeforeAll
    static void initTableInfo() {
        MapperBuilderAssistant assistant = new MapperBuilderAssistant(new MybatisConfiguration(), "");
        TableInfoHelper.initTableInfo(assistant, SystemConfigEntity.class);
    }

    @BeforeEach
    void setUp() {
        configMapper = mock(SystemConfigMapper.class);
        auditService = mock(AuditService.class);
        SystemConfigService configService = new SystemConfigService(configMapper,
                mock(DataCryptoService.class), auditService, mock(IdentityEventPublisher.class));
        resolver = new RiskSettingsResolver(new RiskProperties(), configService, auditService);
    }

    @AfterEach
    void tearDown() {
        SecurityContextHolder.clearContext();
        TenantContext.clear();
    }

    private void login(Long tenantId) {
        UserPrincipal principal = UserPrincipal.builder()
                .id(31L).tenantId(tenantId).username("admin-" + tenantId).tenantAdmin(true).build();
        SecurityContextHolder.getContext().setAuthentication(
                new UsernamePasswordAuthenticationToken(principal, null, List.of()));
        TenantContext.set(TenantContext.Ctx.builder()
                .tenantId(tenantId).userId(31L).username("admin-" + tenantId).build());
    }

    private static SystemConfigEntity row(Long id, Long tenantId, String json) {
        SystemConfigEntity entity = new SystemConfigEntity();
        entity.setId(id);
        entity.setTenantId(tenantId);
        entity.setConfigGroup(RiskSettingsResolver.CONFIG_GROUP);
        entity.setConfigKey(RiskSettingsResolver.CONFIG_KEY);
        entity.setConfigValue(json);
        entity.setValueType("JSON");
        entity.setEncrypted(0);
        entity.setVersion(1);
        return entity;
    }

    @SuppressWarnings("unchecked")
    private ArgumentCaptor<LambdaQueryWrapper<SystemConfigEntity>> wrapperCaptor() {
        return ArgumentCaptor.forClass(LambdaQueryWrapper.class);
    }

    @Test
    @DisplayName("读 A 只查 A，读 B 只查 B（缺失才回退平台档 0），A 的覆盖不进 B 的生效值")
    void readsAreScopedToTheRequestedTenant() {
        when(configMapper.selectOne(any())).thenReturn(
                row(41L, TENANT_A, "{\"newDevice\":40}"), null, null);

        assertEquals(40, resolver.resolve(TENANT_A).getNewDeviceWeight());
        assertEquals(25, resolver.resolve(TENANT_B).getNewDeviceWeight());

        ArgumentCaptor<LambdaQueryWrapper<SystemConfigEntity>> captor = wrapperCaptor();
        verify(configMapper, times(3)).selectOne(captor.capture());
        List<LambdaQueryWrapper<SystemConfigEntity>> wrappers = captor.getAllValues();
        // MyBatis-Plus 的 eq 参数是懒填充：必须先渲染 SQL，paramNameValuePairs 才有值
        String sql0 = wrappers.get(0).getTargetSql();
        wrappers.get(1).getTargetSql();
        wrappers.get(2).getTargetSql();
        assertTrue(sql0.contains("tenant_id ="), sql0);
        assertTrue(wrappers.get(0).getParamNameValuePairs().containsValue(TENANT_A));
        assertTrue(wrappers.get(1).getParamNameValuePairs().containsValue(TENANT_B));
        assertTrue(wrappers.get(2).getParamNameValuePairs().containsValue(TenantContext.PLATFORM_TENANT_ID));
        // B 的两次查询中不得出现 A 的租户 id
        assertTrue(!wrappers.get(1).getParamNameValuePairs().containsValue(TENANT_A)
                && !wrappers.get(2).getParamNameValuePairs().containsValue(TENANT_A));
    }

    @Test
    @DisplayName("租户自有行遮蔽平台行；无自有行的租户按既有语义回退平台档，而非其他租户")
    void tenantRowShadowsPlatformRow() {
        when(configMapper.selectOne(any())).thenReturn(
                row(41L, TENANT_A, "{\"newDevice\":40}"),
                null,
                row(40L, TenantContext.PLATFORM_TENANT_ID, "{\"newDevice\":55}"));

        assertEquals(40, resolver.resolve(TENANT_A).getNewDeviceWeight());
        assertEquals(55, resolver.resolve(TENANT_B).getNewDeviceWeight());

        ArgumentCaptor<LambdaQueryWrapper<SystemConfigEntity>> captor = wrapperCaptor();
        verify(configMapper, times(3)).selectOne(captor.capture());
        List<LambdaQueryWrapper<SystemConfigEntity>> wrappers = captor.getAllValues();
        // 先渲染 SQL 触发懒填充，再校验参数：A 命中自有行后不再查平台档；B 的查询参数只有 B 与 0
        wrappers.forEach(w -> w.getTargetSql());
        assertTrue(wrappers.get(1).getParamNameValuePairs().containsValue(TENANT_B));
        assertTrue(wrappers.get(2).getParamNameValuePairs()
                .containsValue(TenantContext.PLATFORM_TENANT_ID));
        assertTrue(!wrappers.get(1).getParamNameValuePairs().containsValue(TENANT_A)
                && !wrappers.get(2).getParamNameValuePairs().containsValue(TENANT_A));
    }

    @Test
    @DisplayName("首次保存把覆盖行插在当前租户名下：tenant_id/分组/键/JSON 类型都显式")
    void writeCreatesRowInTheCurrentTenant() {
        login(TENANT_A);
        when(configMapper.selectOne(any())).thenReturn(null, null, null);
        RiskSettingsResolver.WeightsUpdateRequest req = new RiskSettingsResolver.WeightsUpdateRequest();
        req.setNewDevice(40);

        resolver.update(TENANT_A, req);

        ArgumentCaptor<SystemConfigEntity> captor = ArgumentCaptor.forClass(SystemConfigEntity.class);
        verify(configMapper).insert(captor.capture());
        SystemConfigEntity inserted = captor.getValue();
        assertEquals(TENANT_A, inserted.getTenantId());
        assertEquals(RiskSettingsResolver.CONFIG_GROUP, inserted.getConfigGroup());
        assertEquals(RiskSettingsResolver.CONFIG_KEY, inserted.getConfigKey());
        assertEquals("JSON", inserted.getValueType());
        assertTrue(inserted.getConfigValue().contains("\"newDevice\":40"), inserted.getConfigValue());
        assertEquals("admin-" + TENANT_A, inserted.getUpdatedBy());

        ArgumentCaptor<AuditEvent> auditCaptor = ArgumentCaptor.forClass(AuditEvent.class);
        verify(auditService, times(2)).record(auditCaptor.capture());
        assertTrue(auditCaptor.getAllValues().stream()
                .anyMatch(e -> "risk.weights.update".equals(e.getAction()) && TENANT_A.equals(e.getTenantId())));
    }

    @Test
    @DisplayName("再次保存更新的是本租户自身的行（复用 id），不新插一行违反唯一键")
    void writeUpdatesOnlyTheOwnTenantRow() {
        login(TENANT_A);
        SystemConfigEntity existing = row(42L, TENANT_A, "{\"newDevice\":40}");
        when(configMapper.selectOne(any())).thenReturn(null, null, existing);
        when(configMapper.selectById(42L)).thenReturn(existing);
        RiskSettingsResolver.WeightsUpdateRequest req = new RiskSettingsResolver.WeightsUpdateRequest();
        req.setNewDevice(55);

        resolver.update(TENANT_A, req);

        ArgumentCaptor<SystemConfigEntity> captor = ArgumentCaptor.forClass(SystemConfigEntity.class);
        verify(configMapper).updateById(captor.capture());
        assertEquals(42L, captor.getValue().getId());
        assertEquals(TENANT_A, captor.getValue().getTenantId());
        assertTrue(captor.getValue().getConfigValue().contains("\"newDevice\":55"));
        verify(configMapper, never()).insert(any(SystemConfigEntity.class));
    }

    @Test
    @DisplayName("以租户 B 的身份使用租户 A 的行 id 写入，被 requireSameTenant 拒绝，不落任何行")
    void crossTenantUpdateIsRejected() {
        login(TENANT_B);
        SystemConfigEntity foreign = row(42L, TENANT_A, "{\"newDevice\":40}");
        when(configMapper.selectOne(any())).thenReturn(null, null, foreign);
        when(configMapper.selectById(42L)).thenReturn(foreign);
        RiskSettingsResolver.WeightsUpdateRequest req = new RiskSettingsResolver.WeightsUpdateRequest();
        req.setNewDevice(55);

        BizException ex = assertThrows(BizException.class, () -> resolver.update(TENANT_A, req));

        assertEquals(ErrorCode.TENANT_FORBIDDEN.getCode(), ex.getCode());
        verify(configMapper, never()).updateById(any(SystemConfigEntity.class));
        verify(configMapper, never()).insert(any(SystemConfigEntity.class));
    }

    @Test
    @DisplayName("保存立即清缓存：下一次解析即读到新值，旧覆盖不再沿用 30 秒")
    void writeIsVisibleImmediatelyAfterSave() {
        login(TENANT_A);
        SystemConfigEntity saved = row(42L, TENANT_A, "{\"newDevice\":40}");
        // 前两次：首次解析（本租户+平台回退）；第三次：idOf；第四次：保存后的再解析
        when(configMapper.selectOne(any())).thenReturn(null, null, null, saved);

        assertEquals(25, resolver.resolve(TENANT_A).getNewDeviceWeight());

        RiskSettingsResolver.WeightsUpdateRequest req = new RiskSettingsResolver.WeightsUpdateRequest();
        req.setNewDevice(40);
        resolver.update(TENANT_A, req);

        assertEquals(40, resolver.resolve(TENANT_A).getNewDeviceWeight());
        verify(configMapper, times(4)).selectOne(any());
    }
}