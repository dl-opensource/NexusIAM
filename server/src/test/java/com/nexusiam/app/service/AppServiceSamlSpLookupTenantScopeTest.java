package com.nexusiam.app.service;

import com.baomidou.mybatisplus.core.MybatisConfiguration;
import com.baomidou.mybatisplus.core.conditions.AbstractWrapper;
import com.baomidou.mybatisplus.core.conditions.Wrapper;
import com.baomidou.mybatisplus.core.conditions.query.LambdaQueryWrapper;
import com.baomidou.mybatisplus.core.metadata.TableInfoHelper;
import com.nexusiam.app.entity.AppEntity;
import com.nexusiam.app.mapper.AppMapper;
import com.nexusiam.audit.AuditService;
import com.nexusiam.common.event.IdentityEventPublisher;
import com.nexusiam.common.tenant.TenantContext;
import com.nexusiam.crypto.DataCryptoService;
import com.nexusiam.identity.service.TenantQuotaService;
import com.nexusiam.sso.cas.mapper.CasServiceMapper;
import com.nexusiam.sso.saml.SamlSpMapper;
import com.nexusiam.sync.service.SourceConfigSecrets;
import org.apache.ibatis.builder.MapperBuilderAssistant;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.mockito.ArgumentCaptor;
import org.springframework.jdbc.core.JdbcTemplate;

import java.util.Comparator;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

/**
 * SAML SP 反查应用（{@code findBySamlSpId}）必须按 SP 所属租户收窄。
 *
 * <p>本类防护的缺陷：{@code nxi_app.saml_sp_id} 是无外键约束的裸列，租户 A 的应用可填入租户 B 的 SP id，
 * 而反查若只按 {@code saml_sp_id} 过滤 + {@code ORDER BY id ASC LIMIT 1}，
 * 只要 A 那条应用 id 更小，{@code LIMIT 1} 就<b>永远</b>命中 A 的应用：
 * B 的 SP-Initiated 登录在 {@code SamlIdpService.requireAppEntitled} 中取到其他租户的应用，
 * 租户等值断言失败并报「配置有误」，即一个租户创建一条应用即可使另一个租户的 SSO 失效，
 * 而 B 的管理员在自己的应用列表中看不到异常。</p>
 *
 * <p>因此这里不只断言 WHERE 里有 tenant_id：用捕获到的真实谓词在内存里过滤一张含跨租户脏行的表，
 * 断言返回的是 SP 自身租户的那条应用。缺少谓词时，模拟的 {@code LIMIT 1} 会命中 id 更小的跨租户行，
 * 测试立即失败，比只读 SQL 文本更接近实际行为。</p>
 */
class AppServiceSamlSpLookupTenantScopeTest {

    /** SP 注册行所属的租户，也就是这条反查唯一该用的租户。 */
    private static final long SP_TENANT = 7L;
    private static final long OTHER_TENANT = 9L;
    private static final Long SP_ID = 12L;
    private static final Long OWN_APP_ID = 31L;
    /** 其他租户那条引用的 id 更小：没有租户谓词时，LIMIT 1 稳定命中它。 */
    private static final Long INTRUDER_APP_ID = 3L;

    private static final Pattern ASSIGNMENT =
            Pattern.compile("(\\w+)\\s*=\\s*#\\{ew\\.paramNameValuePairs\\.(\\w+)}");

    private AppMapper appMapper;
    private AppService appService;

    /** LambdaQueryWrapper 的 eq() 在拼 SQL 时才解析列名，脱离 Spring/MyBatis 需手工初始化表元数据缓存。 */
    @BeforeAll
    static void initMybatisPlusTableInfo() {
        MapperBuilderAssistant assistant = new MapperBuilderAssistant(new MybatisConfiguration(), "");
        TableInfoHelper.initTableInfo(assistant, AppEntity.class);
    }

    @BeforeEach
    void setUp() {
        appMapper = mock(AppMapper.class);
        appService = new AppService(appMapper, mock(DataCryptoService.class),
                mock(SourceConfigSecrets.class), mock(AuditService.class),
                mock(IdentityEventPublisher.class), mock(OidcClientRegistrar.class),
                mock(JdbcTemplate.class), mock(TenantQuotaService.class),
                mock(SamlSpMapper.class), mock(CasServiceMapper.class));
    }

    @AfterEach
    void tearDown() {
        TenantContext.clear();
    }

    @Test
    @DisplayName("库里存在其他租户的引用：反查返回 SP 自己租户的应用，而非 id 最小的跨租户应用")
    void theLookupReturnsTheSpTenantsAppNotTheSmallestIdAcrossTenants() {
        givenAppTable(app(OTHER_TENANT, INTRUDER_APP_ID), app(SP_TENANT, OWN_APP_ID));

        AppEntity found = appService.findBySamlSpId(SP_TENANT, SP_ID);

        assertNotNull(found, "SP 所属租户存在引用它的应用时，反查不得返回空");
        assertEquals(OWN_APP_ID, found.getId(),
                "命中租户 9 的应用 3 会使租户 7 的 SP-Initiated 登录被判为「配置有误」，且无法自行恢复");
        assertEquals(SP_TENANT, found.getTenantId());
    }

    @Test
    @DisplayName("本租户没有应用引用这个 SP：返回 null，而非返回其他租户的应用")
    void noAppOfTheSpTenantMeansNullNotAnotherTenantsApp() {
        givenAppTable(app(OTHER_TENANT, INTRUDER_APP_ID));

        assertNull(appService.findBySamlSpId(SP_TENANT, SP_ID),
                "查不到时应由调用方按「该 SP 未绑定应用」处理，返回跨租户应用会把故障伪装成配置错误");
    }

    @Test
    @DisplayName("谓词形状：WHERE 同时带 tenant_id 与 saml_sp_id，多行仍取 id 最小的那条")
    void theQueryCarriesBothPredicatesAndTheStableOrdering() {
        appService.findBySamlSpId(SP_TENANT, SP_ID);

        LambdaQueryWrapper<AppEntity> wrapper = capturedLookup();
        Map<String, Object> where = assignments(wrapper.getSqlSegment(), wrapper.getParamNameValuePairs());
        assertEquals(SP_TENANT, where.get("tenant_id"), "本工程刻意没有租户拦截器，这一条谓词必须手写");
        assertEquals(SP_ID, where.get("saml_sp_id"));
        String sql = wrapper.getSqlSegment().replaceAll("\\s+", " ").trim();
        assertTrue(sql.contains("ORDER BY id ASC"),
                "同一个 SP 被多条应用引用时要稳定命中同一条授权配置，实际是: " + sql);
        assertTrue(sql.endsWith("LIMIT 1"), "实际是: " + sql);
    }

    @Test
    @DisplayName("租户取自 SP 注册行而非请求上下文：上下文停在其他租户时也不得用该租户查询")
    void theTenantComesFromTheSpRowNotTheRequestContext() {
        TenantContext.set(TenantContext.Ctx.builder().tenantId(OTHER_TENANT).build());
        givenAppTable(app(SP_TENANT, OWN_APP_ID), app(OTHER_TENANT, INTRUDER_APP_ID));

        AppEntity found = appService.findBySamlSpId(SP_TENANT, SP_ID);
        LambdaQueryWrapper<AppEntity> wrapper = capturedLookup();

        assertEquals(OWN_APP_ID, found.getId());
        assertEquals(SP_TENANT, assignments(wrapper.getSqlSegment(), wrapper.getParamNameValuePairs()).get("tenant_id"),
                "协议入口没有可用的请求租户，唯一的依据是 SP 那一行上的 tenant_id");
    }

    @Test
    @DisplayName("任一入参为空：直接返回 null 且不发起查询，空租户谓词等于放开全表")
    void nullArgumentsShortCircuitWithoutQuerying() {
        assertNull(appService.findBySamlSpId(null, SP_ID));
        assertNull(appService.findBySamlSpId(SP_TENANT, null));

        verify(appMapper, never()).selectOne(any());
    }

    // ============================== 桩与断言辅助 ==============================

    private static AppEntity app(long tenantId, Long id) {
        AppEntity app = new AppEntity();
        app.setId(id);
        app.setTenantId(tenantId);
        app.setSamlSpId(SP_ID);
        app.setCode("app-" + id);
        app.setProtocol("SAML2");
        app.setStatus(AppService.STATUS_ACTIVE);
        return app;
    }

    /**
     * 用捕获到的真实谓词在内存里过滤这张表。
     *
     * <p>谓词缺失时按「该约束不存在」处理（与 SQL 一致），因此漏写租户条件会直接筛出跨租户的那一行，
     * 而不是因参数不匹配而恰好返回 null，后者会使缺陷在测试中表现为「查不到」。</p>
     */
    private void givenAppTable(AppEntity... rows) {
        List<AppEntity> table = List.of(rows);
        when(appMapper.selectOne(any())).thenAnswer(call -> {
            Wrapper<AppEntity> wrapper = call.getArgument(0);
            Map<String, Object> where = assignments(wrapper.getSqlSegment(),
                    ((AbstractWrapper<?, ?, ?>) wrapper).getParamNameValuePairs());
            Long tenantId = (Long) where.get("tenant_id");
            Long samlSpId = (Long) where.get("saml_sp_id");
            return table.stream()
                    .filter(row -> tenantId == null || Objects.equals(row.getTenantId(), tenantId))
                    .filter(row -> samlSpId == null || Objects.equals(row.getSamlSpId(), samlSpId))
                    .min(Comparator.comparing(AppEntity::getId))
                    .orElse(null);
        });
    }

    @SuppressWarnings("unchecked")
    private LambdaQueryWrapper<AppEntity> capturedLookup() {
        ArgumentCaptor<Wrapper<AppEntity>> captor = ArgumentCaptor.forClass(Wrapper.class);
        verify(appMapper).selectOne(captor.capture());
        Wrapper<AppEntity> wrapper = captor.getValue();
        assertTrue(wrapper instanceof LambdaQueryWrapper, "反查必须走显式谓词的 LambdaQueryWrapper");
        return (LambdaQueryWrapper<AppEntity>) wrapper;
    }

    private static Map<String, Object> assignments(String clause, Map<String, Object> params) {
        Map<String, Object> result = new LinkedHashMap<>();
        for (Matcher matcher = ASSIGNMENT.matcher(clause == null ? "" : clause); matcher.find(); ) {
            result.put(matcher.group(1), params.get(matcher.group(2)));
        }
        return result;
    }
}