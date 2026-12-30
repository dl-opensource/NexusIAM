package com.nexusiam.app.service;

import com.baomidou.mybatisplus.core.MybatisConfiguration;
import com.baomidou.mybatisplus.core.conditions.AbstractWrapper;
import com.baomidou.mybatisplus.core.conditions.Wrapper;
import com.baomidou.mybatisplus.core.conditions.query.LambdaQueryWrapper;
import com.baomidou.mybatisplus.core.metadata.TableInfoHelper;
import com.nexusiam.app.dto.AppUpsertRequest;
import com.nexusiam.app.entity.AppEntity;
import com.nexusiam.app.mapper.AppMapper;
import com.nexusiam.audit.AuditService;
import com.nexusiam.common.api.BizException;
import com.nexusiam.common.api.ErrorCode;
import com.nexusiam.common.event.IdentityEventPublisher;
import com.nexusiam.common.tenant.TenantContext;
import com.nexusiam.crypto.DataCryptoService;
import com.nexusiam.identity.service.TenantQuotaService;
import com.nexusiam.sso.cas.entity.CasServiceRecord;
import com.nexusiam.sso.cas.mapper.CasServiceMapper;
import com.nexusiam.sso.saml.SamlSpEntity;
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

import java.util.LinkedHashMap;
import java.util.Map;
import java.util.Objects;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

/**
 * 应用引用的协议注册行（{@code saml_sp_id} / {@code cas_service_id}）必须属于应用自己的租户。
 *
 * <p>这两列都是无外键约束的裸 Long，保存期若不校验，租户 A 的管理员填入租户 B 的 SP id 就能存进去。
 * 后果在运行期：{@code SamlIdpService} 两条链路都以租户等值为闸门，
 * B 的 SP-Initiated 登录会被永久判成配置有误（A 的应用 id 更小时 {@code LIMIT 1} 永远命中 A），
 * 即一个租户建一条应用就能让另一个租户的单点登录失效。</p>
 *
 * <p>「不存在」与「属于其他租户」必须返回同一错误：403 或「已被其他租户使用」会泄露该自增主键存在，
 * 可据此推算其他租户的数据规模。平台管理员同样拒绝：{@code SecurityUtils.requireSameTenant}
 * 对平台管理员直接放行，这道归属校验不能依赖它。</p>
 *
 * <p>注册表的桩按真实谓词作答：只有按 id + 该行自身的租户查询才能命中。因此缺少租户条件的实现
 * 会在「本租户的 SP 应当保存成功」这条上失败，而不是因恰好返回 null 而通过。</p>
 */
class AppServiceProtocolReferenceOwnershipTest {

    private static final long TENANT = 7L;
    private static final long OTHER_TENANT = 9L;
    private static final Long APP_ID = 31L;
    private static final Long SP_ID = 12L;
    private static final Long CAS_SERVICE_ID = 44L;
    private static final String APP_CODE = "crm";

    private static final Pattern ASSIGNMENT =
            Pattern.compile("(\\w+)\\s*=\\s*#\\{ew\\.paramNameValuePairs\\.(\\w+)}");

    private AppMapper appMapper;
    private SamlSpMapper samlSpMapper;
    private CasServiceMapper casServiceMapper;
    private AppService appService;

    @BeforeAll
    static void initMybatisPlusTableInfo() {
        MapperBuilderAssistant assistant = new MapperBuilderAssistant(new MybatisConfiguration(), "");
        TableInfoHelper.initTableInfo(assistant, AppEntity.class);
        TableInfoHelper.initTableInfo(assistant, SamlSpEntity.class);
        TableInfoHelper.initTableInfo(assistant, CasServiceRecord.class);
    }

    @BeforeEach
    void setUp() {
        appMapper = mock(AppMapper.class);
        samlSpMapper = mock(SamlSpMapper.class);
        casServiceMapper = mock(CasServiceMapper.class);
        appService = new AppService(appMapper, mock(DataCryptoService.class),
                mock(SourceConfigSecrets.class), mock(AuditService.class),
                mock(IdentityEventPublisher.class), mock(OidcClientRegistrar.class),
                mock(JdbcTemplate.class), mock(TenantQuotaService.class),
                samlSpMapper, casServiceMapper);
        when(appMapper.selectOne(any())).thenReturn(null);
        when(appMapper.selectCount(any())).thenReturn(0L);
        asTenantAdmin();
    }

    @AfterEach
    void tearDown() {
        TenantContext.clear();
    }

    // ============================== SAML SP ==============================

    @Test
    @DisplayName("创建时引用其他租户的 SAML SP：拒绝保存，且反查注册表时即带本租户条件")
    void createRejectsAnotherTenantsSamlSp() {
        givenSpOwnedBy(OTHER_TENANT);

        BizException error = assertThrows(BizException.class,
                () -> appService.create(samlRequest(SP_ID)));

        assertEquals(ErrorCode.NOT_FOUND.getCode(), error.getCode(),
                "返回 403 或「已被占用」会泄露其他租户存在该记录");
        verify(appMapper, never()).insert(any(AppEntity.class));
        Map<String, Object> where = capturedSpWhere();
        assertEquals(SP_ID, where.get("id"));
        assertEquals(TENANT, where.get("tenant_id"),
                "归属判定必须落在查询谓词上：先按 id 取出再在 Java 层比较租户，等于把其他租户的行读入本租户的请求");
    }

    @Test
    @DisplayName("创建时引用一个不存在的 SAML SP：同样拒绝，不得保存悬空引用")
    void createRejectsANonexistentSamlSp() {
        BizException error = assertThrows(BizException.class,
                () -> appService.create(samlRequest(SP_ID)));

        assertEquals(ErrorCode.NOT_FOUND.getCode(), error.getCode());
        verify(appMapper, never()).insert(any(AppEntity.class));
    }

    @Test
    @DisplayName("创建时引用本租户的 SAML SP：正常保存，归属校验不改变正常路径")
    void createAcceptsASamlSpOfTheSameTenant() {
        givenSpOwnedBy(TENANT);

        appService.create(samlRequest(SP_ID));

        assertEquals(SP_ID, inserted().getSamlSpId());
    }

    @Test
    @DisplayName("平台管理员也不能把应用绑到其他租户的 SP：requireSameTenant 对其放行，归属校验不能依赖它")
    void aPlatformAdminCannotBindAnotherTenantsSpEither() {
        TenantContext.set(TenantContext.Ctx.builder().tenantId(TENANT).platformAdmin(true).build());
        givenSpOwnedBy(OTHER_TENANT);

        BizException error = assertThrows(BizException.class,
                () -> appService.create(samlRequest(SP_ID)));

        assertEquals(ErrorCode.NOT_FOUND.getCode(), error.getCode());
        verify(appMapper, never()).insert(any(AppEntity.class));
    }

    @Test
    @DisplayName("编辑时把引用改成其他租户的 SP：拒绝，一个字段都不落库")
    void updateRejectsAnotherTenantsSamlSp() {
        givenExistingApp("SAML2");
        givenSpOwnedBy(OTHER_TENANT);

        BizException error = assertThrows(BizException.class,
                () -> appService.update(APP_ID, samlRequest(SP_ID)));

        assertEquals(ErrorCode.NOT_FOUND.getCode(), error.getCode());
        verify(appMapper, never()).updateById(any(AppEntity.class));
    }

    @Test
    @DisplayName("编辑时绑定本租户的 SP：正常落库")
    void updateAcceptsASamlSpOfTheSameTenant() {
        givenExistingApp("SAML2");
        givenSpOwnedBy(TENANT);

        appService.update(APP_ID, samlRequest(SP_ID));

        assertEquals(SP_ID, updated().getSamlSpId());
    }

    // ============================== CAS 服务 ==============================

    @Test
    @DisplayName("创建时引用其他租户的 CAS 服务：与 SAML SP 同一条不变量，同样拒绝")
    void createRejectsAnotherTenantsCasService() {
        givenCasServiceOwnedBy(OTHER_TENANT);

        BizException error = assertThrows(BizException.class,
                () -> appService.create(casRequest(CAS_SERVICE_ID)));

        assertEquals(ErrorCode.NOT_FOUND.getCode(), error.getCode());
        verify(appMapper, never()).insert(any(AppEntity.class));
        Map<String, Object> where = capturedCasWhere();
        assertEquals(CAS_SERVICE_ID, where.get("id"));
        assertEquals(TENANT, where.get("tenant_id"));
    }

    @Test
    @DisplayName("创建时引用本租户的 CAS 服务：正常保存")
    void createAcceptsACasServiceOfTheSameTenant() {
        givenCasServiceOwnedBy(TENANT);

        appService.create(casRequest(CAS_SERVICE_ID));

        assertEquals(CAS_SERVICE_ID, inserted().getCasServiceId());
    }

    @Test
    @DisplayName("编辑时把 CAS 引用改成其他租户的服务：拒绝，一个字段都不落库")
    void updateRejectsAnotherTenantsCasService() {
        givenExistingApp("CAS");
        givenCasServiceOwnedBy(OTHER_TENANT);

        BizException error = assertThrows(BizException.class,
                () -> appService.update(APP_ID, casRequest(CAS_SERVICE_ID)));

        assertEquals(ErrorCode.NOT_FOUND.getCode(), error.getCode());
        verify(appMapper, never()).updateById(any(AppEntity.class));
    }

    // ============================== 没引用就不查 ==============================

    @Test
    @DisplayName("两项引用都留空：不查询注册表，也不报错，绝大多数应用不绑定 SAML/CAS")
    void blankReferencesSkipTheRegistryLookup() {
        appService.create(samlRequest(null));

        verify(samlSpMapper, never()).selectOne(any());
        verify(casServiceMapper, never()).selectOne(any());
        AppEntity saved = inserted();
        assertNull(saved.getSamlSpId());
        assertNull(saved.getCasServiceId());
    }

    // ============================== 桩与断言辅助 ==============================

    private void asTenantAdmin() {
        TenantContext.set(TenantContext.Ctx.builder().tenantId(TENANT).platformAdmin(false).build());
    }

    private void givenExistingApp(String protocol) {
        AppEntity existing = new AppEntity();
        existing.setId(APP_ID);
        existing.setTenantId(TENANT);
        existing.setCode(APP_CODE);
        existing.setName("CRM");
        existing.setProtocol(protocol);
        existing.setStatus(AppService.STATUS_ACTIVE);
        when(appMapper.selectById(APP_ID)).thenReturn(existing);
    }

    /** 注册表里只有这一行 SP，且只有按「id + 它自己的租户」查才查得到，与真实 SQL 一致。 */
    private void givenSpOwnedBy(long ownerTenant) {
        SamlSpEntity sp = SamlSpEntity.builder()
                .id(SP_ID)
                .tenantId(ownerTenant)
                .entityId("https://sp.example/saml")
                .name("下游 SP")
                .status(SamlSpEntity.STATUS_ACTIVE)
                .build();
        when(samlSpMapper.selectOne(any())).thenAnswer(call -> {
            Wrapper<SamlSpEntity> wrapper = call.getArgument(0);
            return asksFor(wrapper, SP_ID, ownerTenant) ? sp : null;
        });
    }

    private void givenCasServiceOwnedBy(long ownerTenant) {
        CasServiceRecord record = CasServiceRecord.builder()
                .id(CAS_SERVICE_ID)
                .tenantId(ownerTenant)
                .name("下游 CAS 服务")
                .serviceUrlPattern("https://app\\.example/.*")
                .protocolVersion("3.0")
                .status("ACTIVE")
                .build();
        when(casServiceMapper.selectOne(any())).thenAnswer(call -> {
            Wrapper<CasServiceRecord> wrapper = call.getArgument(0);
            return asksFor(wrapper, CAS_SERVICE_ID, ownerTenant) ? record : null;
        });
    }

    private static boolean asksFor(Wrapper<?> wrapper, Long id, long tenantId) {
        Map<String, Object> where = assignments(wrapper.getSqlSegment(), params(wrapper));
        return Objects.equals(id, where.get("id")) && Objects.equals(tenantId, where.get("tenant_id"));
    }

    /** 绑定参数只挂在 AbstractWrapper 上，Wrapper 接口本身不暴露它。 */
    private static Map<String, Object> params(Wrapper<?> wrapper) {
        return ((AbstractWrapper<?, ?, ?>) wrapper).getParamNameValuePairs();
    }

    private static AppUpsertRequest samlRequest(Long samlSpId) {
        // SAML2 不签发 client 凭据、也不校验回调地址：将路径收窄到仅含归属校验
        return request("SAML2", samlSpId, null);
    }

    private static AppUpsertRequest casRequest(Long casServiceId) {
        return request("CAS", null, casServiceId);
    }

    private static AppUpsertRequest request(String protocol, Long samlSpId, Long casServiceId) {
        AppUpsertRequest request = new AppUpsertRequest();
        request.setCode(APP_CODE);
        request.setName("CRM");
        request.setProtocol(protocol);
        request.setSamlSpId(samlSpId);
        request.setCasServiceId(casServiceId);
        return request;
    }

    private AppEntity inserted() {
        ArgumentCaptor<AppEntity> captor = ArgumentCaptor.forClass(AppEntity.class);
        verify(appMapper).insert(captor.capture());
        return captor.getValue();
    }

    private AppEntity updated() {
        ArgumentCaptor<AppEntity> captor = ArgumentCaptor.forClass(AppEntity.class);
        verify(appMapper).updateById(captor.capture());
        return captor.getValue();
    }

    @SuppressWarnings("unchecked")
    private Map<String, Object> capturedSpWhere() {
        ArgumentCaptor<Wrapper<SamlSpEntity>> captor = ArgumentCaptor.forClass(Wrapper.class);
        verify(samlSpMapper).selectOne(captor.capture());
        Wrapper<SamlSpEntity> wrapper = captor.getValue();
        assertTrue(wrapper instanceof LambdaQueryWrapper, "归属校验必须走显式谓词的查询");
        return assignments(wrapper.getSqlSegment(), params(wrapper));
    }

    @SuppressWarnings("unchecked")
    private Map<String, Object> capturedCasWhere() {
        ArgumentCaptor<Wrapper<CasServiceRecord>> captor = ArgumentCaptor.forClass(Wrapper.class);
        verify(casServiceMapper).selectOne(captor.capture());
        Wrapper<CasServiceRecord> wrapper = captor.getValue();
        assertTrue(wrapper instanceof LambdaQueryWrapper, "归属校验必须走显式谓词的查询");
        return assignments(wrapper.getSqlSegment(), params(wrapper));
    }

    private static Map<String, Object> assignments(String clause, Map<String, Object> params) {
        Map<String, Object> result = new LinkedHashMap<>();
        for (Matcher matcher = ASSIGNMENT.matcher(clause == null ? "" : clause); matcher.find(); ) {
            result.put(matcher.group(1), params.get(matcher.group(2)));
        }
        return result;
    }
}