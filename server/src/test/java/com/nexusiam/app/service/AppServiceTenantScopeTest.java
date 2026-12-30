package com.nexusiam.app.service;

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
import com.nexusiam.sso.cas.mapper.CasServiceMapper;
import com.nexusiam.sso.saml.SamlSpMapper;
import com.nexusiam.sync.service.SourceConfigSecrets;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.mockito.ArgumentCaptor;
import org.springframework.jdbc.core.JdbcTemplate;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.doThrow;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

/**
 * 应用的归属租户：创建时只能落在「当前租户」或「平台管理员显式指定的租户」。
 *
 * <p>该规则此前是隐式的（{@code create} 直接取 {@code TenantContext.tenantId()}），
 * 导致 {@code tenant_id = 0} 的平台级应用<b>无法创建</b>：控制台上下文永远解析不到 0，
 * {@code X-Tenant-Id: 0} 也会因查不到租户行而被判为未解析。目录同步的主路径是平台级应用，
 * 因此「创建专用于全量同步的应用」无法完成，只能逐个租户授权。</p>
 */
class AppServiceTenantScopeTest {

    private static final long CURRENT_TENANT = 7L;

    private AppMapper appMapper;
    private TenantQuotaService quota;
    private AppService appService;

    @BeforeEach
    void setUp() {
        appMapper = mock(AppMapper.class);
        quota = mock(TenantQuotaService.class);
        appService = new AppService(appMapper, mock(DataCryptoService.class),
                mock(SourceConfigSecrets.class), mock(AuditService.class),
                mock(IdentityEventPublisher.class), mock(OidcClientRegistrar.class),
                mock(JdbcTemplate.class), quota,
                mock(SamlSpMapper.class), mock(CasServiceMapper.class));
        when(appMapper.selectOne(any())).thenReturn(null);
        when(appMapper.selectCount(any())).thenReturn(0L);
    }

    @AfterEach
    void tearDown() {
        TenantContext.clear();
    }

    @Test
    @DisplayName("平台管理员可以创建 tenant_id = 0 的平台级应用：目录同步的主路径")
    void platformAdminCanCreateAPlatformLevelApp() {
        TenantContext.set(TenantContext.Ctx.builder()
                .tenantId(CURRENT_TENANT).platformAdmin(true).build());

        appService.create(request("platform-sync", TenantContext.PLATFORM_TENANT_ID));

        assertEquals(TenantContext.PLATFORM_TENANT_ID, inserted().getTenantId(),
                "落到当前租户 7 时，该应用永远无法调用 /open/v1/directory/**");
    }

    @Test
    @DisplayName("不传 tenantId 时仍落在当前租户，与变更前行为一致")
    void omittingTenantIdKeepsTheCurrentTenant() {
        TenantContext.set(TenantContext.Ctx.builder()
                .tenantId(CURRENT_TENANT).platformAdmin(false).build());

        appService.create(request("crm-web", null));

        assertEquals(CURRENT_TENANT, inserted().getTenantId());
    }

    @Test
    @DisplayName("普通租户管理员填写其他租户（尤其是 0）时拒绝，不得由调用方自行声明归属")
    void aTenantAdminCannotDeclareAnotherTenantsOwnership() {
        TenantContext.set(TenantContext.Ctx.builder()
                .tenantId(CURRENT_TENANT).platformAdmin(false).build());

        BizException error = assertThrows(BizException.class,
                () -> appService.create(request("sneaky", TenantContext.PLATFORM_TENANT_ID)));

        assertEquals(ErrorCode.TENANT_FORBIDDEN.getCode(), error.getCode());
        verify(appMapper, never()).insert(any(AppEntity.class));
    }

    // ============================== 应用数配额 ==============================

    @Test
    @DisplayName("配额按将要落库的租户判定：平台管理员代建平台级应用时不占用自身额度")
    void theQuotaIsCheckedAgainstTheTenantTheRowLandsIn() {
        TenantContext.set(TenantContext.Ctx.builder()
                .tenantId(CURRENT_TENANT).platformAdmin(true).build());

        appService.create(request("platform-sync", TenantContext.PLATFORM_TENANT_ID));

        verify(quota).checkAppQuota(TenantContext.PLATFORM_TENANT_ID);
    }

    @Test
    @DisplayName("配额用尽时不写入任何应用，且报配额错误而不是编码冲突")
    void aFullQuotaStopsTheInsert() {
        TenantContext.set(TenantContext.Ctx.builder()
                .tenantId(CURRENT_TENANT).platformAdmin(false).build());
        doThrow(new BizException(ErrorCode.QUOTA_EXCEEDED, "租户应用数已达配额上限(5)"))
                .when(quota).checkAppQuota(CURRENT_TENANT);

        BizException error = assertThrows(BizException.class, () -> appService.create(request("crm-web", null)));

        assertEquals(ErrorCode.QUOTA_EXCEEDED.getCode(), error.getCode());
        verify(appMapper, never()).insert(any(AppEntity.class));
        // 配额在查重之前判定：配额用尽后任何编码都无法创建，先报配额错误更贴近所需处置
        verify(appMapper, never()).selectOne(any());
    }

    private static AppUpsertRequest request(String code, Long tenantId) {
        AppUpsertRequest request = new AppUpsertRequest();
        request.setCode(code);
        request.setName(code);
        // API 协议的前置条件最少：不需要回调地址、不需要 SAML/CAS 绑定
        request.setProtocol("API");
        request.setTenantId(tenantId);
        return request;
    }

    private AppEntity inserted() {
        ArgumentCaptor<AppEntity> captor = ArgumentCaptor.forClass(AppEntity.class);
        verify(appMapper).insert(captor.capture());
        return captor.getValue();
    }
}
