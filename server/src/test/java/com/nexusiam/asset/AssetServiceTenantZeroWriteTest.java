package com.nexusiam.asset;

import com.nexusiam.asset.entity.FileAssetEntity;
import com.nexusiam.asset.mapper.FileAssetMapper;
import com.nexusiam.audit.AuditService;
import com.nexusiam.common.api.BizException;
import com.nexusiam.common.api.ErrorCode;
import com.nexusiam.common.tenant.TenantContext;
import com.nexusiam.identity.service.TenantQuotaService;
import com.nexusiam.storage.StorageProvider;
import com.nexusiam.storage.impl.LocalStorageProvider;
import com.nexusiam.storage.impl.StorageProperties;
import com.nexusiam.storage.impl.StorageService;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyInt;
import static org.mockito.ArgumentMatchers.anyLong;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.verifyNoInteractions;
import static org.mockito.Mockito.when;

/**
 * 平台共享资产（{@code tenant_id = 0}）的读豁免不得沿用到写路径。
 *
 * <p>{@code require} 若对所有调用方豁免 tenant-0，而 {@code delete} 与 {@code presign} 也经由它，
 * 则由于 {@code /api/v1/assets} 按模块授权、MEDIUM 风险的 {@code BRANDING_OPERATOR} 含资产模块，
 * <b>任意租户的品牌运营都能物理删除全平台共用的 Logo / favicon / 登录页背景</b>。
 * 对象存储上的 delete 不可逆，删除后所有租户的登录页资源缺失，而操作者自身租户无异常。</p>
 *
 * <p>因此判据为存储后端是否被访问：拒绝必须发生在 {@code provider(...)} 之前，
 * 而非删除后再报错。同时约束读路径未被收窄，登录页仍能读取平台共享图片。</p>
 */
class AssetServiceTenantZeroWriteTest {

    private static final Long PLATFORM_ASSET_ID = 11L;
    private static final long ATTACKER_TENANT = 7L;
    private static final long OTHER_TENANT = 9L;
    private static final String SHARED_KEY = "tenant-0/brand/logo.png";

    private FileAssetMapper assetMapper;
    private StorageService storageService;
    private StorageProvider storageProvider;
    private AuditService auditService;
    private AssetService service;

    @BeforeEach
    void setUp() {
        assetMapper = mock(FileAssetMapper.class);
        storageService = mock(StorageService.class);
        storageProvider = mock(StorageProvider.class);
        auditService = mock(AuditService.class);
        service = new AssetService(assetMapper, storageService, auditService,
                new LocalStorageProvider(new StorageProperties()), mock(TenantQuotaService.class));
        when(storageService.provider(anyString())).thenReturn(storageProvider);
        asTenant(ATTACKER_TENANT, false);
    }

    @AfterEach
    void tearDown() {
        TenantContext.clear();
    }

    @Test
    @DisplayName("租户 7 的品牌运营删除平台共享 Logo：拒绝，且存储后端与资产行均未被访问")
    void aTenantOperatorCannotDeleteThePlatformSharedAsset() {
        givenAsset(platformAsset());

        BizException ex = assertThrows(BizException.class,
                () -> service.delete(ATTACKER_TENANT, PLATFORM_ASSET_ID));

        assertThat(ex.getCode()).isEqualTo(ErrorCode.TENANT_FORBIDDEN.getCode());
        verifyNoInteractions(storageProvider);
        verify(storageService, never()).provider(anyString());
        verify(assetMapper, never()).deleteById(anyLong());
        verifyNoInteractions(auditService);
    }

    @Test
    @DisplayName("租户 7 的品牌运营为平台共享 Logo 签发预签名地址：同样拒绝（签发即等于交出对象）")
    void aTenantOperatorCannotPresignThePlatformSharedAsset() {
        givenAsset(platformAsset());

        BizException ex = assertThrows(BizException.class,
                () -> service.presign(ATTACKER_TENANT, PLATFORM_ASSET_ID, 600));

        assertThat(ex.getCode()).isEqualTo(ErrorCode.TENANT_FORBIDDEN.getCode());
        verifyNoInteractions(storageProvider);
        verify(storageService, never()).provider(anyString());
    }

    @Test
    @DisplayName("requireWrite 对 tenant-0 不豁免，requireRead 仍豁免：登录页可读取，写路径不可进入")
    void theReadExemptionSurvivesWhileTheWriteOneIsGone() {
        FileAssetEntity shared = platformAsset();
        givenAsset(shared);

        assertThat(service.requireRead(ATTACKER_TENANT, PLATFORM_ASSET_ID)).isSameAs(shared);
        assertThatThrownBy(() -> service.requireWrite(ATTACKER_TENANT, PLATFORM_ASSET_ID))
                .isInstanceOf(BizException.class);
    }

    @Test
    @DisplayName("其他租户的普通资产同样不可删除：收紧 tenant-0 未放宽归属校验")
    void anotherTenantsAssetIsStillForbidden() {
        FileAssetEntity foreign = asset(OTHER_TENANT, 12L, "tenant-9/brand/logo.png");
        when(assetMapper.selectById(12L)).thenReturn(foreign);

        BizException ex = assertThrows(BizException.class, () -> service.delete(ATTACKER_TENANT, 12L));

        assertThat(ex.getCode()).isEqualTo(ErrorCode.TENANT_FORBIDDEN.getCode());
        verifyNoInteractions(storageProvider);
        verify(assetMapper, never()).deleteById(anyLong());
    }

    @Test
    @DisplayName("本租户自身的资产：删除正常执行，对象与资产行均删除并留痕")
    void deletingAnOwnTenantAssetStillWorks() {
        FileAssetEntity own = asset(ATTACKER_TENANT, 13L, "tenant-7/brand/logo.png");
        when(assetMapper.selectById(13L)).thenReturn(own);

        service.delete(ATTACKER_TENANT, 13L);

        verify(storageProvider).delete("tenant-7/brand/logo.png");
        verify(assetMapper).deleteById(13L);
        verify(auditService).record(any());
    }

    @Test
    @DisplayName("平台管理员可删除平台共享资产：豁免仅适用于平台身份，不适用于任意调用方")
    void aPlatformAdminMayDeleteTheSharedAsset() {
        givenAsset(platformAsset());
        asTenant(ATTACKER_TENANT, true);

        service.delete(ATTACKER_TENANT, PLATFORM_ASSET_ID);

        verify(storageProvider).delete(SHARED_KEY);
        verify(assetMapper).deleteById(PLATFORM_ASSET_ID);
    }

    @Test
    @DisplayName("平台租户自身的非管理员上下文：按归属相等可删除，不需要平台管理员身份")
    void thePlatformTenantItselfOwnsItsAssets() {
        givenAsset(platformAsset());
        asTenant(TenantContext.PLATFORM_TENANT_ID, false);

        service.delete(TenantContext.PLATFORM_TENANT_ID, PLATFORM_ASSET_ID);

        verify(storageProvider).delete(SHARED_KEY);
        verify(assetMapper).deleteById(PLATFORM_ASSET_ID);
    }

    @Test
    @DisplayName("资产不存在：读写两条路径均返回 NOT_FOUND，而非 TENANT_FORBIDDEN")
    void aMissingAssetIsNotFoundOnBothPaths() {
        when(assetMapper.selectById(anyLong())).thenReturn(null);

        BizException read = assertThrows(BizException.class, () -> service.requireRead(ATTACKER_TENANT, 404L));
        BizException write = assertThrows(BizException.class, () -> service.delete(ATTACKER_TENANT, 404L));

        assertThat(read.getCode()).isEqualTo(ErrorCode.NOT_FOUND.getCode());
        assertThat(write.getCode()).isEqualTo(ErrorCode.NOT_FOUND.getCode());
        verifyNoInteractions(storageProvider);
        verify(assetMapper, never()).deleteById(anyLong());
    }

    @Test
    @DisplayName("预签名针对本租户资产时正常签发：收紧的是归属校验，不是该功能")
    void presigningAnOwnTenantAssetStillWorks() {
        FileAssetEntity own = asset(ATTACKER_TENANT, 13L, "tenant-7/brand/logo.png");
        when(assetMapper.selectById(13L)).thenReturn(own);
        when(storageProvider.presignedUrl(anyString(), anyInt())).thenReturn("https://s3.example/tenant-7?sig=1");

        assertThat(service.presign(ATTACKER_TENANT, 13L, 600)).isEqualTo("https://s3.example/tenant-7?sig=1");

        verify(storageProvider).presignedUrl("tenant-7/brand/logo.png", 600);
    }

    // ============================== 桩与断言辅助 ==============================

    private void givenAsset(FileAssetEntity entity) {
        when(assetMapper.selectById(entity.getId())).thenReturn(entity);
    }

    private static void asTenant(long tenantId, boolean platformAdmin) {
        TenantContext.set(TenantContext.Ctx.builder()
                .tenantId(tenantId)
                .platformAdmin(platformAdmin)
                .principalType(platformAdmin ? "PLATFORM_ADMIN" : "USER")
                .username(platformAdmin ? "root" : "branding-operator")
                .build());
    }

    private static FileAssetEntity platformAsset() {
        return asset(TenantContext.PLATFORM_TENANT_ID, PLATFORM_ASSET_ID, SHARED_KEY);
    }

    private static FileAssetEntity asset(long tenantId, Long id, String objectKey) {
        FileAssetEntity entity = new FileAssetEntity();
        entity.setId(id);
        entity.setTenantId(tenantId);
        entity.setAssetKey("logo.png");
        entity.setOriginalName("logo.png");
        entity.setStorageType("S3");
        entity.setBucket("nexusiam");
        entity.setObjectKey(objectKey);
        entity.setUrl("https://s3.example/" + objectKey + "?X-Amz-Signature=0f3c1a");
        entity.setContentType("image/png");
        entity.setSizeBytes(2048L);
        entity.setPurpose("logo");
        entity.setPublicRead(1);
        entity.setVariants("[]");
        return entity;
    }
}