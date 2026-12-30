package com.nexusiam.mfa.impl.factor;

import com.baomidou.mybatisplus.core.MybatisConfiguration;
import com.baomidou.mybatisplus.core.metadata.TableInfoHelper;
import com.nexusiam.common.api.BizException;
import com.nexusiam.common.api.ErrorCode;
import com.nexusiam.crypto.DataCryptoService;
import com.nexusiam.mfa.impl.MfaProperties;
import com.nexusiam.mfa.impl.entity.MfaTotpEntity;
import com.nexusiam.mfa.impl.mapper.MfaTotpMapper;
import org.apache.ibatis.builder.MapperBuilderAssistant;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.mockito.InOrder;
import org.springframework.data.redis.core.StringRedisTemplate;

import java.util.List;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyLong;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.Mockito.inOrder;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

/**
 * 换绑（MFA 重置）必须连带作废恢复码（纯 Mockito，无 Spring 上下文/DB）。
 *
 * <p>三项必须固定：</p>
 * <ol>
 *   <li><b>重置成功后旧恢复码全部失效。</b>恢复码是旧认证器发放时一并交给用户的兜底通道，
 *       换绑只换认证器而不清恢复码时，已获取恢复码的攻击者仍可通过第二因子，重置不产生安全效果。
 *       {@code RecoveryCodeService.revokeAll} 必须由换绑路径调用。</li>
 *   <li><b>只在新认证器确实建成之后才清理。</b>顺序颠倒或下发密钥失败也清理时，用户将同时
 *       没有可用的认证器和恢复码，被锁定在账号之外。</li>
 *   <li><b>清理不等于重发。</b>{@code SetupResult} 中没有承载恢复码的字段，在 rebind 中
 *       regenerate 出的明文会被丢弃，用户无法取得——重新生成必须是用户的显式动作。</li>
 * </ol>
 */
class TotpServiceRebindRevokesRecoveryCodesTest {

    private static final long TENANT = 7L;
    private static final long USER_ID = 42L;
    private static final long OLD_TOTP_ID = 11L;

    private MfaTotpMapper totpMapper;
    private DataCryptoService dataCryptoService;
    private RecoveryCodeService recoveryCodeService;
    private TotpService service;

    /** LambdaQueryWrapper / LambdaUpdateWrapper 即时解析列名，脱离 Spring/MyBatis 时需手工初始化表元数据缓存。 */
    @BeforeAll
    static void initMybatisPlusTableInfo() {
        MapperBuilderAssistant assistant = new MapperBuilderAssistant(new MybatisConfiguration(), "");
        TableInfoHelper.initTableInfo(assistant, MfaTotpEntity.class);
    }

    @BeforeEach
    void setUp() {
        totpMapper = mock(MfaTotpMapper.class);
        dataCryptoService = mock(DataCryptoService.class);
        recoveryCodeService = mock(RecoveryCodeService.class);
        // 使用真实 POJO 而非 mock：mock 的 getTotp() 返回 null，setup 第一行即 NPE，
        // 用例在到达断言前失败，失败原因与被测语义无关
        MfaProperties properties = new MfaProperties();
        service = new TotpService(totpMapper, dataCryptoService, properties,
                mock(StringRedisTemplate.class), recoveryCodeService);
    }

    // ============================== 重置后恢复码失效 ==============================

    @Test
    @DisplayName("指定旧记录 ID 换绑：作废旧认证器后，该用户全部恢复码一并作废")
    void rebindRevokesEveryRecoveryCode() {
        when(totpMapper.selectOne(any())).thenReturn(activeTotp(OLD_TOTP_ID));

        service.rebind(TENANT, USER_ID, "zhangsan", "新手机", OLD_TOTP_ID);

        verify(recoveryCodeService).revokeAll(TENANT, USER_ID);
    }

    @Test
    @DisplayName("没指定旧记录 ID：批量作废存量认证器后同样清恢复码")
    void bulkRebindAlsoRevokesRecoveryCodes() {
        when(totpMapper.selectList(any())).thenReturn(List.of(activeTotp(OLD_TOTP_ID), activeTotp(12L)));

        service.rebind(TENANT, USER_ID, "zhangsan", "新手机", null);

        verify(totpMapper).update(any(), any());
        verify(recoveryCodeService).revokeAll(TENANT, USER_ID);
    }

    @Test
    @DisplayName("顺序：作废旧认证器 → 写入新认证器 → 清恢复码")
    void revocationHappensAfterTheNewFactorIsStored() {
        when(totpMapper.selectOne(any())).thenReturn(activeTotp(OLD_TOTP_ID));

        service.rebind(TENANT, USER_ID, "zhangsan", "新手机", OLD_TOTP_ID);

        InOrder order = inOrder(totpMapper, recoveryCodeService);
        order.verify(totpMapper).update(any(), any());
        order.verify(totpMapper).insert(any(MfaTotpEntity.class));
        order.verify(recoveryCodeService).revokeAll(TENANT, USER_ID);
    }

    @Test
    @DisplayName("换绑照常返回新密钥与二维码：清理恢复码不得影响重置本身")
    void rebindStillHandsBackTheNewEnrollmentMaterial() {
        when(totpMapper.selectOne(any())).thenReturn(activeTotp(OLD_TOTP_ID));

        TotpService.SetupResult result = service.rebind(TENANT, USER_ID, "zhangsan", "新手机", OLD_TOTP_ID);

        assertNotNull(result.getSecret());
        assertTrue(result.getOtpauthUri().startsWith("otpauth://totp/"));
        assertTrue(result.getQrCodeDataUrl().startsWith("data:image/png;base64,"));
        assertEquals("新手机", result.getDeviceName());
    }

    // ============================== 失败路径不得清 ==============================

    @Test
    @DisplayName("下发密钥失败时不清恢复码：新认证器没建成就砸掉兜底，用户直接被锁在门外")
    void failedEnrollmentLeavesRecoveryCodesAlone() {
        when(totpMapper.selectOne(any())).thenReturn(activeTotp(OLD_TOTP_ID));
        when(dataCryptoService.encrypt(anyLong(), anyString()))
                .thenThrow(new BizException(ErrorCode.CRYPTO_ERROR, "KEK 不可用"));

        BizException e = assertThrows(BizException.class,
                () -> service.rebind(TENANT, USER_ID, "zhangsan", "新手机", OLD_TOTP_ID));

        assertEquals(ErrorCode.CRYPTO_ERROR, e.getErrorCode());
        verify(totpMapper, never()).insert(any(MfaTotpEntity.class));
        verify(recoveryCodeService, never()).revokeAll(anyLong(), anyLong());
    }

    @Test
    @DisplayName("旧记录不属于本人时不换绑、也不清恢复码")
    void missingOldFactorAbortsTheWholeReset() {
        when(totpMapper.selectOne(any())).thenReturn(null);

        BizException e = assertThrows(BizException.class,
                () -> service.rebind(TENANT, USER_ID, "zhangsan", "新手机", OLD_TOTP_ID));

        assertEquals(ErrorCode.NOT_FOUND, e.getErrorCode());
        verify(totpMapper, never()).insert(any(MfaTotpEntity.class));
        verify(recoveryCodeService, never()).revokeAll(anyLong(), anyLong());
    }

    // ============================== 边界 ==============================

    @Test
    @DisplayName("首次绑定不动恢复码：这时还没有恢复码可清，revokeAll 放错了方法就会误删")
    void firstTimeSetupDoesNotTouchRecoveryCodes() {
        service.setup(TENANT, USER_ID, "zhangsan", "iPhone");

        verify(totpMapper).insert(any(MfaTotpEntity.class));
        verify(recoveryCodeService, never()).revokeAll(anyLong(), anyLong());
    }

    @Test
    @DisplayName("换绑只清不重发：SetupResult 不承载恢复码明文，附带生成的码会被静默丢弃")
    void rebindNeverRegeneratesRecoveryCodes() {
        when(totpMapper.selectOne(any())).thenReturn(activeTotp(OLD_TOTP_ID));

        service.rebind(TENANT, USER_ID, "zhangsan", "新手机", OLD_TOTP_ID);

        verify(recoveryCodeService, never()).regenerate(anyLong(), anyLong());
    }

    // ============================== 夹具 ==============================

    private static MfaTotpEntity activeTotp(long id) {
        MfaTotpEntity entity = new MfaTotpEntity();
        entity.setId(id);
        entity.setTenantId(TENANT);
        entity.setUserId(USER_ID);
        entity.setSecretCipher("v1:AES:dek-7:AAAA");
        entity.setAlgorithm("HmacSHA1");
        entity.setDigits(6);
        entity.setPeriod(30);
        entity.setDeviceName("旧手机");
        entity.setVerified(1);
        entity.setStatus("ACTIVE");
        return entity;
    }
}
