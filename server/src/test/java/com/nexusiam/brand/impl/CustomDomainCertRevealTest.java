package com.nexusiam.brand.impl;

import com.nexusiam.audit.AuditEvent;
import com.nexusiam.audit.AuditResult;
import com.nexusiam.audit.AuditService;
import com.nexusiam.audit.AuditSeverity;
import com.nexusiam.brand.impl.entity.CustomDomainEntity;
import com.nexusiam.brand.impl.mapper.CustomDomainMapper;
import com.nexusiam.brand.impl.system.SystemConfigService;
import com.nexusiam.common.api.BizException;
import com.nexusiam.common.api.ErrorCode;
import com.nexusiam.crypto.DataCryptoService;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.mockito.ArgumentCaptor;

import java.time.LocalDateTime;
import java.util.Map;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.verifyNoInteractions;
import static org.mockito.Mockito.verifyNoMoreInteractions;
import static org.mockito.Mockito.when;

/**
 * 证书取回通道。平台自己不终结 TLS，上传的证书只有能取回才装得上反向代理 ——
 * 这条通道缺席时「上传证书」是只进不出的黑洞，界面显示「有效」而线上还在用旧证书。
 *
 * <p>因此本类钉两件事：取得到（含平台管理员跨租户），以及取回这个动作本身足够克制
 * —— 明文不进审计、没上传时不解密、别人的域名拿不到。</p>
 */
class CustomDomainCertRevealTest {

    private static final long TENANT = 7L;
    private static final long OTHER_TENANT = 9L;
    private static final long DOMAIN_ID = 31L;
    private static final String CERT_PEM = "-----BEGIN CERTIFICATE-----\nMIIB\n-----END CERTIFICATE-----";
    private static final String KEY_PEM = "-----BEGIN PRIVATE KEY-----\nMIIJ\n-----END PRIVATE KEY-----";
    private static final String CIPHER = "enc:SM4:dek-1:AAAA";

    private CustomDomainMapper domainMapper;
    private DataCryptoService dataCryptoService;
    private AuditService auditService;
    private CustomDomainService service;

    @BeforeEach
    void setUp() {
        domainMapper = mock(CustomDomainMapper.class);
        dataCryptoService = mock(DataCryptoService.class);
        auditService = mock(AuditService.class);
        service = new CustomDomainService(domainMapper, dataCryptoService, auditService,
                mock(SystemConfigService.class));
    }

    @Test
    @DisplayName("取回证书链与私钥明文，并带上有效期与到期状态")
    void revealsBothPemsWithTheValidityWindow() {
        stubDomain(domain());
        when(dataCryptoService.decrypt(CIPHER)).thenReturn(KEY_PEM);

        Map<String, Object> result = service.revealCert(TENANT, DOMAIN_ID);

        assertEquals(CERT_PEM, result.get("certificatePem"));
        assertEquals(KEY_PEM, result.get("privateKeyPem"));
        assertEquals("login.example.com", result.get("domain"));
        assertEquals("VALID", result.get("certState"));
    }

    @Test
    @DisplayName("审计落 WARN 级且只带私钥指纹：PEM 原文一旦进审计就等于把私钥抄进了日志库")
    void auditCarriesOnlyTheKeyFingerprint() {
        stubDomain(domain());
        when(dataCryptoService.decrypt(CIPHER)).thenReturn(KEY_PEM);

        service.revealCert(TENANT, DOMAIN_ID);

        ArgumentCaptor<AuditEvent> captor = ArgumentCaptor.forClass(AuditEvent.class);
        verify(auditService).record(captor.capture());
        AuditEvent event = captor.getValue();
        assertEquals("custom_domain.reveal_cert", event.getAction());
        assertEquals(AuditSeverity.WARN, event.getSeverity());
        assertEquals(AuditResult.SUCCESS, event.getResult());
        assertEquals(TENANT, event.getTenantId());
        assertTrue(event.getDetail().containsKey("privateKeyFingerprint"));
        assertFalse(event.getDetail().toString().contains("MIIJ"), "审计明细里出现了私钥片段");
        assertFalse(event.getDetail().toString().contains("MIIB"), "审计明细里出现了证书片段");
    }

    @Test
    @DisplayName("没上传过证书时报 NOT_FOUND，且一次都不解密")
    void missingCertificateIsNotFoundWithoutDecrypting() {
        CustomDomainEntity entity = domain();
        entity.setCertificatePem(null);
        entity.setPrivateKeyCipher(null);
        stubDomain(entity);

        BizException e = assertThrows(BizException.class, () -> service.revealCert(TENANT, DOMAIN_ID));

        assertEquals(ErrorCode.NOT_FOUND, e.getErrorCode());
        verifyNoInteractions(dataCryptoService);
        verifyNoInteractions(auditService);
    }

    @Test
    @DisplayName("拒绝只有证书没有私钥同样：半份材料装不上反代，回一个空私钥只会让运维以为装好了")
    void certificateWithoutPrivateKeyIsAlsoNotFound() {
        CustomDomainEntity entity = domain();
        entity.setPrivateKeyCipher(null);
        stubDomain(entity);

        assertThrows(BizException.class, () -> service.revealCert(TENANT, DOMAIN_ID));
        verifyNoInteractions(dataCryptoService);
    }

    @Test
    @DisplayName("别的租户的域名取不到，且不触发解密")
    void anotherTenantsDomainIsForbidden() {
        CustomDomainEntity entity = domain();
        entity.setTenantId(OTHER_TENANT);
        stubDomain(entity);

        BizException e = assertThrows(BizException.class, () -> service.revealCert(TENANT, DOMAIN_ID));

        assertEquals(ErrorCode.TENANT_FORBIDDEN, e.getErrorCode());
        verifyNoInteractions(dataCryptoService);
    }

    @Test
    @DisplayName("解密只按密文里的 keyId 走，不带租户参数：平台管理员代租户取回也能解开")
    void decryptionIsKeyedByTheCiphertextNotTheCallerTenant() {
        stubDomain(domain());
        when(dataCryptoService.decrypt(CIPHER)).thenReturn(KEY_PEM);

        service.revealCert(TENANT, DOMAIN_ID);

        verify(dataCryptoService).decrypt(CIPHER);
        verifyNoMoreInteractions(dataCryptoService);
    }

    @Test
    @DisplayName("已过期的证书仍能取回：取回是为了换证书，过期时最需要它")
    void anExpiredCertificateIsStillRevealable() {
        CustomDomainEntity entity = domain();
        entity.setCertNotAfter(LocalDateTime.now().minusDays(1));
        stubDomain(entity);
        when(dataCryptoService.decrypt(CIPHER)).thenReturn(KEY_PEM);

        Map<String, Object> result = service.revealCert(TENANT, DOMAIN_ID);

        assertEquals("EXPIRED", result.get("certState"));
        assertEquals(KEY_PEM, result.get("privateKeyPem"));
    }

    private void stubDomain(CustomDomainEntity entity) {
        when(domainMapper.selectById(any())).thenReturn(entity);
    }

    private static CustomDomainEntity domain() {
        CustomDomainEntity entity = new CustomDomainEntity();
        entity.setId(DOMAIN_ID);
        entity.setTenantId(TENANT);
        entity.setDomain("login.example.com");
        entity.setSslMode("MANUAL");
        entity.setCertificatePem(CERT_PEM);
        entity.setPrivateKeyCipher(CIPHER);
        entity.setCertNotBefore(LocalDateTime.now().minusDays(10));
        entity.setCertNotAfter(LocalDateTime.now().plusDays(200));
        entity.setVerified(1);
        entity.setStatus("ACTIVE");
        return entity;
    }
}