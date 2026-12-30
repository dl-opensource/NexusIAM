package com.nexusiam.app;

import com.nexusiam.app.dto.SigningKeyGenerateRequest;
import com.nexusiam.app.entity.SigningKeyEntity;
import com.nexusiam.app.key.JwkSourceFactory;
import com.nexusiam.app.mapper.SigningKeyMapper;
import com.nexusiam.app.service.SigningKeyService;
import com.nexusiam.app.vo.SigningKeyVO;
import com.nexusiam.audit.AuditService;
import com.nexusiam.common.event.IdentityEventPublisher;
import com.nexusiam.common.tenant.TenantContext;
import com.nexusiam.crypto.DataCryptoService;
import com.nexusiam.crypto.SmCryptoService;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.mockito.ArgumentCaptor;
import org.mockito.InjectMocks;
import org.mockito.Mock;
import org.mockito.MockitoAnnotations;

import java.nio.charset.StandardCharsets;
import java.security.KeyPair;
import java.security.Signature;
import java.security.interfaces.RSAPrivateCrtKey;
import java.security.interfaces.RSAPublicKey;
import java.time.LocalDateTime;
import java.util.List;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyLong;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

/**
 * 纯单元测试：不加载 Spring 上下文、不连数据库，Mapper 与加密服务全部用 Mockito 打桩。
 */
class SigningKeyServiceTest {

    private static final String CIPHER_PREFIX = "v1:SM4:dek-0-sm4:";

    @Mock
    private SigningKeyMapper keyMapper;
    @Mock
    private DataCryptoService dataCryptoService;
    @Mock
    private SmCryptoService smCryptoService;
    @Mock
    private AuditService auditService;
    @Mock
    private IdentityEventPublisher eventPublisher;
    @Mock
    private JwkSourceFactory jwkSourceFactory;

    @InjectMocks
    private SigningKeyService signingKeyService;

    private AutoCloseable mocks;

    @BeforeEach
    void setUp() {
        mocks = MockitoAnnotations.openMocks(this);
        // 本组用例操作的是平台级签名密钥（tenant_id = 0）。生效租户不再对「无上下文」
        // 回落平台租户，因此此处必须显式声明平台身份，与控制器上真实的请求上下文一致。
        TenantContext.set(TenantContext.Ctx.builder()
                .tenantId(TenantContext.PLATFORM_TENANT_ID)
                .platformAdmin(true)
                .build());
        // 打桩成"前缀 + 明文"的可逆加密，用于验证私钥确实经过 DataCryptoService 且能还原
        when(dataCryptoService.encrypt(anyLong(), anyString()))
                .thenAnswer(invocation -> CIPHER_PREFIX + invocation.getArgument(1));
        when(dataCryptoService.decrypt(anyString()))
                .thenAnswer(invocation -> {
                    String cipher = invocation.getArgument(0);
                    return cipher.startsWith(CIPHER_PREFIX) ? cipher.substring(CIPHER_PREFIX.length()) : cipher;
                });
    }

    @AfterEach
    void tearDown() throws Exception {
        TenantContext.clear();
        mocks.close();
    }

    @Test
    @DisplayName("生成 RSA2048：私钥加密落库，解密后可还原成同一把密钥并正常签名验签")
    void generateRsa2048ShouldPersistEncryptedPrivateKey() throws Exception {
        when(keyMapper.insert(any(SigningKeyEntity.class))).thenAnswer(invocation -> {
            SigningKeyEntity entity = invocation.getArgument(0);
            entity.setId(101L);
            return 1;
        });

        SigningKeyGenerateRequest request = new SigningKeyGenerateRequest();
        request.setAlgorithm("RSA2048");
        request.setUsage("SIGNING");
        request.setKeyAlias("oidc-default");

        SigningKeyVO vo = signingKeyService.generate(request);

        ArgumentCaptor<SigningKeyEntity> captor = ArgumentCaptor.forClass(SigningKeyEntity.class);
        verify(keyMapper).insert(captor.capture());
        SigningKeyEntity saved = captor.getValue();

        assertEquals("RS256", saved.getAlgorithm());
        assertEquals("RSA", saved.getKeyType());
        assertEquals(SigningKeyService.USAGE_SIGNING, saved.getKeyUsage());
        assertEquals(SigningKeyService.STATUS_PENDING, saved.getStatus());
        assertEquals(Long.valueOf(0L), saved.getTenantId());
        assertNotNull(saved.getKid());
        assertTrue(saved.getPublicKeyPem().startsWith("-----BEGIN PUBLIC KEY-----"));
        assertTrue(saved.getPrivateKeyCipher().startsWith(CIPHER_PREFIX), "私钥必须加密后落库");
        assertFalse(saved.getPrivateKeyCipher().substring(CIPHER_PREFIX.length()).contains("-----"),
                "落库的应是裸 PKCS#8 Base64，而不是 PEM");
        assertTrue(saved.getNotAfter().isAfter(saved.getNotBefore().plusDays(700)), "默认有效期约 2 年");
        verify(dataCryptoService).encrypt(eq(0L), anyString());

        // VO 只暴露公钥，不得带出私钥密文
        assertNotNull(vo.getPublicKeyPem());
        assertFalse(vo.toString().contains(saved.getPrivateKeyCipher()));

        when(keyMapper.selectById(101L)).thenReturn(saved);
        KeyPair keyPair = signingKeyService.loadKeyPair(101L);
        assertTrue(keyPair.getPrivate() instanceof RSAPrivateCrtKey);
        assertEquals(2048, ((RSAPrivateCrtKey) keyPair.getPrivate()).getModulus().bitLength());
        assertEquals(((RSAPublicKey) keyPair.getPublic()).getModulus(),
                ((RSAPrivateCrtKey) keyPair.getPrivate()).getModulus());

        byte[] payload = "nexusiam-signing-key".getBytes(StandardCharsets.UTF_8);
        Signature signer = Signature.getInstance("SHA256withRSA");
        signer.initSign(keyPair.getPrivate());
        signer.update(payload);
        byte[] signature = signer.sign();

        Signature verifier = Signature.getInstance("SHA256withRSA");
        verifier.initVerify(keyPair.getPublic());
        verifier.update(payload);
        assertTrue(verifier.verify(signature), "解密还原后的密钥可正常签名与验签");
    }

    @Test
    @DisplayName("激活新密钥：同组原 ACTIVE 密钥降级 RETIRED 并保留 7 天验签宽限期")
    void activateShouldDemotePreviousActiveKey() {
        SigningKeyEntity previous = key(1L, "kid-old", SigningKeyService.STATUS_ACTIVE);
        SigningKeyEntity target = key(2L, "kid-new", SigningKeyService.STATUS_PENDING);
        when(keyMapper.selectById(2L)).thenReturn(target);
        when(keyMapper.selectList(any())).thenReturn(List.of(previous));

        SigningKeyVO vo = signingKeyService.activate(2L);

        assertEquals(SigningKeyService.STATUS_RETIRED, previous.getStatus());
        assertEquals("kid-new", previous.getSuccessorKid());
        assertNotNull(previous.getRotatedAt());
        assertEquals(SigningKeyService.STATUS_ACTIVE, target.getStatus());
        assertNotNull(target.getRotatedAt());
        verify(keyMapper).updateById(previous);
        verify(keyMapper).updateById(target);
        verify(jwkSourceFactory).refresh();
        assertEquals("kid-new", vo.getKid());
        assertEquals(SigningKeyService.STATUS_ACTIVE, vo.getStatus());
        // 宽限期起点为降级时刻，默认 7 天
        assertEquals(previous.getRotatedAt().plusDays(7), signingKeyService.toVO(previous).getVerifiableUntil());
    }

    @Test
    @DisplayName("验签集合：ACTIVE + 宽限期内的 RETIRED，超期与已吊销的一律排除")
    void verificationKeysShouldHonourOverlapWindow() {
        SigningKeyEntity active = key(1L, "kid-active", SigningKeyService.STATUS_ACTIVE);
        SigningKeyEntity freshRetired = key(2L, "kid-retired-fresh", SigningKeyService.STATUS_RETIRED);
        freshRetired.setRotatedAt(LocalDateTime.now().minusDays(3));
        SigningKeyEntity staleRetired = key(3L, "kid-retired-stale", SigningKeyService.STATUS_RETIRED);
        staleRetired.setRotatedAt(LocalDateTime.now().minusDays(30));
        SigningKeyEntity revoked = key(4L, "kid-revoked", SigningKeyService.STATUS_REVOKED);
        when(keyMapper.selectList(any())).thenReturn(List.of(active, freshRetired, staleRetired, revoked));

        List<SigningKeyEntity> keys = signingKeyService.verificationKeys(0L, "RS256", "SIGNING");

        assertEquals(List.of("kid-active", "kid-retired-fresh"),
                keys.stream().map(SigningKeyEntity::getKid).toList());
    }

    @Test
    @DisplayName("吊销密钥：状态置 REVOKED 并刷新 JWKS 缓存")
    void revokeShouldMarkKeyRevoked() {
        SigningKeyEntity entity = key(5L, "kid-revoked", SigningKeyService.STATUS_ACTIVE);
        when(keyMapper.selectById(5L)).thenReturn(entity);

        signingKeyService.revoke(5L);

        assertEquals(SigningKeyService.STATUS_REVOKED, entity.getStatus());
        verify(keyMapper).updateById(entity);
        verify(jwkSourceFactory).refresh();
    }

    private SigningKeyEntity key(Long id, String kid, String status) {
        return SigningKeyEntity.builder()
                .id(id)
                .tenantId(0L)
                .kid(kid)
                .algorithm("RS256")
                .keyUsage(SigningKeyService.USAGE_SIGNING)
                .keyType("RSA")
                .publicKeyPem("-----BEGIN PUBLIC KEY-----\nQUJD\n-----END PUBLIC KEY-----\n")
                .privateKeyCipher(CIPHER_PREFIX + "unused")
                .notBefore(LocalDateTime.now().minusDays(1))
                .notAfter(LocalDateTime.now().plusDays(729))
                .status(status)
                .build();
    }
}
