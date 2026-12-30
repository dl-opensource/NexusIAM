package com.nexusiam.sso.federation.service;

import com.nexusiam.common.api.BizException;
import com.nexusiam.common.api.ErrorCode;
import com.nexusiam.common.tenant.TenantResolver;
import com.nexusiam.sso.federation.entity.UpstreamIdpEntity;
import com.nexusiam.sso.federation.provider.ProviderConfig;
import com.nexusiam.sso.saml.SamlCertificateSupport;
import com.nexusiam.sso.saml.SamlConstants;
import com.nexusiam.sso.saml.SamlMetadataSupport;
import com.nexusiam.sso.saml.SamlSigningKeyResolver;
import com.nexusiam.sso.saml.SamlSpMetadataParser;
import com.nexusiam.sso.saml.SamlUpstreamEndpoints;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.mockito.ArgumentCaptor;

import java.nio.charset.StandardCharsets;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.util.List;
import java.util.Map;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.ArgumentMatchers.isNull;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.times;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.verifyNoInteractions;
import static org.mockito.Mockito.when;

/**
 * 本平台作为 SP 的元数据发布。
 *
 * <p>这份元数据会被上游 IdP <b>导入</b>并长期留存，所以它的正确性等价于登录链路能否成立：
 * entityID 与 ACS 必须互推一致、必须能被本平台的 SP 解析器读回来（上游用的是同一套 schema）、
 * 未启用的记录也必须能取到元数据（否则「先登记进上游」与「先在本平台启用」互为前提，死锁）。</p>
 *
 * <p>租户维度单独锁：元数据端点是<b>匿名</b>可访问的（上游自动拉取元数据时不带登录态），
 * 因此它必须严格按 {@code tenantCode -> tenantId -> (tenantId, code)} 的顺序取记录，
 * 不能让 A 租户的编码取到 B 租户那条同名身份源。</p>
 */
class SamlSpMetadataServiceTest {

    private static final String IDP_CODE = "corp-saml";
    // ACS 形状里必须带租户段：code 只在租户内唯一，不带租户时两个租户的同 code 记录会发布出同一个地址
    private static final String ACS = "https://auth.example.com/sso/upstream/acme/" + IDP_CODE + "/callback";
    private static final String SP_ENTITY_ID = "https://auth.example.com/sso/upstream/acme/" + IDP_CODE + "/saml";
    private static final String CLIENT_IP = "203.0.113.7";

    private static String spCertificatePem;

    private FederationLoginService loginService;
    private UpstreamIdpService idpService;
    private SamlSigningKeyResolver keyResolver;
    private FederationAnonymousRateLimiter rateLimiter;
    private SamlSpMetadataService service;

    @BeforeEach
    void setUp() throws Exception {
        KeyPair keyPair = generateKeyPair();
        spCertificatePem = SamlCertificateSupport.selfSignedPem(keyPair, "CN=nexusiam-sp", null, null);

        loginService = mock(FederationLoginService.class);
        idpService = mock(UpstreamIdpService.class);
        keyResolver = mock(SamlSigningKeyResolver.class);
        rateLimiter = mock(FederationAnonymousRateLimiter.class);
        service = new SamlSpMetadataService(loginService, idpService, keyResolver, rateLimiter);

        when(loginService.resolvePublicTenant("acme")).thenReturn(tenant(7L, "acme"));
        when(idpService.requireByCode(7L, IDP_CODE)).thenReturn(samlIdp(IDP_CODE, "ACTIVE"));
        when(idpService.samlAcsUri("acme", IDP_CODE)).thenReturn(ACS);
        when(idpService.decryptedConfig(any())).thenReturn(new ProviderConfig(Map.of()));
        when(keyResolver.resolveForMetadata(7L, null)).thenReturn(material());
    }

    // ================================================================== 元数据内容

    @Test
    @DisplayName("发布出去的元数据能被自己的 SP 解析器读回来：上游用的就是同一套 schema")
    void metadataRoundTripsThroughTheSpParser() {
        SamlSpMetadataParser.ParsedMetadata parsed = SamlSpMetadataParser.parse(metadata());

        assertEquals(SP_ENTITY_ID, parsed.entityId());
        assertEquals(ACS, parsed.acsUrl());
        assertEquals(SamlMetadataSupport.BINDING_POST, parsed.acsBinding());
        assertNotNull(parsed.certificatePem(), "没有 KeyDescriptor 时多数 IdP 的导入界面会直接报错");
        assertEquals(SamlCertificateSupport.base64Der(spCertificatePem),
                SamlCertificateSupport.base64Der(parsed.certificatePem()),
                "上游拿到的公钥必须就是当前签名密钥那一张，否则 Audience 对了签名还是不通");
    }

    @Test
    @DisplayName("entityID 与 ACS 互推一致：管理员录入错任一个都会立即与另一个不匹配")
    void entityIdDerivesBackToTheSameAcs() {
        SamlSpMetadataParser.ParsedMetadata parsed = SamlSpMetadataParser.parse(metadata());

        assertEquals(ACS, SamlUpstreamEndpoints.acsFromEntityId(parsed.entityId()));
        assertEquals(parsed.entityId(), SamlUpstreamEndpoints.spEntityId(parsed.acsUrl()));
    }

    @Test
    @DisplayName("默认不签名时如实声明 false，同时声明要求断言签名")
    void declarationsAreTruthful() {
        String xml = new String(metadata(), StandardCharsets.UTF_8);
        SamlSpMetadataParser.ParsedMetadata parsed = SamlSpMetadataParser.parse(xml);

        assertEquals(Boolean.FALSE, parsed.wantAuthnRequestsSigned(),
                "signAuthnRequest 默认关闭，声称会签名会使上游强制校验一条本平台无法发出的签名");
        assertTrue(xml.contains("WantAssertionsSigned=\"true\""),
                "本平台确实要求签名断言，这里写 false 会让上游回未签名断言：" + xml);
    }

    @Test
    @DisplayName("开启请求签名后元数据声明 true，且 KeyDescriptor 用的就是配置指定的那把密钥")
    void signingSwitchIsReflectedInMetadataAndKeyChoice() {
        when(idpService.decryptedConfig(any())).thenReturn(new ProviderConfig(Map.of(
                "signAuthnRequest", "true", "signingKeyId", "42")));
        when(keyResolver.resolveForMetadata(7L, 42L)).thenReturn(material());

        SamlSpMetadataParser.ParsedMetadata parsed = SamlSpMetadataParser.parse(metadata());

        assertEquals(Boolean.TRUE, parsed.wantAuthnRequestsSigned(),
                "元数据必须与登录链路读同一个开关，否则上游按登记值验一条根本不存在的签名");
        // 指定了密钥就必须按它取证书：拿租户默认密钥的证书去描述另一把密钥的签名，上游必然验不通
        verify(keyResolver).resolveForMetadata(7L, 42L);
        verify(keyResolver, never()).resolveForMetadata(7L, null);
    }

    @Test
    @DisplayName("刻意不发布单点登出端点：不应答的端点写进元数据等于给上游留一个死链")
    void noLogoutEndpointIsPublished() {
        assertNull(SamlSpMetadataParser.parse(metadata()).sloUrl());
    }

    @Test
    @DisplayName("未指定 nameIdFormat 时把平台支持的四种全部公布，让上游自己挑")
    void allSupportedNameIdFormatsArePublishedByDefault() {
        SamlSpMetadataParser.ParsedMetadata parsed = SamlSpMetadataParser.parse(metadata());

        assertEquals(SamlConstants.NAMEID_FORMATS, parsed.nameIdFormats());
        assertTrue(parsed.nameIdFormats().contains(SamlConstants.NAMEID_PERSISTENT));
    }

    @Test
    @DisplayName("配置里指定了 nameIdFormat 就只公布那一个：多公布等于给上游留出挑错格式的空间")
    void configuredNameIdFormatNarrowsTheMetadata() {
        when(idpService.decryptedConfig(any())).thenReturn(new ProviderConfig(
                Map.of("nameIdFormat", SamlConstants.NAMEID_EMAIL)));

        SamlSpMetadataParser.ParsedMetadata parsed = SamlSpMetadataParser.parse(metadata());

        assertEquals(List.of(SamlConstants.NAMEID_EMAIL), parsed.nameIdFormats());
        assertEquals(SamlConstants.NAMEID_EMAIL, parsed.nameIdFormat());
    }

    // ================================================================== 取记录的方式

    @Test
    @DisplayName("未启用的记录也拿得到元数据：否则「先登记进上游」与「先在本平台启用」互为前提")
    void disabledRecordStillGetsMetadata() {
        when(idpService.requireByCode(7L, IDP_CODE)).thenReturn(samlIdp(IDP_CODE, "DISABLED"));

        String xml = new String(metadata(), StandardCharsets.UTF_8);

        assertTrue(xml.contains(SP_ENTITY_ID), xml);
    }

    @Test
    @DisplayName("不是 SAML 类型的记录没有 SP 元数据：按 NOT_FOUND 处理，界面才不会显示成一个坏链接")
    void nonSamlRecordIsNotFound() {
        UpstreamIdpEntity oidc = samlIdp(IDP_CODE, "ACTIVE");
        oidc.setType("OIDC");
        when(idpService.requireByCode(7L, IDP_CODE)).thenReturn(oidc);

        BizException error = assertThrows(BizException.class, () -> service.metadataXml("acme", IDP_CODE, CLIENT_IP));

        assertEquals(ErrorCode.NOT_FOUND, error.getErrorCode());
        assertTrue(error.getMessage().contains("不是 SAML"), error.getMessage());
        assertTrue(error.getMessage().contains("OIDC"), "要把实际类型带出来，管理员才知道是选错了身份源：" + error.getMessage());
        verifyNoInteractions(keyResolver);
    }

    @Test
    @DisplayName("没有激活的签名密钥时报错可执行：控制器要据此回 503 并指出去「签名密钥」页生成")
    void missingSigningKeySurfacesTheRemediation() {
        when(keyResolver.resolveForMetadata(7L, null)).thenThrow(
                new BizException(ErrorCode.CRYPTO_ERROR, "SAML 签名密钥未就绪：请先在「签名密钥」中生成并激活一把 RS256 SIGNING 密钥"));

        BizException error = assertThrows(BizException.class, () -> service.metadataXml("acme", IDP_CODE, CLIENT_IP));

        assertTrue(error.getMessage().contains("签名密钥"), error.getMessage());
    }

    @Test
    @DisplayName("回调地址不以 /callback 结尾时当场响：entityID 是从它反推的，静默算错会整条链路对不上")
    void acsShapeIsEnforced() {
        when(idpService.samlAcsUri("acme", IDP_CODE))
                .thenReturn("https://auth.example.com/sso/upstream/acme/" + IDP_CODE);

        BizException error = assertThrows(BizException.class, () -> service.metadataXml("acme", IDP_CODE, CLIENT_IP));

        assertTrue(error.getMessage().contains("/callback"), error.getMessage());
    }

    // ================================================================== 租户隔离

    @Test
    @DisplayName("取记录用的租户 id 来自解析结果：A 租户的编码取不到 B 租户那条同名身份源")
    void tenantIdFromResolutionDrivesTheLookup() {
        // code 只在租户内唯一（uk_idp_code = (tenant_id, code, deleted)），两条上游完全可能都叫 corp-saml
        when(loginService.resolvePublicTenant("beta")).thenReturn(tenant(8L, "beta"));
        when(idpService.requireByCode(8L, IDP_CODE)).thenReturn(samlIdp(IDP_CODE, "ACTIVE"));
        // 两个租户各自算自己那条 ACS：这里去掉 stub 就会因为推不出 entityID 而当场报错，
        // 而不是静默地拿另一个租户的地址发布元数据
        when(idpService.samlAcsUri("beta", IDP_CODE))
                .thenReturn("https://auth.example.com/sso/upstream/beta/" + IDP_CODE + "/callback");
        when(keyResolver.resolveForMetadata(8L, null)).thenReturn(material());

        service.metadataXml("acme", IDP_CODE, CLIENT_IP);
        service.metadataXml("beta", IDP_CODE, CLIENT_IP);

        ArgumentCaptor<Long> tenantIds = ArgumentCaptor.forClass(Long.class);
        verify(idpService, times(2)).requireByCode(tenantIds.capture(), eq(IDP_CODE));
        assertEquals(List.of(7L, 8L), tenantIds.getAllValues(),
                "元数据端点是匿名访问的，这里一旦漏掉租户维度，别租户的连接信息就会从这里被读走");
    }

    @Test
    @DisplayName("租户解析走的是登录链路同一套规则：元数据与 AuthnRequest 才不会各算一套")
    void tenantResolutionIsSharedWithAuthorize() {
        service.metadataXml("acme", IDP_CODE, CLIENT_IP);

        verify(loginService).resolvePublicTenant("acme");
        ArgumentCaptor<Long> tenantId = ArgumentCaptor.forClass(Long.class);
        verify(keyResolver).resolveForMetadata(tenantId.capture(), isNull());
        assertEquals(7L, tenantId.getValue(),
                "签名证书也必须按这条租户取，拿别租户的证书发布元数据会让上游永远验不过签名");
    }

    @Test
    @DisplayName("计数排在取记录之前：限流命中时一次库都不查，也不碰签名密钥")
    void rateLimitIsAcquiredBeforeAnyLookup() {
        org.mockito.Mockito.doThrow(new FederationRateLimitedException(java.time.Duration.ofSeconds(42), 30))
                .when(rateLimiter).acquireSpMetadata(CLIENT_IP);

        FederationRateLimitedException error =
                assertThrows(FederationRateLimitedException.class, this::metadata);

        assertEquals(42L, error.retryAfter().getSeconds(),
                "控制器要把这个秒数放进 Retry-After，调用方才知道要等多久");
        verifyNoInteractions(loginService, idpService, keyResolver);
    }

    // ================================================================== 夹具

    private byte[] metadata() {
        return service.metadataXml("acme", IDP_CODE, CLIENT_IP);
    }

    private static TenantResolver.TenantInfo tenant(long id, String code) {
        return new TenantResolver.TenantInfo(id, code, code, "ACTIVE", true);
    }

    private static UpstreamIdpEntity samlIdp(String code, String status) {
        UpstreamIdpEntity entity = new UpstreamIdpEntity();
        entity.setId(1L);
        entity.setTenantId(7L);
        entity.setCode(code);
        entity.setName("企业 SAML");
        entity.setType(UpstreamIdpService.TYPE_SAML);
        entity.setStatus(status);
        return entity;
    }

    private static SamlSigningKeyResolver.SamlPublicMaterial material() {
        return new SamlSigningKeyResolver.SamlPublicMaterial(null,
                SamlCertificateSupport.publicKey(spCertificatePem), spCertificatePem,
                SamlConstants.SIG_RSA_SHA256, "kid-test");
    }

    private static KeyPair generateKeyPair() throws Exception {
        KeyPairGenerator generator = KeyPairGenerator.getInstance("RSA");
        generator.initialize(2048);
        return generator.generateKeyPair();
    }
}
