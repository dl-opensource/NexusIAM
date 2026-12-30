package com.nexusiam.sso.federation.provider.impl;

import com.nexusiam.app.entity.SigningKeyEntity;
import com.nexusiam.common.api.BizException;
import com.nexusiam.common.api.ErrorCode;
import com.nexusiam.sso.federation.provider.AuthorizePlan;
import com.nexusiam.sso.federation.provider.FederationHttpClient;
import com.nexusiam.sso.federation.provider.FederationHttpResponse;
import com.nexusiam.sso.federation.provider.ProviderCallbackContext;
import com.nexusiam.sso.federation.provider.ProviderConfig;
import com.nexusiam.sso.federation.provider.ProviderException;
import com.nexusiam.sso.federation.provider.ProviderUserInfo;
import com.nexusiam.sso.federation.service.FederationStateService;
import com.nexusiam.sso.federation.vo.ProviderCatalogVO;
import com.nexusiam.sso.federation.vo.UpstreamTestResultVO;
import com.nexusiam.sso.saml.SamlAttributeResolver;
import com.nexusiam.sso.saml.SamlBindingCodec;
import com.nexusiam.sso.saml.SamlCertificateSupport;
import com.nexusiam.sso.saml.SamlConstants;
import com.nexusiam.sso.saml.SamlNameIdResolver;
import com.nexusiam.sso.saml.SamlRequestParser;
import com.nexusiam.sso.saml.SamlResponseBuilder;
import com.nexusiam.sso.saml.SamlSigningKeyResolver;
import com.nexusiam.sso.saml.SamlUpstreamEndpoints;
import com.nexusiam.sso.saml.SamlXmlSignature;
import com.nexusiam.sso.saml.SamlXmlSupport;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.mockito.ArgumentCaptor;
import org.w3c.dom.Element;

import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.time.Duration;
import java.time.Instant;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.ArgumentMatchers.isNull;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

/**
 * 上游 SAML 联邦登录（本平台作为 SP）的适配器行为。
 *
 * <p>用例里的「上游报文」由 IdP 侧的 {@link SamlResponseBuilder} 真实签发，而不是手写 XML 字符串：
 * 只有让同一套签名代码去签、再用验签代码去验，「摘要算法或 canonical 化写坏」这类错误才会在这里
 * 暴露，而不是等客户对接时才暴露。</p>
 *
 * <p>覆盖的都是安全边界本身，按危险程度排序：证书不是那一张（别的身份源/别的租户的断言不能换
 * 本平台的会话）、Audience 不是本平台、请求关联对不上、断言重放、本版本没有解密能力时的
 * EncryptedAssertion，以及配置冲突必须当场响而不是替管理员挑一个。</p>
 */
class SamlUpstreamProviderAdapterTest {

    /** ACS 必须以 /callback 结尾：SP entityID 就是从它反推的，这是整条链路的锚点。 */
    private static final String ACS_URL = "https://auth.example.com/sso/upstream/acme-saml/callback";
    private static final String SP_ENTITY_ID = "https://auth.example.com/sso/upstream/acme-saml/saml";
    private static final String IDP_ENTITY_ID = "https://idp.example.com/saml2";
    private static final String SSO_URL = "https://idp.example.com/saml2/idp/SSOService.php";
    private static final String AUTHN_REQUEST_ID = "_acme-authn-request-1";
    private static final String NAME_ID = "saml-subject-0001";

    private static KeyPair idpKeyPair;
    private static String idpCertificatePem;
    /** 另一个身份源（或另一个租户那条上游）的密钥：它的断言绝不能被这条上游接受。 */
    private static KeyPair foreignKeyPair;
    private static String foreignCertificatePem;
    /** 轮转前的旧密钥，轮转窗口里断言可能仍由它签发。 */
    private static KeyPair retiredKeyPair;
    private static String retiredCertificatePem;
    /** 断言加密的接收方证书，与验签无关。 */
    private static KeyPair recipientKeyPair;
    private static String recipientCertificatePem;
    /** 本平台作为 SP 给 AuthnRequest 签名用的密钥。 */
    private static KeyPair spSigningKeyPair;
    private static String spSigningCertificatePem;

    private FederationStateService stateService;
    private FederationHttpClient http;
    private SamlSigningKeyResolver signingKeyResolver;
    private SamlUpstreamProviderAdapter adapter;

    @BeforeAll
    static void generateKeyMaterial() {
        idpKeyPair = rsaKeyPair();
        idpCertificatePem = SamlCertificateSupport.selfSignedPem(idpKeyPair, "CN=idp.example.com", null, null);
        foreignKeyPair = rsaKeyPair();
        foreignCertificatePem = SamlCertificateSupport.selfSignedPem(foreignKeyPair,
                "CN=other-idp.example.com", null, null);
        retiredKeyPair = rsaKeyPair();
        retiredCertificatePem = SamlCertificateSupport.selfSignedPem(retiredKeyPair,
                "CN=idp-old.example.com", null, null);
        recipientKeyPair = rsaKeyPair();
        recipientCertificatePem = SamlCertificateSupport.selfSignedPem(recipientKeyPair,
                "CN=sp.example.com", null, null);
        spSigningKeyPair = rsaKeyPair();
        spSigningCertificatePem = SamlCertificateSupport.selfSignedPem(spSigningKeyPair,
                "CN=NexusIAM SP", null, null);
    }

    @BeforeEach
    void setUp() {
        stateService = mock(FederationStateService.class);
        http = mock(FederationHttpClient.class);
        signingKeyResolver = mock(SamlSigningKeyResolver.class);
        adapter = new SamlUpstreamProviderAdapter(http, stateService, signingKeyResolver);
        when(stateService.consumeAssertion(anyString(), any(Duration.class))).thenReturn(true);
    }

    // ================================================================= 入站：正常路径

    @Test
    @DisplayName("签名断言被接受，NameID 钉成关联主键")
    void signedAssertionIsAccepted() {
        String encoded = encode(build(spec(NAME_ID, SamlConstants.NAMEID_UNSPECIFIED,
                List.of(new SamlAttributeResolver.SamlAttribute("mail", List.of("zhangsan@example.com")),
                        new SamlAttributeResolver.SamlAttribute("displayName", List.of("张三"))),
                idpKeyPair, idpCertificatePem, AUTHN_REQUEST_ID, SP_ENTITY_ID, ACS_URL, true, false)));

        ProviderUserInfo info = adapter.authenticate(manualConfig(), context(encoded));

        assertEquals(NAME_ID, info.getExternalId(),
                "关联主键必须是 NameID：属性里的 uid 换个拼写就会让同一个人落成两个账号");
        assertEquals(NAME_ID, info.linkKey());
        assertEquals("zhangsan@example.com", info.getEmail());
        assertEquals("张三", info.getDisplayName());
        assertTrue(info.getRawClaims().containsKey("mail"),
                "原始属性要留给 attribute_mapping 与审计，否则排障时无法复现上游到底发了什么");
    }

    @Test
    @DisplayName("NameID 是邮箱格式时补上 email，但绝不声明「邮箱已验证」")
    void nameIdEmailIsNotTreatedAsVerified() {
        String encoded = encode(build(spec("zhangsan@example.com", SamlConstants.NAMEID_EMAIL, List.of(),
                idpKeyPair, idpCertificatePem, AUTHN_REQUEST_ID, SP_ENTITY_ID, ACS_URL, true, false)));

        ProviderUserInfo info = adapter.authenticate(manualConfig(), context(encoded));

        assertEquals("zhangsan@example.com", info.getEmail());
        assertFalse(info.isEmailVerified(),
                "SAML 没有「邮箱已验证」语义，自动关联只认上游显式给出的声明");
    }

    @Test
    @DisplayName("断言由旧证书签发时仍能验通：轮转窗口里两张证书都必须是候选")
    void retiredCertificateStillVerifies() {
        String encoded = encode(build(spec(NAME_ID, SamlConstants.NAMEID_UNSPECIFIED, List.of(),
                retiredKeyPair, retiredCertificatePem, AUTHN_REQUEST_ID, SP_ENTITY_ID, ACS_URL, true, false)));
        // 轮转期新旧并存时只留一张的表现是「部分用户突然登不进来」，而界面上一切正常
        ProviderConfig config = config(Map.of(
                "ssoUrl", SSO_URL,
                "idpEntityId", IDP_ENTITY_ID,
                "idpCertificate", idpCertificatePem + "\n" + retiredCertificatePem));

        assertEquals(NAME_ID, adapter.authenticate(config, context(encoded)).getExternalId());
    }

    @Test
    @DisplayName("只粘贴元数据也够用：SSO 地址、entityID、证书全部从中带出")
    void metadataAloneIsEnough() {
        ProviderConfig config = config(Map.of("idpMetadataXml",
                idpMetadata(IDP_ENTITY_ID, SSO_URL, SamlConstants.BINDING_HTTP_REDIRECT, idpCertificatePem)));
        String encoded = encode(build(spec(NAME_ID, SamlConstants.NAMEID_UNSPECIFIED, List.of(),
                idpKeyPair, idpCertificatePem, AUTHN_REQUEST_ID, SP_ENTITY_ID, ACS_URL, true, false)));

        assertEquals(NAME_ID, adapter.authenticate(config, context(encoded)).getExternalId());
    }

    // ================================================================= 入站：必须拒绝

    @Test
    @DisplayName("断言由别的证书签发：验签不过就拒，绝不下探读取 NameID")
    void assertionFromAnotherCertificateIsRejected() {
        // 模拟另一个身份源的 IdP 用它自己的合法证书签了一份除签名外完全合规的断言
        String encoded = encode(build(spec("victim-account", SamlConstants.NAMEID_PERSISTENT, List.of(),
                foreignKeyPair, foreignCertificatePem, AUTHN_REQUEST_ID, SP_ENTITY_ID, ACS_URL, true, false)));

        ProviderException error = assertThrows(ProviderException.class,
                () -> adapter.authenticate(manualConfig(), context(encoded)));

        assertTrue(error.getMessage().contains("签名校验失败"), error.getMessage());
    }

    @Test
    @DisplayName("报文根本没有签名：不接受未签名断言")
    void unsignedAssertionIsRejected() {
        String encoded = encode(build(spec(NAME_ID, SamlConstants.NAMEID_UNSPECIFIED, List.of(),
                idpKeyPair, idpCertificatePem, AUTHN_REQUEST_ID, SP_ENTITY_ID, ACS_URL, false, false)));

        ProviderException error = assertThrows(ProviderException.class,
                () -> adapter.authenticate(manualConfig(), context(encoded)));

        assertTrue(error.getMessage().contains("签名校验失败"), error.getMessage());
        assertTrue(error.getMessage().contains("未签名"),
                "报错要说清是「没有签名」，管理员才会去查上游的签名设置：" + error.getMessage());
    }

    @Test
    @DisplayName("Audience 是别的 SP：同一 IdP 面向其它服务方签发的断言不能换本平台的会话")
    void audienceForAnotherSpIsRejected() {
        String encoded = encode(build(spec(NAME_ID, SamlConstants.NAMEID_UNSPECIFIED, List.of(),
                idpKeyPair, idpCertificatePem, AUTHN_REQUEST_ID,
                "https://other-sp.example.com/saml", ACS_URL, true, false)));

        BizException error = assertThrows(BizException.class,
                () -> adapter.authenticate(manualConfig(), context(encoded)));

        assertTrue(error.getMessage().contains("Audience"), error.getMessage());
    }

    @Test
    @DisplayName("Response 回答的是另一次登录：InResponseTo 与本次发起的请求 ID 不符")
    void responseForAnotherRequestIsRejected() {
        String encoded = encode(build(spec(NAME_ID, SamlConstants.NAMEID_UNSPECIFIED, List.of(),
                idpKeyPair, idpCertificatePem, "_some-other-login", SP_ENTITY_ID, ACS_URL, true, false)));

        ProviderException error = assertThrows(ProviderException.class,
                () -> adapter.authenticate(manualConfig(), context(encoded)));

        assertTrue(error.getMessage().contains("InResponseTo"), error.getMessage());
    }

    @Test
    @DisplayName("state 里没有 authnRequestId：这一跳不是本平台发起的，直接拒")
    void missingAuthnRequestIdIsRejected() {
        String encoded = encode(build(spec(NAME_ID, SamlConstants.NAMEID_UNSPECIFIED, List.of(),
                idpKeyPair, idpCertificatePem, AUTHN_REQUEST_ID, SP_ENTITY_ID, ACS_URL, true, false)));
        ProviderCallbackContext context = context(encoded);
        context.setExtraState(new LinkedHashMap<>());

        ProviderException error = assertThrows(ProviderException.class,
                () -> adapter.authenticate(manualConfig(), context));

        assertTrue(error.getMessage().contains("authnRequestId"), error.getMessage());
    }

    @Test
    @DisplayName("Destination 是别的断言消费地址")
    void destinationOfAnotherAcsIsRejected() {
        String encoded = encode(build(spec(NAME_ID, SamlConstants.NAMEID_UNSPECIFIED, List.of(),
                idpKeyPair, idpCertificatePem, AUTHN_REQUEST_ID, SP_ENTITY_ID,
                "https://auth.example.com/sso/upstream/other-idp/callback", true, false)));

        BizException error = assertThrows(BizException.class,
                () -> adapter.authenticate(manualConfig(), context(encoded)));

        assertTrue(error.getMessage().contains("Destination"), error.getMessage());
    }

    @Test
    @DisplayName("上游 Issuer 与登记的 entityID 不一致")
    void issuerMismatchIsRejected() {
        SamlResponseBuilder.AssertionSpec base = spec(NAME_ID, SamlConstants.NAMEID_UNSPECIFIED, List.of(),
                idpKeyPair, idpCertificatePem, AUTHN_REQUEST_ID, SP_ENTITY_ID, ACS_URL, true, false);
        String encoded = encode(SamlResponseBuilder.buildSuccess(new SamlResponseBuilder.AssertionSpec(
                "https://attacker.example.com", base.spEntityId(), base.acsUrl(), base.inResponseTo(),
                base.nameId(), base.attributes(), base.sessionIndex(), base.authnInstant(),
                base.signAssertion(), base.signResponse(), false, null,
                base.privateKey(), base.certificatePem(), base.signatureMethod())));

        BizException error = assertThrows(BizException.class,
                () -> adapter.authenticate(manualConfig(), context(encoded)));

        assertTrue(error.getMessage().contains("Issuer"), error.getMessage());
    }

    @Test
    @DisplayName("断言重放：同一条断言第二次使用被拒")
    void replayedAssertionIsRejected() {
        when(stateService.consumeAssertion(anyString(), any(Duration.class))).thenReturn(false);
        String encoded = encode(build(spec(NAME_ID, SamlConstants.NAMEID_UNSPECIFIED, List.of(),
                idpKeyPair, idpCertificatePem, AUTHN_REQUEST_ID, SP_ENTITY_ID, ACS_URL, true, false)));

        ProviderException error = assertThrows(ProviderException.class,
                () -> adapter.authenticate(manualConfig(), context(encoded)));

        assertTrue(error.getMessage().contains("重放"), error.getMessage());
    }

    @Test
    @DisplayName("重放表按断言 ID 记账，保留时长不短于断言的接受窗口")
    void replayKeyIsAssertionIdWithEnoughRetention() {
        String encoded = encode(build(spec(NAME_ID, SamlConstants.NAMEID_UNSPECIFIED, List.of(),
                idpKeyPair, idpCertificatePem, AUTHN_REQUEST_ID, SP_ENTITY_ID, ACS_URL, true, false)));

        adapter.authenticate(manualConfig(), context(encoded));

        ArgumentCaptor<String> id = ArgumentCaptor.forClass(String.class);
        ArgumentCaptor<Duration> ttl = ArgumentCaptor.forClass(Duration.class);
        verify(stateService).consumeAssertion(id.capture(), ttl.capture());
        assertFalse(id.getValue().isBlank(), "重放表必须以断言 ID 为键，否则同一条断言可以无限次使用");
        assertTrue(ttl.getValue().compareTo(Duration.ofMinutes(1)) >= 0,
                "保留时长至少要覆盖断言仍可被接受的这段时间，否则防重放失效：" + ttl.getValue());
    }

    @Test
    @DisplayName("EncryptedAssertion：本版本没有解密能力，明确拒绝而不是含糊失败")
    void encryptedAssertionIsRejected() {
        SamlResponseBuilder.AssertionSpec base = spec(NAME_ID, SamlConstants.NAMEID_UNSPECIFIED, List.of(),
                idpKeyPair, idpCertificatePem, AUTHN_REQUEST_ID, SP_ENTITY_ID, ACS_URL, true, false);
        String encoded = encode(SamlResponseBuilder.buildSuccess(new SamlResponseBuilder.AssertionSpec(
                base.idpEntityId(), base.spEntityId(), base.acsUrl(), base.inResponseTo(), base.nameId(),
                base.attributes(), base.sessionIndex(), base.authnInstant(),
                true, false, true, recipientCertificatePem,
                base.privateKey(), base.certificatePem(), base.signatureMethod())));

        BizException error = assertThrows(BizException.class,
                () -> adapter.authenticate(manualConfig(), context(encoded)));

        assertTrue(error.getMessage().contains("EncryptedAssertion"), error.getMessage());
    }

    @Test
    @DisplayName("没有 SAMLResponse：说清缺了哪个字段")
    void missingSamlResponseIsRejected() {
        ProviderException error = assertThrows(ProviderException.class,
                () -> adapter.authenticate(manualConfig(), context(null)));

        assertTrue(error.getMessage().contains("SAMLResponse"), error.getMessage());
    }

    @Test
    @DisplayName("一张签名证书都没配：当场响，而不是拖到第一次登录")
    void noCertificateIsRejected() {
        String encoded = encode(build(spec(NAME_ID, SamlConstants.NAMEID_UNSPECIFIED, List.of(),
                idpKeyPair, idpCertificatePem, AUTHN_REQUEST_ID, SP_ENTITY_ID, ACS_URL, true, false)));
        ProviderConfig config = config(Map.of("ssoUrl", SSO_URL, "idpEntityId", IDP_ENTITY_ID));

        ProviderException error = assertThrows(ProviderException.class,
                () -> adapter.authenticate(config, context(encoded)));

        assertTrue(error.getMessage().contains("签名证书"), error.getMessage());
    }

    // ================================================================= 配置归一

    @Test
    @DisplayName("手填与元数据冲突：当场报冲突，不替管理员挑一个")
    void manualValueConflictingWithMetadataIsRejected() {
        ProviderConfig config = config(Map.of(
                "ssoUrl", SSO_URL,
                "idpMetadataXml", idpMetadata(IDP_ENTITY_ID,
                        "https://another-idp.example.com/sso", SamlConstants.BINDING_HTTP_REDIRECT,
                        idpCertificatePem)));
        String encoded = encode(build(spec(NAME_ID, SamlConstants.NAMEID_UNSPECIFIED, List.of(),
                idpKeyPair, idpCertificatePem, AUTHN_REQUEST_ID, SP_ENTITY_ID, ACS_URL, true, false)));

        ProviderException error = assertThrows(ProviderException.class,
                () -> adapter.authenticate(config, context(encoded)));

        assertTrue(error.getMessage().contains("配置冲突"), error.getMessage());
    }

    // ================================================================= 出站

    @Test
    @DisplayName("REDIRECT 出站：地址带 SAMLRequest/RelayState，请求 ID 进 extraState")
    void redirectPlanCarriesAuthnRequestId() {
        AuthorizePlan plan = adapter.planAuthorize(manualConfig(), ACS_URL, state(), "nonce-abc");

        assertFalse(plan.isPost());
        assertTrue(plan.getUrl().startsWith(SSO_URL + "?"), plan.getUrl());
        assertTrue(plan.getUrl().contains("SAMLRequest="), plan.getUrl());
        assertTrue(plan.getUrl().contains("RelayState="),
                "RelayState 即本平台发出的 state，回调时靠它找回租户：" + plan.getUrl());
        assertFalse(plan.getUrl().contains("Signature="),
                "signAuthnRequest 默认关闭，就必须如实不发签名");
        verify(signingKeyResolver, never()).resolveForSigning(any(), any());
        String authnRequestId = plan.getExtraState().get(SamlUpstreamProviderAdapter.EXTRA_AUTHN_REQUEST_ID);
        assertNotNull(authnRequestId,
                "extraState 里必须带着 AuthnRequest ID，回调时的 InResponseTo 比对全靠它");
    }

    @Test
    @DisplayName("POST 出站：返回自动提交表单而不是 302")
    void postPlanReturnsAutoSubmittingForm() {
        ProviderConfig config = config(Map.of(
                "ssoUrl", SSO_URL,
                "idpEntityId", IDP_ENTITY_ID,
                "idpCertificate", idpCertificatePem,
                "authnRequestBinding", "POST"));

        AuthorizePlan plan = adapter.planAuthorize(config, ACS_URL, state(), "nonce-abc");

        assertTrue(plan.isPost());
        assertEquals(SSO_URL, plan.getUrl());
        assertTrue(plan.getPostBody().contains("name=\"SAMLRequest\""), plan.getPostBody());
        assertTrue(plan.getPostBody().contains("action=\"" + SSO_URL + "\""), plan.getPostBody());
    }

    @Test
    @DisplayName("REDIRECT + 开启签名：查询串签名能被本平台自己的验签代码验通")
    void redirectSignatureVerifiesWithSpPublicKey() {
        stubSigning();

        AuthorizePlan plan = adapter.planAuthorize(signingConfig("REDIRECT", null),
                ACS_URL, state(), "nonce-abc");

        String query = plan.getUrl().substring(plan.getUrl().indexOf('?') + 1);
        assertTrue(query.contains("Signature="), query);
        assertTrue(query.contains("SigAlg="), query);
        // 用 IdP 侧那一份验签器验：被签内容是查询串原文，编码顺序或参数顺序写错都会在这里失败
        SamlRequestParser.verifyRedirectSignature(SamlRequestParser.rawQueryParams(query),
                spSigningKeyPair.getPublic(), SamlConstants.PARAM_SAML_REQUEST, "AuthnRequest");
        assertFalse(SamlBindingCodec.utf8(SamlBindingCodec.decodeRedirect(
                        SamlRequestParser.percentDecode(SamlRequestParser.rawQueryParams(query)
                                .get(SamlConstants.PARAM_SAML_REQUEST).get(0))))
                        .contains("ds:Signature"),
                "Redirect 绑定的签名只能落在查询串上，XML 里再嵌一份等于自称签了但那条通道不参与判定");
    }

    @Test
    @DisplayName("POST + 开启签名：签名嵌在 XML 内且可验通，查询串签名不适用")
    void postSignatureIsEmbeddedAndVerifiable() {
        stubSigning();

        AuthorizePlan plan = adapter.planAuthorize(signingConfig("POST", null),
                ACS_URL, state(), "nonce-abc");

        assertTrue(plan.isPost());
        Element request = SamlXmlSupport.parse(SamlBindingCodec.decodePost(postedMessage(plan)))
                .getDocumentElement();
        assertTrue(SamlXmlSignature.verify(request, spSigningKeyPair.getPublic()),
                "嵌入签名必须能被 SP 公钥验通，否则上游只会回一句 signature validation failed");
    }

    @Test
    @DisplayName("未开启签名时 POST 报文里没有 ds:Signature")
    void unsignedPostCarriesNoEmbeddedSignature() {
        AuthorizePlan plan = adapter.planAuthorize(config(Map.of(
                "ssoUrl", SSO_URL, "idpCertificate", idpCertificatePem,
                "authnRequestBinding", "POST")), ACS_URL, state(), "nonce-abc");

        Element request = SamlXmlSupport.parse(SamlBindingCodec.decodePost(postedMessage(plan)))
                .getDocumentElement();
        assertTrue(SamlXmlSignature.signatureChildren(request).isEmpty(),
                "默认不签名，报文里不该出现任何签名元素");
    }

    @Test
    @DisplayName("指定的 signingKeyId 原样交给解析器，不在适配器里另挑一把")
    void signingKeyIdIsHandedToResolver() {
        stubSigning();

        adapter.planAuthorize(signingConfig("REDIRECT", "42"), ACS_URL, state(), "nonce-abc");

        verify(signingKeyResolver).resolveForSigning(isNull(), eq(42L));
    }

    @Test
    @DisplayName("开启签名但密钥解析失败：当场报错，绝不静默降级成不签名")
    void signingFailureIsNeverSilentlyDowngraded() {
        when(signingKeyResolver.resolveForSigning(any(), any()))
                .thenThrow(new BizException(ErrorCode.CRYPTO_ERROR, "SAML 签名密钥未就绪"));

        BizException error = assertThrows(BizException.class,
                () -> adapter.planAuthorize(signingConfig("REDIRECT", null),
                        ACS_URL, state(), "nonce-abc"));

        assertTrue(error.getMessage().contains("签名密钥"), error.getMessage());
    }

    @Test
    @DisplayName("非数字的 signingKeyId 当场拒绝，而不是当成未指定去回落")
    void nonNumericSigningKeyIdIsRejected() {
        ProviderException error = assertThrows(ProviderException.class,
                () -> adapter.planAuthorize(signingConfig("REDIRECT", "acme-key"),
                        ACS_URL, state(), "nonce-abc"));

        assertTrue(error.getMessage().contains("signingKeyId"), error.getMessage());
        verify(signingKeyResolver, never()).resolveForSigning(any(), any());
    }

    @Test
    @DisplayName("非法的 nameIdFormat 在发起时就拒，不把它发出去让上游用自己的术语报错")
    void invalidNameIdFormatIsRejectedAtPlanTime() {
        ProviderConfig config = config(Map.of(
                "ssoUrl", SSO_URL,
                "idpCertificate", idpCertificatePem,
                "nameIdFormat", "urn:oasis:names:tc:SAML:1.1:nameid-format:x500"));

        ProviderException error = assertThrows(ProviderException.class,
                () -> adapter.planAuthorize(config, ACS_URL, state(), "nonce-abc"));

        assertTrue(error.getMessage().contains("nameIdFormat"), error.getMessage());
    }

    // ================================================================= 自检

    @Test
    @DisplayName("自检只报告已验证的部分：「SSO 可达 + 证书可解析」，签名能否验通留给真实登录")
    void verifyIsHonestAboutWhatItChecked() {
        when(http.get(anyString(), any(), eq(false))).thenReturn(new FederationHttpResponse(
                200, "application/xml",
                idpMetadata(IDP_ENTITY_ID, SSO_URL, SamlConstants.BINDING_HTTP_REDIRECT, idpCertificatePem),
                12, "https://idp.example.com/metadata"));
        when(http.getOnce(anyString(), any(), eq(false)))
                .thenReturn(new FederationHttpResponse(200, "text/html", "<html>login</html>", 30, SSO_URL));

        UpstreamTestResultVO result = adapter.verify(config(Map.of(
                "ssoUrl", SSO_URL,
                "idpEntityId", IDP_ENTITY_ID,
                "idpCertificate", idpCertificatePem,
                "metadataUrl", "https://idp.example.com/metadata")));

        assertTrue(result.isSuccess());
        assertTrue(result.getMessage().contains("真实登录"),
                "结论必须划清边界，否则管理员会以为自检通过等于对接完成：" + result.getMessage());
    }

    @Test
    @DisplayName("自检发现上游已轮转密钥：元数据里没有一张证书在已配置集合里")
    void verifyDetectsRotatedCertificates() {
        when(http.get(anyString(), any(), eq(false))).thenReturn(new FederationHttpResponse(
                200, "application/xml",
                idpMetadata(IDP_ENTITY_ID, SSO_URL, SamlConstants.BINDING_HTTP_REDIRECT, foreignCertificatePem),
                12, "https://idp.example.com/metadata"));

        UpstreamTestResultVO result = adapter.verify(config(Map.of(
                "ssoUrl", SSO_URL,
                "idpEntityId", IDP_ENTITY_ID,
                "idpCertificate", idpCertificatePem,
                "metadataUrl", "https://idp.example.com/metadata")));

        assertFalse(result.isSuccess());
        assertTrue(result.getSteps().stream()
                        .anyMatch(step -> step.getMessage() != null && step.getMessage().contains("轮转")),
                "要给出可操作的下一步，而不是一句「元数据不一致」");
    }

    @Test
    @DisplayName("拿回来的元数据是坏的：自检报出具体原因，不落成「自检未能完成」")
    void verifyReportsBrokenMetadata() {
        UpstreamTestResultVO result = adapter.verify(config(Map.of(
                "ssoUrl", SSO_URL,
                "idpMetadataXml", "<html><body>502 Bad Gateway</body></html>")));

        assertFalse(result.isSuccess());
        assertTrue(result.getMessage().contains("元数据"), result.getMessage());
    }

    @Test
    @DisplayName("SSO 端点 404：判失败并提示常见的正确路径")
    void verifyReportsUnreachableSsoEndpoint() {
        when(http.getOnce(anyString(), any(), eq(false)))
                .thenReturn(new FederationHttpResponse(404, "text/html", "<html>Not Found</html>", 20, SSO_URL));

        UpstreamTestResultVO result = adapter.verify(config(Map.of(
                "ssoUrl", SSO_URL,
                "idpCertificate", idpCertificatePem)));

        assertFalse(result.isSuccess());
        assertTrue(result.getMessage().contains("404"), result.getMessage());
    }

    // ================================================================= 契约

    @Test
    @DisplayName("catalog 声明的键覆盖适配器实际读取的每一个键")
    void catalogCoversEveryReadKey() {
        ProviderCatalogVO catalog = adapter.catalog();

        List<String> declared = catalog.getFields().stream().map(field -> field.getName()).toList();
        for (String read : List.of("ssoUrl", "idpEntityId", "idpMetadataXml", "metadataUrl", "idpCertificate",
                "authnRequestBinding", "nameIdFormat", "forceAuthn", "providerName")) {
            assertTrue(declared.contains(read),
                    "适配器读了 " + read + " 但契约里没有，表单填了后端也读不到：" + declared);
        }
        assertEquals("SAML", catalog.getType());
        assertTrue(catalog.isAvailable());
        assertEquals("", catalog.getDefaultScope(),
                "SAML 没有 scope，契约里出现这一项会诱导管理员填一个完全不生效的值");
    }

    @Test
    @DisplayName("catalog 里的回调模板带租户段：管理员照它登记才不会拿到一句 404")
    void callbackTemplateCarriesTheTenantSegment() {
        String template = adapter.catalog().getRedirectUriTemplate();

        assertTrue(template != null && template.contains("{tenantCode}"),
                "SAML 的 ACS 已经把租户写进路径，模板里少那一段就等于给管理员一个登记上去用不了的地址: "
                        + template);
        String derived = SamlUpstreamEndpoints.acs("https://iam.example.com", "acme", "corp-saml");
        assertTrue(derived.endsWith(template.replace("{tenantCode}", "acme").replace("{code}", "corp-saml")),
                "模板与推导函数对不上：" + template + " vs " + derived);
    }

    // ================================================================= 夹具

    private static KeyPair rsaKeyPair() {
        try {
            KeyPairGenerator generator = KeyPairGenerator.getInstance("RSA");
            generator.initialize(2048);
            return generator.generateKeyPair();
        } catch (Exception e) {
            throw new IllegalStateException(e);
        }
    }

    /** state 由调用方生成，本平台用的是 64 位十六进制串；这里给一个同形状的定长值。 */
    private static String state() {
        return "0123456789abcdef0123456789abcdef";
    }

    private void stubSigning() {
        SigningKeyEntity key = new SigningKeyEntity();
        key.setKid("sp-signing-1");
        key.setAlgorithm("RS256");
        when(signingKeyResolver.resolveForSigning(any(), any()))
                .thenReturn(new SamlSigningKeyResolver.SamlSigningMaterial(key,
                        spSigningKeyPair.getPrivate(), spSigningKeyPair.getPublic(),
                        spSigningCertificatePem, SamlConstants.SIG_RSA_SHA256, key.getKid()));
    }

    private ProviderConfig signingConfig(String binding, String signingKeyId) {
        Map<String, Object> values = new LinkedHashMap<>();
        values.put("ssoUrl", SSO_URL);
        values.put("idpEntityId", IDP_ENTITY_ID);
        values.put("idpCertificate", idpCertificatePem);
        values.put("authnRequestBinding", binding);
        values.put("signAuthnRequest", "true");
        if (signingKeyId != null) {
            values.put("signingKeyId", signingKeyId);
        }
        return config(values);
    }

    /** 从自动提交表单里取出 SAMLRequest 的 Base64 载荷。 */
    private static String postedMessage(AuthorizePlan plan) {
        Matcher matcher = Pattern.compile("name=\"SAMLRequest\" value=\"([^\"]*)\"")
                .matcher(plan.getPostBody());
        assertTrue(matcher.find(), "表单里没有 SAMLRequest 字段: " + plan.getPostBody());
        // 表单壳子对 value 做了 HTML 转义，连 base64 的 '=' 填充都写成 &#61;。
        // 浏览器提交时会自动还原，测试直接读字符串就必须自己还原，否则 Base64 解码必然失败。
        return matcher.group(1)
                .replace("&#61;", "=")
                .replace("&#96;", "`")
                .replace("&#39;", "'")
                .replace("&quot;", "\"")
                .replace("&gt;", ">")
                .replace("&lt;", "<")
                .replace("&amp;", "&");
    }

    private ProviderConfig manualConfig() {
        return config(Map.of(
                "ssoUrl", SSO_URL,
                "idpEntityId", IDP_ENTITY_ID,
                "idpCertificate", idpCertificatePem));
    }

    private static ProviderConfig config(Map<String, Object> values) {
        return new ProviderConfig(new LinkedHashMap<>(values));
    }

    private static ProviderCallbackContext context(String encodedResponse) {
        Map<String, String> extra = new LinkedHashMap<>();
        extra.put(SamlUpstreamProviderAdapter.EXTRA_AUTHN_REQUEST_ID, AUTHN_REQUEST_ID);
        return ProviderCallbackContext.builder()
                .samlResponse(encodedResponse)
                .state(state())
                .redirectUri(ACS_URL)
                .extraState(extra)
                .build();
    }

    /** 除被显式改动的维度外，这就是一份「完全合规」的上游响应。 */
    private static SamlResponseBuilder.AssertionSpec spec(String nameIdValue, String nameIdFormat,
                                                          List<SamlAttributeResolver.SamlAttribute> attributes,
                                                          KeyPair signingKeyPair, String signingCertificatePem,
                                                          String inResponseTo, String spEntityId, String acsUrl,
                                                          boolean signAssertion, boolean signResponse) {
        return new SamlResponseBuilder.AssertionSpec(IDP_ENTITY_ID, spEntityId, acsUrl, inResponseTo,
                new SamlNameIdResolver.ResolvedNameId(nameIdValue, nameIdFormat),
                attributes, "session-1", Instant.now(), signAssertion, signResponse, false, null,
                signingKeyPair == null ? null : signingKeyPair.getPrivate(),
                signingCertificatePem, SamlConstants.SIG_RSA_SHA256);
    }

    private static SamlResponseBuilder.BuiltResponse build(SamlResponseBuilder.AssertionSpec spec) {
        return SamlResponseBuilder.buildSuccess(spec);
    }

    private static String encode(SamlResponseBuilder.BuiltResponse built) {
        return SamlBindingCodec.encodeBase64(SamlXmlSupport.toBytes(built.document()));
    }

    /**
     * 单张 signing 证书的最小可用 IdP 元数据。
     */
    private static String idpMetadata(String entityId, String ssoLocation, String binding, String certificatePem) {
        return """
                <md:EntityDescriptor xmlns:md="%s" entityID="%s">
                  <md:IDPSSODescriptor protocolSupportEnumeration="%s" WantAssertionsSigned="true">
                    <md:KeyDescriptor use="signing">
                      <ds:KeyInfo xmlns:ds="%s">
                        <ds:X509Data><ds:X509Certificate>%s</ds:X509Certificate></ds:X509Data>
                      </ds:KeyInfo>
                    </md:KeyDescriptor>
                    <md:SingleSignOnService Binding="%s" Location="%s"/>
                  </md:IDPSSODescriptor>
                </md:EntityDescriptor>
                """.formatted(SamlConstants.NS_METADATA, entityId, SamlConstants.NS_SAMLP,
                SamlConstants.NS_DS, SamlCertificateSupport.base64Der(certificatePem),
                binding, ssoLocation);
    }
}
