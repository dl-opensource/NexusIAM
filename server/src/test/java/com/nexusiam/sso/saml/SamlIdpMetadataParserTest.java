package com.nexusiam.sso.saml;

import com.nexusiam.common.api.BizException;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.util.List;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * 上游 IdP 元数据的导入解析（管理员粘贴/上传的那份 XML）。
 *
 * <p>这份解析是「配置能不能对上」的第一道关口：它读出的 {@code ssoUrl} 与签名证书直接决定后面
 * 能不能登进来。用例围绕两个方向：一是<b>该拒的一律当场拒</b>（只有 Artifact 绑定、没有签名证书、
 * 联合元数据、粘错方向的 SP 元数据），二是<b>该宽容的必须宽容</b>（轮转期两张证书、缺省 use、
 * 没有协议声明的描述符），否则真实世界的元数据根本导不进来。</p>
 *
 * <p>端点挑选与证书提取的规则长在 {@link SamlMetadataSupport} 里，SP 侧与 IdP 侧共用一份，
 * 所以这里的断言同时也是 SP 元数据导入的行为说明。</p>
 */
class SamlIdpMetadataParserTest {

    private static final String IDP_ENTITY_ID = "https://idp.example.com/saml2";
    private static final String REDIRECT_SSO = "https://idp.example.com/saml2/idp/SSOService.php";
    private static final String POST_SSO = "https://idp.example.com/saml2/post-sso";
    private static final String SLO_URL = "https://idp.example.com/saml2/idp/SingleLogoutService.php";

    private static String signingCertificate;
    private static String retiredCertificate;
    private static String encryptionCertificate;

    @BeforeAll
    static void generateCertificates() {
        signingCertificate = SamlCertificateSupport.selfSignedPem(rsaKeyPair(), "CN=idp.example.com", null, null);
        retiredCertificate = SamlCertificateSupport.selfSignedPem(rsaKeyPair(), "CN=idp-old.example.com", null, null);
        encryptionCertificate = SamlCertificateSupport.selfSignedPem(rsaKeyPair(),
                "CN=idp-enc.example.com", null, null);
    }

    // ================================================================== 正常导入

    @Test
    @DisplayName("标准元数据全部读齐：entityID 就是后续比对的 Issuer")
    void parsesStandardMetadata() {
        String xml = idp("<md:SingleSignOnService Binding=\"" + SamlConstants.BINDING_HTTP_REDIRECT + "\""
                + " Location=\"" + REDIRECT_SSO + "\"/>" + keyDescriptor("signing", signingCertificate));

        SamlIdpMetadataParser.ParsedIdpMetadata parsed = SamlIdpMetadataParser.parse(xml);

        assertEquals(IDP_ENTITY_ID, parsed.entityId());
        assertEquals(REDIRECT_SSO, parsed.ssoUrl());
        assertEquals(SamlMetadataSupport.BINDING_REDIRECT, parsed.ssoBinding());
        assertEquals(List.of(SamlCertificateSupport.normalizePem(signingCertificate)),
                parsed.signingCertificates());
        assertNull(parsed.sloUrl(), "没有登出端点就是 null，不得构造一个");
        assertNull(parsed.wantAssertionsSigned(), "上游没写就是没表态，与写了 false 是两回事");
    }

    @Test
    @DisplayName("字节入口与字符串入口等价：元数据既可能粘贴进来也可能下载进来")
    void byteArrayEntryMatchesStringEntry() {
        String xml = idp("<md:SingleSignOnService Binding=\"" + SamlConstants.BINDING_HTTP_POST + "\""
                + " Location=\"" + POST_SSO + "\"/>" + keyDescriptor("signing", signingCertificate));

        assertEquals(SamlIdpMetadataParser.parse(xml).ssoUrl(),
                SamlIdpMetadataParser.parse(xml.getBytes(java.nio.charset.StandardCharsets.UTF_8)).ssoUrl());
    }

    @Test
    @DisplayName("轮转窗口里新旧两张 signing 证书都要带回去：只留一张会让部分用户突然登不进来")
    void returnsEverySigningCertificate() {
        String xml = idp(sso(SamlConstants.BINDING_HTTP_REDIRECT, REDIRECT_SSO)
                + keyDescriptor("signing", signingCertificate)
                + keyDescriptor("signing", retiredCertificate));

        List<String> certificates = SamlIdpMetadataParser.parse(xml).signingCertificates();

        assertEquals(2, certificates.size(), "轮转期上游会同时公布两张，第二张绝不能丢");
        assertEquals(SamlCertificateSupport.normalizePem(signingCertificate), certificates.get(0),
                "顺序要按元数据出现顺序，管理员据此判断哪张是当前证书");
    }

    @Test
    @DisplayName("同一张证书重复出现只保留一份：候选列表变长不会放宽信任，但会让界面上重复刷屏")
    void duplicateCertificatesAreCollapsed() {
        String xml = idp(sso(SamlConstants.BINDING_HTTP_REDIRECT, REDIRECT_SSO)
                + keyDescriptor("signing", signingCertificate)
                + keyDescriptor(null, signingCertificate));

        assertEquals(1, SamlIdpMetadataParser.parse(xml).signingCertificates().size());
    }

    @Test
    @DisplayName("不带 use 的 KeyDescriptor 按规范等价 both，签名验签要用它")
    void absentUseCountsForSigning() {
        String xml = idp(sso(SamlConstants.BINDING_HTTP_REDIRECT, REDIRECT_SSO) + keyDescriptor(null, signingCertificate));

        assertEquals(1, SamlIdpMetadataParser.parse(xml).signingCertificates().size(),
                "只认 use=\"signing\" 会把最常见的单证书元数据判成没有证书");
    }

    @Test
    @DisplayName("只有加密证书时不能当签名证书用：拿它验签永远通不过")
    void encryptionOnlyDescriptorIsRejected() {
        String xml = idp(sso(SamlConstants.BINDING_HTTP_REDIRECT, REDIRECT_SSO)
                + keyDescriptor("encryption", encryptionCertificate));

        BizException error = assertThrows(BizException.class, () -> SamlIdpMetadataParser.parse(xml));

        assertTrue(error.getMessage().contains("signing"), error.getMessage());
        assertTrue(error.getMessage().contains("无法验证断言签名"), error.getMessage());
    }

    @Test
    @DisplayName("登出端点读出来即可，本平台不向上游发起登出也不因缺失而报错")
    void readsOptionalLogoutEndpoint() {
        String xml = idp(sso(SamlConstants.BINDING_HTTP_REDIRECT, REDIRECT_SSO)
                + "<md:SingleLogoutService Binding=\"" + SamlConstants.BINDING_HTTP_REDIRECT + "\""
                + " Location=\"" + SLO_URL + "\"/>"
                + keyDescriptor("signing", signingCertificate));

        SamlIdpMetadataParser.ParsedIdpMetadata parsed = SamlIdpMetadataParser.parse(xml);

        assertEquals(SLO_URL, parsed.sloUrl());
        assertEquals(SamlMetadataSupport.BINDING_REDIRECT, parsed.sloBinding());
    }

    @Test
    @DisplayName("WantAssertionsSigned 的 true / false / 缺省三种写法要能区分")
    void wantAssertionsSignedKeepsNullApartFromFalse() {
        String inner = sso(SamlConstants.BINDING_HTTP_REDIRECT, REDIRECT_SSO)
                + keyDescriptor("signing", signingCertificate);
        String enumeration = "protocolSupportEnumeration=\"" + SamlConstants.NS_SAMLP + "\"";

        assertTrue(Boolean.TRUE.equals(SamlIdpMetadataParser.parse(
                idp(inner, enumeration + " WantAssertionsSigned=\"true\"")).wantAssertionsSigned()));
        assertEquals(Boolean.FALSE, SamlIdpMetadataParser.parse(
                idp(inner, enumeration + " WantAssertionsSigned=\"false\"")).wantAssertionsSigned(),
                "写了 false 是上游明确表态，排障时与没写不是一回事");
        assertNull(SamlIdpMetadataParser.parse(idp(inner, enumeration)).wantAssertionsSigned());
    }

    // ================================================================== 端点挑选

    @Test
    @DisplayName("isDefault 优先于 index：上游靠这个属性指定该用哪个端点")
    void defaultEndpointWinsOverLowestIndex() {
        String xml = idp("<md:SingleSignOnService index=\"0\" Binding=\"" + SamlConstants.BINDING_HTTP_POST + "\""
                + " Location=\"" + POST_SSO + "\"/>"
                + "<md:SingleSignOnService index=\"3\" isDefault=\"true\" Binding=\""
                + SamlConstants.BINDING_HTTP_REDIRECT + "\" Location=\"" + REDIRECT_SSO + "\"/>"
                + keyDescriptor("signing", signingCertificate));

        assertEquals(REDIRECT_SSO, SamlIdpMetadataParser.parse(xml).ssoUrl(),
                "忽略 isDefault 会让管理员在界面上改了半天、实际仍用旧端点");
    }

    @Test
    @DisplayName("没有 isDefault 时按 index 最小，index 相同才 prefer HTTP-POST")
    void endpointTieBreakIsIndexThenPost() {
        String byIndex = idp("<md:SingleSignOnService index=\"1\" Binding=\"" + SamlConstants.BINDING_HTTP_POST + "\""
                + " Location=\"" + POST_SSO + "\"/>"
                + "<md:SingleSignOnService index=\"0\" Binding=\"" + SamlConstants.BINDING_HTTP_REDIRECT + "\""
                + " Location=\"" + REDIRECT_SSO + "\"/>" + keyDescriptor("signing", signingCertificate));
        assertEquals(REDIRECT_SSO, SamlIdpMetadataParser.parse(byIndex).ssoUrl());

        String sameIndex = idp(sso(SamlConstants.BINDING_HTTP_REDIRECT, REDIRECT_SSO)
                + sso(SamlConstants.BINDING_HTTP_POST, POST_SSO) + keyDescriptor("signing", signingCertificate));
        assertEquals(POST_SSO, SamlIdpMetadataParser.parse(sameIndex).ssoUrl(),
                "两个端点都无 index 时按 HTTP-POST 优先，这是断言最不容易被 URL 长度截断的那一个");
    }

    @Test
    @DisplayName("只有 Artifact 绑定时当场拒：本平台没有 ArtifactResolutionService，收下只会在登录时莫名失败")
    void artifactOnlyBindingIsRejected() {
        String xml = idp(sso(SamlConstants.BINDING_HTTP_ARTIFACT, "https://idp.example.com/artifact")
                + keyDescriptor("signing", signingCertificate));

        BizException error = assertThrows(BizException.class, () -> SamlIdpMetadataParser.parse(xml));

        assertTrue(error.getMessage().contains("HTTP-Artifact"), error.getMessage());
        assertTrue(error.getMessage().contains("HTTP-Redirect"),
                "要告诉管理员改成什么，只说「不支持」等于把人推回文档里翻：" + error.getMessage());
    }

    @Test
    @DisplayName("Artifact 与 Redirect 并存时选可用的那个，不因上游多公布了一个端点就拒绝整份元数据")
    void artifactIsSkippedWhenAnotherBindingExists() {
        String xml = idp(sso(SamlConstants.BINDING_HTTP_ARTIFACT, "https://idp.example.com/artifact")
                + "<md:SingleSignOnService index=\"1\" isDefault=\"true\" Binding=\""
                + SamlConstants.BINDING_HTTP_REDIRECT + "\" Location=\"" + REDIRECT_SSO + "\"/>"
                + keyDescriptor("signing", signingCertificate));

        assertEquals(REDIRECT_SSO, SamlIdpMetadataParser.parse(xml).ssoUrl());
    }

    @Test
    @DisplayName("未知绑定按 HTTP-POST 处理：出站绑定由 authnRequestBinding 决定，这里不会改变行为")
    void unknownBindingFallsBackToPost() {
        String xml = idp(sso("urn:oasis:names:tc:SAML:2.0:bindings:PAOS", REDIRECT_SSO)
                + keyDescriptor("signing", signingCertificate));

        SamlIdpMetadataParser.ParsedIdpMetadata parsed = SamlIdpMetadataParser.parse(xml);

        assertEquals(SamlMetadataSupport.BINDING_POST, parsed.ssoBinding());
        assertEquals(REDIRECT_SSO, parsed.ssoUrl());
    }

    @Test
    @DisplayName("端点没有 Location 等于没有端点：不能回一个空地址让协议层报错")
    void endpointWithoutLocationIsIgnored() {
        String xml = idp("<md:SingleSignOnService Binding=\"" + SamlConstants.BINDING_HTTP_REDIRECT + "\"/>"
                + keyDescriptor("signing", signingCertificate));

        BizException error = assertThrows(BizException.class, () -> SamlIdpMetadataParser.parse(xml));

        assertTrue(error.getMessage().contains("无法确定认证地址"), error.getMessage());
    }

    @Test
    @DisplayName("完全没有 SingleSignOnService：报的是缺端点，不是缺证书")
    void missingSsoEndpointIsRejected() {
        BizException error = assertThrows(BizException.class,
                () -> SamlIdpMetadataParser.parse(idp(keyDescriptor("signing", signingCertificate))));

        assertTrue(error.getMessage().contains("SingleSignOnService"), error.getMessage());
    }

    // ================================================================== 必须拒收

    @Test
    @DisplayName("联合元数据拒收：按 entityID 取子集会带来「粘了 A 配的却是 B」这种难以发现的错配")
    void federationMetadataIsRejected() {
        String xml = "<md:EntitiesDescriptor xmlns:md=\"" + SamlConstants.NS_METADATA + "\">"
                + idp(sso(SamlConstants.BINDING_HTTP_REDIRECT, REDIRECT_SSO)
                + keyDescriptor("signing", signingCertificate))
                + idp(sso(SamlConstants.BINDING_HTTP_REDIRECT, POST_SSO)
                + keyDescriptor("signing", signingCertificate))
                + "</md:EntitiesDescriptor>";

        BizException error = assertThrows(BizException.class, () -> SamlIdpMetadataParser.parse(xml));

        assertTrue(error.getMessage().contains("联合元数据"), error.getMessage());
        assertTrue(error.getMessage().contains("2 个"), error.getMessage());
    }

    @Test
    @DisplayName("单个实体包在 EntitiesDescriptor 里仍然接受：不少发布工具就是这么导出的")
    void singleEntityInsideEntitiesDescriptorIsAccepted() {
        String xml = "<md:EntitiesDescriptor xmlns:md=\"" + SamlConstants.NS_METADATA + "\">"
                + idp(sso(SamlConstants.BINDING_HTTP_REDIRECT, REDIRECT_SSO)
                + keyDescriptor("signing", signingCertificate)) + "</md:EntitiesDescriptor>";

        assertEquals(REDIRECT_SSO, SamlIdpMetadataParser.parse(xml).ssoUrl());
    }

    @Test
    @DisplayName("粘错了 SP 元数据：报错要直接指出该用哪个界面，否则管理员会在身份源页反复重试")
    void spMetadataGivesDirectionHint() {
        String spMetadata = "<md:EntityDescriptor xmlns:md=\"" + SamlConstants.NS_METADATA + "\""
                + " entityID=\"https://sp.example.com/saml\"><md:SPSSODescriptor"
                + " protocolSupportEnumeration=\"" + SamlConstants.NS_SAMLP + "\">"
                + "<md:AssertionConsumerService Binding=\"" + SamlConstants.BINDING_HTTP_POST + "\""
                + " Location=\"https://sp.example.com/acs\" index=\"0\"/></md:SPSSODescriptor></md:EntityDescriptor>";

        BizException error = assertThrows(BizException.class, () -> SamlIdpMetadataParser.parse(spMetadata));

        assertTrue(error.getMessage().contains("应用（SP）"), error.getMessage());
        assertTrue(error.getMessage().contains("IDPSSODescriptor"), error.getMessage());
    }

    @Test
    @DisplayName("根元素不是元数据命名空间：把期望值写进报错，管理员能立刻认出粘的是断言还是请求")
    void nonMetadataNamespaceIsRejected() {
        BizException error = assertThrows(BizException.class,
                () -> SamlIdpMetadataParser.parse("<samlp:Response xmlns:samlp=\"" + SamlConstants.NS_SAMLP
                        + "\" ID=\"_r\"/>"));

        assertTrue(error.getMessage().contains(SamlConstants.NS_METADATA), error.getMessage());
    }

    @Test
    @DisplayName("空内容与超限内容分别报错：超限绝不能送进解析器")
    void sizeAndEmptinessAreGuarded() {
        BizException empty = assertThrows(BizException.class, () -> SamlIdpMetadataParser.parse("   "));
        assertTrue(empty.getMessage().contains("为空"), empty.getMessage());

        String oversized = idp(sso(SamlConstants.BINDING_HTTP_REDIRECT, REDIRECT_SSO)
                + keyDescriptor("signing", signingCertificate)
                + "<!-- " + "x".repeat(SamlConstants.MAX_METADATA_BYTES) + " -->");
        BizException tooLarge = assertThrows(BizException.class, () -> SamlIdpMetadataParser.parse(oversized));
        assertTrue(tooLarge.getMessage().contains("上限"), tooLarge.getMessage());
    }

    @Test
    @DisplayName("EntityDescriptor 缺 entityID：没有它就无法比对 Issuer，导入没有意义")
    void missingEntityIdIsRejected() {
        String xml = "<md:EntityDescriptor xmlns:md=\"" + SamlConstants.NS_METADATA + "\">"
                + "<md:IDPSSODescriptor protocolSupportEnumeration=\"" + SamlConstants.NS_SAMLP + "\">"
                + sso(SamlConstants.BINDING_HTTP_REDIRECT, REDIRECT_SSO)
                + keyDescriptor("signing", signingCertificate) + "</md:IDPSSODescriptor></md:EntityDescriptor>";

        BizException error = assertThrows(BizException.class, () -> SamlIdpMetadataParser.parse(xml));

        assertTrue(error.getMessage().contains("entityID"), error.getMessage());
    }

    @Test
    @DisplayName("元数据里的证书归一化后就是可用的验签公钥：导入不是存档")
    void certificatesFromMetadataAreUsableAsVerificationKeys() {
        String xml = idp(sso(SamlConstants.BINDING_HTTP_REDIRECT, REDIRECT_SSO)
                + keyDescriptor("signing", signingCertificate));

        String pem = SamlIdpMetadataParser.parse(xml).signingCertificates().get(0);

        assertNotNull(SamlCertificateSupport.publicKey(pem));
        assertEquals(SamlCertificateSupport.base64Der(signingCertificate), SamlCertificateSupport.base64Der(pem),
                "验签用的公钥必须就是元数据里那一张，中间任何改写都会变成「签名永远不通」");
    }

    @Test
    @DisplayName("证书位置塞的不是 X.509：导入当场响，不留到登录时给一句「签名校验失败」")
    void malformedCertificateIsRejectedAtImportTime() {
        String xml = idp(sso(SamlConstants.BINDING_HTTP_REDIRECT, REDIRECT_SSO)
                + "<md:KeyDescriptor use=\"signing\"><ds:KeyInfo xmlns:ds=\"" + SamlConstants.NS_DS
                + "\"><ds:X509Data><ds:X509Certificate>bm90LWEtY2VydGlmaWNhdGU=</ds:X509Certificate>"
                + "</ds:X509Data></ds:KeyInfo></md:KeyDescriptor>");

        BizException error = assertThrows(BizException.class, () -> SamlIdpMetadataParser.parse(xml));

        assertTrue(error.getMessage().contains("证书"), error.getMessage());
    }

    // ================================================================== 夹具

    private static String idp(String inner) {
        return idp(inner, "protocolSupportEnumeration=\"" + SamlConstants.NS_SAMLP + "\"");
    }

    private static String idp(String inner, String descriptorAttributes) {
        return "<md:EntityDescriptor xmlns:md=\"" + SamlConstants.NS_METADATA + "\""
                + " entityID=\"" + IDP_ENTITY_ID + "\">"
                + "<md:IDPSSODescriptor " + descriptorAttributes + ">" + inner + "</md:IDPSSODescriptor>"
                + "</md:EntityDescriptor>";
    }

    private static String sso(String bindingUri, String location) {
        return "<md:SingleSignOnService Binding=\"" + bindingUri + "\" Location=\"" + location + "\"/>";
    }

    private static String keyDescriptor(String use, String certificatePem) {
        return "<md:KeyDescriptor" + (use == null ? "" : " use=\"" + use + "\"") + ">"
                + "<ds:KeyInfo xmlns:ds=\"" + SamlConstants.NS_DS + "\"><ds:X509Data><ds:X509Certificate>"
                + SamlCertificateSupport.base64Der(certificatePem)
                + "</ds:X509Certificate></ds:X509Data></ds:KeyInfo></md:KeyDescriptor>";
    }

    private static KeyPair rsaKeyPair() {
        try {
            KeyPairGenerator generator = KeyPairGenerator.getInstance("RSA");
            generator.initialize(2048);
            return generator.generateKeyPair();
        } catch (Exception e) {
            throw new IllegalStateException(e);
        }
    }
}
