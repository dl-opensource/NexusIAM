package com.nexusiam.sso.saml;

import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.w3c.dom.Element;

import java.nio.charset.StandardCharsets;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.time.Instant;

import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * 验签时的算法白名单：规范化算法与 Reference 的 Transforms 都要逐条判。
 *
 * <p>被签名的字节与被消费的节点必须绑定在一起。允许 {@code xmldsig#base64} 或 XPath 变换出现在
 * Transforms 里，就等于允许签名只覆盖子树的一小段、或者把整棵子树当成一段 Base64 文本处理，
 * 摘要仍能对上，但验签通过之后被读走的内容已经换了一批。这类构造只在验签这一步起作用，
 * 所以也只能由验签这一步拦下——前面那条「Reference URI 精确等于 {@code #自身 ID}」拦不住它。</p>
 *
 * <p>第一条用例跑的是本平台自己的签名器，确认白名单没有拒绝本站发出的正常签名。
 * 收紧白名单时容易踩这个坑：线上表现为上游全数验签失败。</p>
 */
class SamlXmlSignatureWhitelistTest {

    private static final String ID = "_acme_whitelist_1";

    private static KeyPair keyPair;
    private static String certificatePem;

    @BeforeAll
    static void material() throws Exception {
        KeyPairGenerator generator = KeyPairGenerator.getInstance("RSA");
        generator.initialize(2048);
        keyPair = generator.generateKeyPair();
        certificatePem = SamlCertificateSupport.selfSignedPem(keyPair, "CN=nexusiam-whitelist", null, null);
    }

    @Test
    @DisplayName("本平台签名器发出的签名仍可通过校验：白名单不能拒绝自己的签名")
    void ourOwnSignatureStillPasses() {
        assertTrue(SamlXmlSignature.verify(signedAssertion(), keyPair.getPublic()),
                "这条一旦失败，说明白名单漏掉了签名器实际写入的算法，线上会是全数验签失败");
    }

    @Test
    @DisplayName("Base64 变换直接拒：它让摘要盖住的是文本而不是那棵子树")
    void base64TransformIsRefused() {
        Element assertion = signedAssertion();

        replaceAlgorithm(assertion, "Transform", "http://www.w3.org/2000/09/xmldsig#base64");

        assertFalse(SamlXmlSignature.verify(assertion, keyPair.getPublic()));
    }

    @Test
    @DisplayName("XPath 变换直接拒：Kanjiratty 那一类包装攻击就是靠它让签名只覆盖一部分内容")
    void xpathTransformIsRefused() {
        Element assertion = signedAssertion();

        replaceAlgorithm(assertion, "Transform", "http://www.w3.org/TR/1999/REC-xpath-19991116");

        assertFalse(SamlXmlSignature.verify(assertion, keyPair.getPublic()));
    }

    @Test
    @DisplayName("CanonicalizationMethod 换成非白名单算法时同样拒：它决定的是验的究竟是哪串字节")
    void canonicalizationMethodIsWhitelistedToo() {
        Element assertion = signedAssertion();

        replaceAlgorithm(assertion, "CanonicalizationMethod", "http://www.w3.org/2000/09/xmldsig#base64");

        assertFalse(SamlXmlSignature.verify(assertion, keyPair.getPublic()));
    }

    // ================================================================== 夹具

    /** 造一条只带 Issuer 的断言并完成签名：白名单判定发生在摘要之前，内容够短不影响结论。 */
    private static Element signedAssertion() {
        String xml = "<saml:Assertion xmlns:saml=\"" + SamlConstants.NS_SAML + "\" xmlns:ds=\""
                + SamlConstants.NS_DS + "\" ID=\"" + ID + "\" IssueInstant=\""
                + SamlTime.format(Instant.now()) + "\">"
                + "<saml:Issuer>https://idp.example.com/saml2</saml:Issuer>"
                + "</saml:Assertion>";
        Element assertion = SamlXmlSupport.parse(xml.getBytes(StandardCharsets.UTF_8)).getDocumentElement();
        SamlXmlSignature.sign(assertion, keyPair.getPrivate(), certificatePem,
                SamlConstants.SIG_RSA_SHA256, "ds");
        return assertion;
    }

    /** 改签名结构里第一个同名元素的 Algorithm 属性，模拟上游送来一条用了别的算法的签名。 */
    private static void replaceAlgorithm(Element assertion, String localName, String algorithm) {
        Element target = (Element) assertion.getElementsByTagNameNS(SamlConstants.NS_DS, localName).item(0);
        assertTrue(target != null, "签名结构里应当有 ds:" + localName + "，夹具失效了");
        target.setAttribute("Algorithm", algorithm);
    }
}
