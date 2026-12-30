package com.nexusiam.sso.saml;

import com.nexusiam.common.api.BizException;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.w3c.dom.Document;
import org.w3c.dom.Element;
import org.w3c.dom.Node;

import javax.crypto.Cipher;
import javax.crypto.spec.IvParameterSpec;
import javax.crypto.spec.SecretKeySpec;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.PrivateKey;
import java.time.Instant;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * SAML 断言加密（EncryptedAssertion）的端到端校验：签发 → 拆报文 → 用 SP 私钥解密 → 验签。
 *
 * <p>这里守三件容易在对接时才暴露的事：</p>
 * <ol>
 *   <li><b>顺序</b>：断言先签名再被加密，Response 的签名盖在密文之上。反过来（先加密再签名）时
 *       SP 拿到的是「对一段密文的签名」，它无法证明明文出自 IdP —— 本周报文的
 *       {@code responseSignatureCoversEncryptedAssertion} 就是钉这个顺序的。</li>
 *   <li><b>可解析</b>：密文解密出来必须是能独立解析的 XML。签名元素的 {@code xmlns:saml} /
 *       {@code xmlns:ds} 是从 Response 根继承的，不补声明就会出现「解得开密文、解析不了 XML」。</li>
 *   <li><b>失败关闭</b>：缺 SP 证书、证书不是 RSA 时直接抛错，绝不退回明文断言 ——
 *       那等于让「声明了要加密」的 SP 收到一份明文。</li>
 * </ol>
 */
class SamlXmlEncryptionTest {

    private static final String IDP_ENTITY_ID = "https://idp.example.com/saml2";
    private static final String SP_ENTITY_ID = "https://sp.example.com/saml/metadata";
    private static final String ACS_URL = "https://sp.example.com/saml/acs";

    private static KeyPair idpKeyPair;
    private static String idpCertificatePem;
    private static KeyPair spKeyPair;
    private static String spCertificatePem;

    @BeforeAll
    static void generateKeys() {
        idpKeyPair = rsaKeyPair();
        idpCertificatePem = SamlCertificateSupport.selfSignedPem(idpKeyPair, "CN=idp.example.com", null, null);
        spKeyPair = rsaKeyPair();
        spCertificatePem = SamlCertificateSupport.selfSignedPem(spKeyPair, "CN=sp.example.com", null, null);
    }

    @Test
    @DisplayName("报文体里不再有明文断言，EncryptedAssertion 落在 Status 之后")
    void assertionIsReplacedByEncryptedAssertion() {
        SamlResponseBuilder.BuiltResponse built = build(true, false, spCertificatePem);
        Element response = built.document().getDocumentElement();

        assertNull(SamlXmlSupport.firstChild(response, SamlConstants.NS_SAML, "Assertion"),
                "开启加密后绝不能同时下发明文断言");
        Element encryptedAssertion = SamlXmlSupport.firstChild(response, SamlConstants.NS_SAML,
                "EncryptedAssertion");
        assertNotNull(encryptedAssertion, "断言位置必须换成 saml:EncryptedAssertion");

        assertEquals(List.of("Issuer", "Status", "EncryptedAssertion"), childOrder(response),
                "EncryptedAssertion 必须在 Status 之后：顺序不符 schema 时 SP 在解析阶段就失败");

        Element encryptedData = SamlXmlSupport.firstChild(encryptedAssertion, SamlConstants.NS_XENC, "EncryptedData");
        assertNotNull(encryptedData);
        assertEquals(SamlConstants.XENC_TYPE_ELEMENT, encryptedData.getAttribute("Type"),
                "必须用 Element 级加密；Content 级只加密文本节点，等于什么都没保护");
        assertEquals(SamlConstants.XENC_AES256_CBC, encryptionAlgorithm(encryptedData));

        Element encryptedKey = SamlXmlSupport.firstChild(
                SamlXmlSupport.firstChild(encryptedData, SamlConstants.NS_DS, "KeyInfo"),
                SamlConstants.NS_XENC, "EncryptedKey");
        assertNotNull(encryptedKey, "对称密钥必须经 EncryptedKey 封装，不能以明文出现");
        assertEquals(SamlConstants.XENC_RSA_OAEP, encryptionAlgorithm(encryptedKey));
        assertEquals(SamlCertificateSupport.base64Der(spCertificatePem),
                SamlXmlSupport.text(SamlXmlSupport.firstChild(SamlXmlSupport.firstChild(encryptedKey,
                        SamlConstants.NS_DS, "KeyInfo"), SamlConstants.NS_DS, "X509Data"),
                        SamlConstants.NS_DS, "X509Certificate"),
                "密文里要带上 SP 证书 DER，SP 轮换证书期间才能认出这份密文用的是哪一张");
    }

    @Test
    @DisplayName("SP 私钥解得开：明文是一份可解析、可验签的断言，NameID 与属性都在")
    void encryptedAssertionDecryptsToSignedAssertion() throws Exception {
        SamlResponseBuilder.BuiltResponse built = build(true, false, spCertificatePem);

        Element plain = decrypt(built.document(), spKeyPair.getPrivate());

        assertEquals("Assertion", plain.getLocalName());
        assertEquals(SamlConstants.NS_SAML, plain.getNamespaceURI());
        assertEquals(built.assertionId(), SamlXmlSupport.attribute(plain, "ID"),
                "审计记录的 assertionId 必须就是密文里那份断言的 ID");
        assertEquals("zhangsan", nameIdOf(plain), "解密后的断言必须带着原来的 NameID");
        assertTrue(SamlXmlSignature.verify(plain, idpKeyPair.getPublic()),
                "断言必须先签名后加密：SP 解出来的明文要能验出 IdP 的签名");
    }

    @Test
    @DisplayName("Response 签名在加密之后计算，仍可直接验签（证明签名覆盖的是密文）")
    void responseSignatureCoversEncryptedAssertion() {
        SamlResponseBuilder.BuiltResponse built = build(true, true, spCertificatePem);

        assertTrue(SamlXmlSignature.verify(built.document().getDocumentElement(), idpKeyPair.getPublic()),
                "先加密再签 Response 才能验得过；顺序写反会让每次登录都在 SP 侧签名校验失败");
    }

    @Test
    @DisplayName("开了加密却没有 SP 证书：直接失败，绝不退回明文断言")
    void missingSpCertificateFailsClosed() {
        BizException error = assertThrows(BizException.class, () -> build(true, false, null));

        assertTrue(error.getMessage().contains("证书"), "错误信息要说清缺的是 SP 证书：" + error.getMessage());
    }

    @Test
    @DisplayName("SP 证书是 EC：保存期就该拒，不能拖到第一次登录才报 unable to decrypt")
    void ecCertificateIsRejected() {
        String ecCertificate = SamlCertificateSupport.selfSignedPem(ecKeyPair(),
                "CN=sp-ec.example.com", null, null);

        BizException error = assertThrows(BizException.class, () -> build(true, false, ecCertificate));

        assertTrue(error.getMessage().contains("RSA"), "错误信息要给出可行的替代方案：" + error.getMessage());
    }

    // ================================================================== 夹具

    private static SamlResponseBuilder.BuiltResponse build(boolean encrypt, boolean signResponse,
                                                          String spCertificate) {
        SamlResponseBuilder.AssertionSpec spec = new SamlResponseBuilder.AssertionSpec(
                IDP_ENTITY_ID,
                SP_ENTITY_ID,
                ACS_URL,
                "_request-1",
                new SamlNameIdResolver.ResolvedNameId("zhangsan", SamlConstants.NAMEID_UNSPECIFIED),
                List.of(new SamlAttributeResolver.SamlAttribute("email", List.of("zhangsan@example.com"))),
                "session-1",
                Instant.now(),
                true,
                signResponse,
                encrypt,
                spCertificate,
                idpKeyPair.getPrivate(),
                idpCertificatePem,
                SamlConstants.SIG_RSA_SHA256);
        return SamlResponseBuilder.buildSuccess(spec);
    }

    private static String nameIdOf(Element assertion) {
        Element subject = SamlXmlSupport.firstChild(assertion, SamlConstants.NS_SAML, "Subject");
        return SamlXmlSupport.text(subject, SamlConstants.NS_SAML, "NameID");
    }

    private static String encryptionAlgorithm(Element parent) {
        Element method = SamlXmlSupport.firstChild(parent, SamlConstants.NS_XENC, "EncryptionMethod");
        return method == null ? null : method.getAttribute("Algorithm");
    }

    private static List<String> childOrder(Element parent) {
        List<String> names = new ArrayList<>();
        for (Node child = parent.getFirstChild(); child != null; child = child.getNextSibling()) {
            if (child.getNodeType() == Node.ELEMENT_NODE) {
                names.add(child.getLocalName());
            }
        }
        return names;
    }

    /** 按 XML Encryption 1.0 的解密顺序还原：先 RSA 解出对称密钥，再用前置 IV 做 AES 解密。 */
    private static Element decrypt(Document document, PrivateKey spPrivateKey) throws Exception {
        Element encryptedAssertion = SamlXmlSupport.firstChild(document.getDocumentElement(),
                SamlConstants.NS_SAML, "EncryptedAssertion");
        Element encryptedData = SamlXmlSupport.firstChild(encryptedAssertion,
                SamlConstants.NS_XENC, "EncryptedData");
        byte[] cipherValue = cipherValue(encryptedData);

        Element encryptedKey = SamlXmlSupport.firstChild(
                SamlXmlSupport.firstChild(encryptedData, SamlConstants.NS_DS, "KeyInfo"),
                SamlConstants.NS_XENC, "EncryptedKey");
        Cipher rsa = Cipher.getInstance(SamlConstants.JCA_RSA_OAEP);
        rsa.init(Cipher.DECRYPT_MODE, spPrivateKey);
        byte[] key = rsa.doFinal(cipherValue(encryptedKey));

        Cipher aes = Cipher.getInstance(SamlConstants.JCA_AES_CBC);
        aes.init(Cipher.DECRYPT_MODE, new SecretKeySpec(key, "AES"),
                new IvParameterSpec(Arrays.copyOfRange(cipherValue, 0, SamlConstants.AES_BLOCK_BYTES)));
        byte[] plaintext = aes.doFinal(cipherValue, SamlConstants.AES_BLOCK_BYTES,
                cipherValue.length - SamlConstants.AES_BLOCK_BYTES);

        // 走生产同一条解析路径：它会同时标记 ID 属性，签名验签才能解引用
        Document detached = SamlXmlSupport.parse(plaintext);
        Element root = detached.getDocumentElement();
        assertEquals(1, root.getElementsByTagNameNS(SamlConstants.NS_DS, "Signature").getLength(),
                "解密出来的断言应当带着 IdP 的 ds:Signature");
        return root;
    }

    private static byte[] cipherValue(Element parent) {
        Element cipherData = SamlXmlSupport.firstChild(parent, SamlConstants.NS_XENC, "CipherData");
        return SamlBindingCodec.decodeBase64(SamlXmlSupport.text(cipherData,
                SamlConstants.NS_XENC, "CipherValue"));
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

    private static KeyPair ecKeyPair() {
        try {
            KeyPairGenerator generator = KeyPairGenerator.getInstance("EC");
            generator.initialize(new java.security.spec.ECGenParameterSpec("secp256r1"));
            return generator.generateKeyPair();
        } catch (Exception e) {
            throw new IllegalStateException(e);
        }
    }
}
