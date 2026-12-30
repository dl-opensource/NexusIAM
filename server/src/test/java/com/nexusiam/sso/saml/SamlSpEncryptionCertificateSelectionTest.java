package com.nexusiam.sso.saml;

import com.nexusiam.common.api.BizException;
import com.nexusiam.common.api.ErrorCode;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.security.KeyPair;
import java.security.KeyPairGenerator;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * 断言加密「用哪张证书」这条规则的两端：配置解析（元数据）与签发选择（实体）。
 *
 * <p>为什么单独钉它：很多 SP 实现的签名证书与加密证书是两张。
 * 一旦拿签名公钥加密断言，SP 没有对应私钥，每次登录都在对方系统里报
 * {@code unable to decrypt}，而本平台每条审计都写着「签发成功」。</p>
 */
class SamlSpEncryptionCertificateSelectionTest {

    private static final KeyPair SIGNING = rsaKeyPair();
    private static final KeyPair ENCRYPTION = rsaKeyPair();
    private static final String SIGNING_PEM =
            SamlCertificateSupport.selfSignedPem(SIGNING, "CN=signing.example.com", null, null);
    private static final String ENCRYPTION_PEM =
            SamlCertificateSupport.selfSignedPem(ENCRYPTION, "CN=encryption.example.com", null, null);

    // ==================== 签发侧的选择 ====================

    @Test
    @DisplayName("登记了加密证书就用加密证书，绝不退回去用签名证书")
    void registeredEncryptionCertificateWins() {
        SamlSpEntity sp = SamlSpEntity.builder()
                .spCertificate(SIGNING_PEM)
                .encryptionCertificatePem(ENCRYPTION_PEM)
                .build();

        assertEquals(ENCRYPTION_PEM, sp.assertionEncryptionCertificate());
    }

    @Test
    @DisplayName("没登记加密证书时回落签名证书：一张证书两用是最常见的形态")
    void fallsBackToSigningCertificate() {
        SamlSpEntity sp = SamlSpEntity.builder().spCertificate(SIGNING_PEM).build();

        assertEquals(SIGNING_PEM, sp.assertionEncryptionCertificate());
    }

    @Test
    @DisplayName("两张都没有时返回 null，由校验层给出「缺证书」的报错")
    void noCertificateAtAllReturnsNull() {
        assertNull(SamlSpEntity.builder().build().assertionEncryptionCertificate());
    }

    // ==================== 元数据解析 ====================

    @Test
    @DisplayName("元数据里 signing 与 encryption 各一张时分别落到两个字段")
    void separateKeyDescriptorsAreSeparated() {
        SamlSpMetadataParser.ParsedMetadata parsed = SamlSpMetadataParser.parse(
                metadata(keyDescriptor(SIGNING_PEM, "signing"), keyDescriptor(ENCRYPTION_PEM, "encryption")));

        assertEquals(SamlCertificateSupport.base64Der(SIGNING_PEM),
                SamlCertificateSupport.base64Der(parsed.certificatePem()), "signing 证书取错");
        assertEquals(SamlCertificateSupport.base64Der(ENCRYPTION_PEM),
                SamlCertificateSupport.base64Der(parsed.encryptionCertificatePem()), "encryption 证书取错");
    }

    @Test
    @DisplayName("只有一张证书（use 缺省 = both）时不重复存 encryption，运行时自然回落")
    void singleKeyDescriptorIsNotStoredTwice() {
        SamlSpMetadataParser.ParsedMetadata parsed =
                SamlSpMetadataParser.parse(metadata(keyDescriptor(SIGNING_PEM, null)));

        assertNull(parsed.encryptionCertificatePem(),
                "同一张证书存两份会让管理员以为必须同时维护两处");
        assertEquals(SamlCertificateSupport.base64Der(SIGNING_PEM),
                SamlCertificateSupport.base64Der(parsed.certificatePem()));
    }

    @Test
    @DisplayName("signing 描述里的证书不会被当成 encryption 证书（反之亦然）")
    void keyDescriptorUseIsRespected() {
        // 只有 encryption 一张：验签无据可依，certificatePem 必须为空，不得使配置呈现「已就绪」状态
        SamlSpMetadataParser.ParsedMetadata onlyEncryption = SamlSpMetadataParser.parse(
                metadata(keyDescriptor(ENCRYPTION_PEM, "encryption")));

        assertNull(onlyEncryption.certificatePem(),
                "拿加密证书去验 AuthnRequest 签名，结果是 SP 每次请求都被拒，报错还在对方那边");
        assertEquals(SamlCertificateSupport.base64Der(ENCRYPTION_PEM),
                SamlCertificateSupport.base64Der(onlyEncryption.encryptionCertificatePem()));
    }

    @Test
    @DisplayName("EC 加密证书在保存期就被拒：RSA-OAEP 用不了它，报错要说清算法限制")
    void ecEncryptionCertificateIsRejected() {
        String ecCertificate = SamlCertificateSupport.selfSignedPem(ecKeyPair(),
                "CN=ec.example.com", null, null);

        BizException error = assertThrows(BizException.class,
                () -> SamlCertificateSupport.encryptionPublicKey(SamlCertificateSupport.parse(ecCertificate)));

        assertEquals(ErrorCode.UNSUPPORTED.getCode(), error.getCode());
        assertTrue(error.getMessage().contains("RSA"), error.getMessage());
    }

    // ==================== 夹具 ====================

    /** 拼一份最小可用的 SP 元数据，KeyDescriptor 由调用方给定。 */
    private static String metadata(String... keyDescriptors) {
        return """
                <?xml version="1.0" encoding="UTF-8"?>
                <md:EntityDescriptor xmlns:md="urn:oasis:names:tc:SAML:2.0:metadata"
                                     entityID="https://sp.example.com/saml/metadata">
                  <md:SPSSODescriptor protocolSupportEnumeration="urn:oasis:names:tc:SAML:2.0:protocol"
                                      AuthnRequestsSigned="true">
                %s\
                    <md:AssertionConsumerService Binding="urn:oasis:names:tc:SAML:2.0:bindings:HTTP-POST"
                                                 Location="https://sp.example.com/saml/acs" index="0"/>
                  </md:SPSSODescriptor>
                </md:EntityDescriptor>
                """.formatted(String.join("", keyDescriptors));
    }

    /**
     * 一张证书的描述符。{@code use} 传 null 表示不带该属性 —— 按元数据规范等价于 {@code both}，
     * 这是现实中最常见的形态（一张证书既用来签名又用来加密）。
     */
    private static String keyDescriptor(String pem, String use) {
        String open = use == null
                ? "    <md:KeyDescriptor>\n"
                : "    <md:KeyDescriptor use=\"" + use + "\">\n";
        return open + "      <ds:KeyInfo xmlns:ds=\"http://www.w3.org/2000/09/xmldsig#\">\n"
                + "        <ds:X509Data>\n          <ds:X509Certificate>"
                + SamlCertificateSupport.base64Der(pem) + "</ds:X509Certificate>\n        </ds:X509Data>\n"
                + "      </ds:KeyInfo>\n    </md:KeyDescriptor>\n";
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
