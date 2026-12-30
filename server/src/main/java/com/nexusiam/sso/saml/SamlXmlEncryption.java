package com.nexusiam.sso.saml;

import com.nexusiam.common.api.BizException;
import com.nexusiam.common.api.ErrorCode;
import org.w3c.dom.Document;
import org.w3c.dom.Element;

import javax.crypto.Cipher;
import javax.crypto.spec.IvParameterSpec;
import javax.crypto.spec.SecretKeySpec;
import java.security.GeneralSecurityException;
import java.security.PublicKey;
import java.security.SecureRandom;
import java.security.cert.X509Certificate;

/**
 * SAML 断言的 XML Encryption：把 {@code saml:Assertion} 换成 {@code saml:EncryptedAssertion}。
 *
 * <p><b>调用顺序是协议约束，不是实现细节。</b>断言必须<b>先签名、后加密</b>：SP 解出来的是一份
 * 带 {@code ds:Signature} 的明文断言，它验的是 IdP 对明文的签名。反过来（先加密再签）SP 拿不到
 * 可验签的对象，签名会落在 {@code EncryptedData} 上 —— 谁都能替换那段密文。</p>
 *
 * <p>算法选型见 {@link SamlConstants#XENC_AES256_CBC} 与 {@link SamlConstants#XENC_RSA_OAEP}：
 * 内容用 AES-256-CBC（IV 按 XML Encryption 1.0 §5.2 前置在 {@code CipherValue}），
 * 对称密钥用 SP 证书的 RSA 公钥做 RSA-OAEP 封装。整条链上没有任何一处把明文密钥写进报文。</p>
 *
 * <p>加密后的 Response 仍然是一个合法的 {@code samlp:Response}：Assertion 的位置被
 * {@code EncryptedAssertion} 取而代之，Status 与 Issuer 照常可读 —— 这是 SP 先看状态码、
 * 再去解密断言的前提。</p>
 */
public final class SamlXmlEncryption {

    private static final SecureRandom RANDOM = new SecureRandom();

    private SamlXmlEncryption() {
    }

    /**
     * 就地把 {@code response} 里的 {@code assertion} 替换成一个 {@code saml:EncryptedAssertion}。
     *
     * @param spCertificatePem SP 的 X.509 证书（PEM 或纯 Base64 DER），必须是 RSA 证书
     * @throws BizException SP 证书缺失/不可解析/不是 RSA 时抛出；<b>绝不退回明文断言</b>
     */
    public static void replaceWithEncryptedAssertion(Document document, Element response, Element assertion,
                                                     String spCertificatePem) {
        if (document == null || response == null || assertion == null) {
            throw new BizException(ErrorCode.CRYPTO_ERROR, "断言加密缺少目标元素");
        }
        if (!SamlXmlSupport.hasText(spCertificatePem)) {
            // 失败关闭：SP 声明要加密而本站发明文时，多数 SP 会直接拒收；更严重的是
            // 那些「有 EncryptedAssertion 就用、没有就当明文处理」的实现会把一份明文断言照单全收
            throw new BizException(ErrorCode.VALIDATION_FAILED,
                    "SP 开启了断言加密（encryptAssertion），但没有配置 SP 证书，无法加密断言");
        }
        X509Certificate certificate = SamlCertificateSupport.parse(spCertificatePem);
        PublicKey publicKey = SamlCertificateSupport.encryptionPublicKey(certificate);

        byte[] key = new byte[SamlConstants.AES_KEY_BYTES];
        RANDOM.nextBytes(key);
        byte[] cipherValue = aesEncrypt(key, serializeForEncryption(assertion));
        byte[] wrappedKey = rsaWrap(publicKey, key);

        Element encryptedAssertion = buildEncryptedAssertion(document, certificate, wrappedKey, cipherValue);
        // replaceChild 而不是「删了再追加」：EncryptedAssertion 必须留在 Assertion 原来的位置
        // （Status 之后），否则 Response 的元素顺序不符合 schema，SP 解析阶段就失败
        response.replaceChild(encryptedAssertion, assertion);
    }

    // ================================================================== 结构

    private static Element buildEncryptedAssertion(Document document, X509Certificate certificate,
                                                   byte[] wrappedKey, byte[] cipherValue) {
        Element encryptedAssertion = document.createElementNS(SamlConstants.NS_SAML,
                SamlConstants.PFX_SAML + ":EncryptedAssertion");
        // xenc 前缀原本只出现在这一棵子树里（Response 根只声明 samlp / saml / ds），就地声明
        encryptedAssertion.setAttributeNS(SamlConstants.NS_XMLNS,
                "xmlns:" + SamlConstants.PFX_XENC, SamlConstants.NS_XENC);

        Element encryptedData = SamlXmlSupport.appendElement(document, encryptedAssertion,
                SamlConstants.NS_XENC, SamlConstants.PFX_XENC, "EncryptedData");
        encryptedData.setAttribute("Type", SamlConstants.XENC_TYPE_ELEMENT);
        encryptionMethod(document, encryptedData, SamlConstants.XENC_AES256_CBC);

        Element keyInfo = SamlXmlSupport.appendElement(document, encryptedData,
                SamlConstants.NS_DS, SamlConstants.PFX_DS, "KeyInfo");
        Element encryptedKey = SamlXmlSupport.appendElement(document, keyInfo,
                SamlConstants.NS_XENC, SamlConstants.PFX_XENC, "EncryptedKey");
        encryptionMethod(document, encryptedKey, SamlConstants.XENC_RSA_OAEP);

        /*
         * 把 SP 证书的 DER 一并放进来。它不是秘密（就是 SP 自己的公钥），作用是让 SP 在
         * 轮换证书期间能认出这份密文是用哪一张加的 —— 少了它，SP 只能逐个私钥试，
         * 而失败信息通常只有一句「unable to decrypt」。
         */
        Element keyKeyInfo = SamlXmlSupport.appendElement(document, encryptedKey,
                SamlConstants.NS_DS, SamlConstants.PFX_DS, "KeyInfo");
        Element x509Data = SamlXmlSupport.appendElement(document, keyKeyInfo,
                SamlConstants.NS_DS, SamlConstants.PFX_DS, "X509Data");
        SamlXmlSupport.appendTextElement(document, x509Data, SamlConstants.NS_DS,
                SamlConstants.PFX_DS, "X509Certificate", SamlCertificateSupport.base64Der(certificate));

        Element keyCipherData = SamlXmlSupport.appendElement(document, encryptedKey,
                SamlConstants.NS_XENC, SamlConstants.PFX_XENC, "CipherData");
        SamlXmlSupport.appendTextElement(document, keyCipherData, SamlConstants.NS_XENC,
                SamlConstants.PFX_XENC, "CipherValue", SamlBindingCodec.encodeBase64(wrappedKey));

        Element cipherData = SamlXmlSupport.appendElement(document, encryptedData,
                SamlConstants.NS_XENC, SamlConstants.PFX_XENC, "CipherData");
        SamlXmlSupport.appendTextElement(document, cipherData, SamlConstants.NS_XENC,
                SamlConstants.PFX_XENC, "CipherValue", SamlBindingCodec.encodeBase64(cipherValue));
        return encryptedAssertion;
    }

    private static void encryptionMethod(Document document, Element parent, String algorithm) {
        Element method = SamlXmlSupport.appendElement(document, parent,
                SamlConstants.NS_XENC, SamlConstants.PFX_XENC, "EncryptionMethod");
        method.setAttribute("Algorithm", algorithm);
    }

    /**
     * 把断言序列化成「能独立解析」的一段 XML。
     *
     * <p>密文里存的是字节，SP 解密后会把这段字节当成一个<b>独立文档</b>解析。而签名后的断言元素
     * 自己并不声明 {@code xmlns:saml} / {@code xmlns:ds} —— 它们是从 Response 根上继承的。
     * 直接序列化单个元素，明文里就会出现没有声明的前缀，SP 解得开密文却解析不了 XML。
     * 这两个声明就是为此补的（{@code xs} / {@code xsi} 在 AttributeStatement 上自带，不用动）。</p>
     */
    private static byte[] serializeForEncryption(Element assertion) {
        Document detached = SamlXmlSupport.newDocument();
        Element clone = (Element) detached.importNode(assertion, true);
        detached.appendChild(clone);
        declareIfMissing(clone, SamlConstants.PFX_SAML, SamlConstants.NS_SAML);
        declareIfMissing(clone, SamlConstants.PFX_DS, SamlConstants.NS_DS);
        return SamlXmlSupport.toBytes(detached);
    }

    private static void declareIfMissing(Element element, String prefix, String namespace) {
        if (!element.hasAttributeNS(SamlConstants.NS_XMLNS, prefix)) {
            element.setAttributeNS(SamlConstants.NS_XMLNS, "xmlns:" + prefix, namespace);
        }
    }

    // ================================================================== 算法

    /** AES-256-CBC，返回 IV + 密文（XML Encryption §5.2 的前置 IV 约定）。 */
    private static byte[] aesEncrypt(byte[] key, byte[] plaintext) {
        try {
            byte[] iv = new byte[SamlConstants.AES_BLOCK_BYTES];
            RANDOM.nextBytes(iv);
            Cipher cipher = Cipher.getInstance(SamlConstants.JCA_AES_CBC);
            cipher.init(Cipher.ENCRYPT_MODE, new SecretKeySpec(key, "AES"), new IvParameterSpec(iv));
            byte[] encrypted = cipher.doFinal(plaintext);
            byte[] out = new byte[iv.length + encrypted.length];
            System.arraycopy(iv, 0, out, 0, iv.length);
            System.arraycopy(encrypted, 0, out, iv.length, encrypted.length);
            return out;
        } catch (GeneralSecurityException e) {
            throw new BizException(ErrorCode.CRYPTO_ERROR,
                    "断言内容加密失败: " + SamlXmlSupport.safeMessage(e));
        }
    }

    private static byte[] rsaWrap(PublicKey publicKey, byte[] key) {
        try {
            Cipher cipher = Cipher.getInstance(SamlConstants.JCA_RSA_OAEP);
            cipher.init(Cipher.ENCRYPT_MODE, publicKey);
            return cipher.doFinal(key);
        } catch (GeneralSecurityException e) {
            throw new BizException(ErrorCode.CRYPTO_ERROR,
                    "断言密钥封装失败: " + SamlXmlSupport.safeMessage(e));
        }
    }
}
