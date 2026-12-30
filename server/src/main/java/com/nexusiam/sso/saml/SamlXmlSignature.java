package com.nexusiam.sso.saml;

import com.nexusiam.common.api.BizException;
import com.nexusiam.common.api.ErrorCode;
import org.w3c.dom.Element;
import org.w3c.dom.Node;

import javax.xml.crypto.MarshalException;
import javax.xml.crypto.dsig.CanonicalizationMethod;
import javax.xml.crypto.dsig.DigestMethod;
import javax.xml.crypto.dsig.Reference;
import javax.xml.crypto.dsig.SignedInfo;
import javax.xml.crypto.dsig.Transform;
import javax.xml.crypto.dsig.XMLSignature;
import javax.xml.crypto.dsig.XMLSignatureException;
import javax.xml.crypto.dsig.XMLSignatureFactory;
import javax.xml.crypto.dsig.dom.DOMSignContext;
import javax.xml.crypto.dsig.dom.DOMValidateContext;
import javax.xml.crypto.dsig.keyinfo.KeyInfo;
import javax.xml.crypto.dsig.keyinfo.KeyInfoFactory;
import javax.xml.crypto.dsig.keyinfo.X509Data;
import javax.xml.crypto.dsig.spec.C14NMethodParameterSpec;
import javax.xml.crypto.dsig.spec.DigestMethodParameterSpec;
import javax.xml.crypto.dsig.spec.SignatureMethodParameterSpec;
import javax.xml.crypto.dsig.spec.TransformParameterSpec;
import java.security.PrivateKey;
import java.security.PublicKey;
import java.security.Signature;
import java.util.List;
import java.util.Set;

/**
 * 基于 JDK {@code javax.xml.crypto.dsig} 的 XML-DSig 签名与验签。
 *
 * <p>签名的插入位置是 SAML 的硬性顺序约束：</p>
 * <ul>
 *   <li>{@code Response}：Issuer, <b>Signature</b>, Status, Assertion...</li>
 *   <li>{@code Assertion}：Issuer, <b>Signature</b>, Subject, Conditions, AuthnStatement, AttributeStatement</li>
 * </ul>
 * <p>JDK 默认把 Signature 追加为最后一个子节点，顺序错了 SP 直接解析失败，因此签完必须重排。</p>
 *
 * <p>验签侧的 XSW（XML Signature Wrapping）防护：签名必须是"被取数据的那个元素"的直接子节点，
 * SignedInfo 只能有一条 Reference，且 Reference 的 URI 必须精确等于 {@code #<该元素的 ID>}，
 * 文档里该元素只能出现一次。三条一起才成立，避免"验一个断言的签名、用另一个未签名断言取值"。</p>
 */
public final class SamlXmlSignature {

    private static final String ID_ATTR = "ID";

    /**
     * 允许被接受的 XML-DSig 签名算法，SHA-1 与 DSA 一律拒绝。
     * 注意不要在这里再列 javax.xml.crypto.dsig.SignatureMethod 的常量 ——
     * 它们的 URI 与 SamlConstants 里的值完全相同，Set.of 遇到重复元素会在类初始化时直接抛异常。
     */
    private static final Set<String> ALLOWED_SIGNATURE_METHODS = Set.of(
            SamlConstants.SIG_RSA_SHA256, SamlConstants.SIG_RSA_SHA384, SamlConstants.SIG_RSA_SHA512,
            SamlConstants.SIG_ECDSA_SHA256, SamlConstants.SIG_ECDSA_SHA384);

    /** 允许的摘要算法：SHA-2 家族。SHA-1 与 MD5 一律拒绝。 */
    private static final Set<String> ALLOWED_DIGEST_METHODS = Set.of(
            DigestMethod.SHA256, DigestMethod.SHA384, DigestMethod.SHA512);

    /**
     * SignedInfo 的 CanonicalizationMethod 与 Reference 的 Transforms 允许出现的算法。
     *
     * <p>必须限死的原因不是算法太老，而是它们能让「被签名的字节」与「被消费的节点」脱钩：
     * {@code xmldsig#base64} 把整棵子树当成一段 Base64 文本再做规范化，XPath 变换
     * （Kanjiratty 那一类攻击）让签名只覆盖子树里的一小段，剩下的部分可以换成另一个主体。
     * 它们都只在摘要环节起作用，因此光靠「Reference URI 精确等于 {@code #自身 ID}」拦不住。</p>
     *
     * <p>刻意只列 JDK 自己的常量，不掺 {@code SamlConstants} 里的同值字符串：
     * {@code Set.of} 遇到重复元素会在类初始化时直接抛异常，本文件顶部那条注释就是踩过之后写的。</p>
     *
     * <p>c14n 1.0（非 exclusive）也留在名单里：确有老 IdP 用它发 SAML，拒了就是
     * 「对方证书没问题但登不进来」，而这两种算法在这里的差别只在注释与命名空间处理，
     * 不影响上面说的那层绑定关系。这两行只能写字面 URI：JDK 的
     * {@code CanonicalizationMethod} 接口只给了 EXCLUSIVE 两个常量，没有 c14n 1.0 的常量名。</p>
     */
    private static final Set<String> ALLOWED_CANON_ALGORITHMS = Set.of(
            Transform.ENVELOPED,
            CanonicalizationMethod.EXCLUSIVE,
            CanonicalizationMethod.EXCLUSIVE_WITH_COMMENTS,
            "http://www.w3.org/TR/2001/REC-xml-c14n-20010315",
            "http://www.w3.org/TR/2001/REC-xml-c14n-20010315#WithComments");

    private SamlXmlSignature() {
    }

    // ================================================================== 签名

    /**
     * 对 target 做 enveloped 签名并把 Signature 移动到 Issuer 之后的规范位置。
     *
     * @param target            被签元素，必须已有 ID 属性
     * @param certificatePem    写入 ds:X509Data/ds:X509Certificate 的证书 PEM
     */
    public static void sign(Element target, PrivateKey privateKey, String certificatePem,
                            String signatureMethod, String dsPrefix) {
        String id = SamlXmlSupport.attribute(target, ID_ATTR);
        if (!SamlXmlSupport.hasText(id)) {
            throw new BizException(ErrorCode.CRYPTO_ERROR, "被签名的 SAML 元素缺少 ID 属性，无法生成 Reference");
        }
        if (!SamlXmlSupport.hasText(certificatePem)) {
            throw new BizException(ErrorCode.CRYPTO_ERROR, "缺少 IdP 证书，无法在 KeyInfo 中声明签名公钥");
        }
        target.setIdAttribute(ID_ATTR, true);

        XMLSignatureFactory factory = XMLSignatureFactory.getInstance("DOM");
        try {
            List<Transform> transforms = List.of(
                    factory.newTransform(Transform.ENVELOPED, (TransformParameterSpec) null),
                    factory.newTransform(CanonicalizationMethod.EXCLUSIVE, (TransformParameterSpec) null));
            Reference reference = factory.newReference("#" + id,
                    factory.newDigestMethod(DigestMethod.SHA256, (DigestMethodParameterSpec) null),
                    transforms, null, null);
            SignedInfo signedInfo = factory.newSignedInfo(
                    factory.newCanonicalizationMethod(CanonicalizationMethod.EXCLUSIVE,
                            (C14NMethodParameterSpec) null),
                    factory.newSignatureMethod(signatureMethod, (SignatureMethodParameterSpec) null),
                    List.of(reference));

            KeyInfoFactory keyInfoFactory = factory.getKeyInfoFactory();
            // 必须是 X509Certificate 或 DER 的 byte[]，绝不能是证书的 Base64 字符串：
            // JDK 的 DOMX509Data 把 String 元素当成 X.500 名字解析，会抛
            // IllegalArgumentException("improperly specified input name: <整串 Base64>")，
            // 于是每一次 SAML 签名都失败。走 parse 而不是直接传入字节，是为了保留
            // 「证书不是合法 PEM/Base64 就在签名前明确报错」这层校验。
            X509Data x509Data = keyInfoFactory.newX509Data(
                    List.of(SamlCertificateSupport.parse(certificatePem)));
            KeyInfo keyInfo = keyInfoFactory.newKeyInfo(List.of(x509Data));

            XMLSignature signature = factory.newXMLSignature(signedInfo, keyInfo);
            DOMSignContext context = new DOMSignContext(privateKey, target);
            context.setDefaultNamespacePrefix(dsPrefix);
            context.putNamespacePrefix(XMLSignature.XMLNS, dsPrefix);
            signature.sign(context);
        } catch (MarshalException | XMLSignatureException e) {
            throw new BizException(ErrorCode.CRYPTO_ERROR, "SAML 签名失败: " + SamlXmlSupport.safeMessage(e));
        } catch (java.security.NoSuchAlgorithmException
                 | java.security.InvalidAlgorithmParameterException e) {
            throw new BizException(ErrorCode.CRYPTO_ERROR, "SAML 签名算法不可用: " + SamlXmlSupport.safeMessage(e));
        }
        repositionAfterIssuer(target);
    }

    /** 把 JDK 追加在末尾的 Signature 移到 Issuer 之后（SAML 的元素顺序约束）。 */
    private static void repositionAfterIssuer(Element target) {
        List<Element> signatures = SamlXmlSupport.children(target, SamlConstants.NS_DS, "Signature");
        if (signatures.size() != 1) {
            throw new BizException(ErrorCode.CRYPTO_ERROR,
                    "签名插入异常，期望 1 个 ds:Signature，实际 " + signatures.size() + " 个");
        }
        Element signature = signatures.get(0);
        Element issuer = SamlXmlSupport.firstChild(target, SamlConstants.NS_SAML, "Issuer");
        target.removeChild(signature);
        if (issuer == null) {
            Node first = target.getFirstChild();
            if (first == null) {
                target.appendChild(signature);
            } else {
                target.insertBefore(signature, first);
            }
            return;
        }
        Node next = issuer.getNextSibling();
        if (next == null) {
            target.appendChild(signature);
        } else {
            target.insertBefore(signature, next);
        }
    }

    /**
     * HTTP-Redirect 绑定签名：对查询串原文（{@code SAMLResponse=..&RelayState=..&SigAlg=..}）
     * 做 JCA 签名，返回 Base64。与 {@link SamlRequestParser#verifyRedirectSignature} 对称。
     */
    public static String signRedirectContent(byte[] content, PrivateKey privateKey, String signatureMethodUri) {
        String jcaAlgorithm = SamlConstants.REDIRECT_SIG_ALGS.get(signatureMethodUri);
        if (jcaAlgorithm == null) {
            throw new BizException(ErrorCode.CRYPTO_ERROR,
                    "签名算法 " + signatureMethodUri + " 不能用于 HTTP-Redirect 绑定");
        }
        try {
            Signature signature = Signature.getInstance(jcaAlgorithm);
            signature.initSign(privateKey);
            signature.update(content);
            return SamlBindingCodec.encodeBase64(signature.sign());
        } catch (java.security.NoSuchAlgorithmException | java.security.InvalidKeyException
                 | java.security.SignatureException e) {
            throw new BizException(ErrorCode.CRYPTO_ERROR,
                    "HTTP-Redirect 绑定签名失败: " + SamlXmlSupport.safeMessage(e));
        }
    }

    // ================================================================== 验签

    public static List<Element> signatureChildren(Element parent) {
        return SamlXmlSupport.children(parent, SamlConstants.NS_DS, "Signature");
    }

    /**
     * 验证 signedElement 的内嵌签名。
     *
     * @return true 表示签名存在、结构合规、Reference 精确指向 signedElement 自身且校验通过
     */
    public static boolean verify(Element signedElement, PublicKey publicKey) {
        List<Element> signatures = signatureChildren(signedElement);
        if (signatures.size() != 1) {
            return false;
        }
        String id = SamlXmlSupport.attribute(signedElement, ID_ATTR);
        if (!SamlXmlSupport.hasText(id)) {
            return false;
        }
        signedElement.setIdAttribute(ID_ATTR, true);

        Element signatureElement = signatures.get(0);
        XMLSignatureFactory factory = XMLSignatureFactory.getInstance("DOM");
        DOMValidateContext context = new DOMValidateContext(publicKey, signatureElement);
        // 校验 Reference 内部结构，任何一条子引用摘要不匹配都判定失败
        context.setProperty("org.jcp.xml.dsig.validateSecRefs", Boolean.TRUE);
        // 刻意不设自定义 URIDereferencer：JDK 的 DOMReference 只认默认解引用器产出的
        // NodeSetData/ApacheData，换成 DOMStructure 会让摘要计算走进未定义分支。
        // 外部引用的风险由下面的「Reference URI 必须精确等于 #<ID>」检查在解引用之前挡掉。

        XMLSignature signature;
        try {
            signature = factory.unmarshalXMLSignature(context);
        } catch (MarshalException e) {
            return false;
        }

        SignedInfo signedInfo = signature.getSignedInfo();
        String canonAlgorithm = signedInfo.getCanonicalizationMethod() == null
                ? null : signedInfo.getCanonicalizationMethod().getAlgorithm();
        // 规范化算法只判 null 等于「存在任意一个 CanonicalizationMethod 即可」；
        // 而真正决定「验的是哪串字节」的正是这个算法，Base64 与 XPath 写在它的位置上也能通过形式检查
        if (canonAlgorithm == null || !ALLOWED_CANON_ALGORITHMS.contains(canonAlgorithm)
                || !ALLOWED_SIGNATURE_METHODS.contains(signedInfo.getSignatureMethod().getAlgorithm())) {
            return false;
        }
        List<Reference> references = castReferences(signedInfo.getReferences());
        // XSW 防护：只接受"一条 Reference 且精确指向自身 ID"的签名
        if (references.size() != 1) {
            return false;
        }
        Reference reference = references.get(0);
        if (!("#" + id).equals(reference.getURI())) {
            return false;
        }
        if (reference.getDigestMethod() == null
                || !ALLOWED_DIGEST_METHODS.contains(reference.getDigestMethod().getAlgorithm())) {
            return false;
        }
        // Transforms 逐条按白名单判，一条都不许漏：只要有一条是 Base64 或 XPath，
        // 摘要覆盖的内容就不再是被消费的那棵子树
        List<Transform> transforms = reference.getTransforms();
        if (transforms != null) {
            for (Transform transform : transforms) {
                String algorithm = transform == null ? null : transform.getAlgorithm();
                if (algorithm == null || !ALLOWED_CANON_ALGORITHMS.contains(algorithm)) {
                    return false;
                }
            }
        }
        try {
            // XMLSignature.validate 会逐条校验 SignedInfo 里每个 Reference 的摘要值，
            // 任一条不匹配都返回 false，所以不需要（也无法）再单独去问 Reference 的摘要状态
            return signature.validate(context);
        } catch (XMLSignatureException e) {
            return false;
        }
    }

    @SuppressWarnings("unchecked")
    private static List<Reference> castReferences(List<?> raw) {
        return (List<Reference>) raw;
    }
}
