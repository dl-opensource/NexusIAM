package com.nexusiam.sso.saml;

import org.w3c.dom.Document;
import org.w3c.dom.Element;

import java.security.PrivateKey;
import java.time.Instant;

/**
 * 构造 samlp:LogoutResponse。
 *
 * <p>元素顺序：Issuer, Signature?, Status —— 与 Response 同样的 schema 约束，
 * 签名必须插在 Issuer 之后，否则严格的 SP 会直接判定消息非法。</p>
 */
public final class SamlLogoutResponseBuilder {

    private SamlLogoutResponseBuilder() {
    }

    /**
     * @param idpEntityId     Issuer 文本
     * @param destination     SP 的 SingleLogoutService URL，可为 null（无 SLO 地址时不下发该属性）
     * @param inResponseTo    LogoutRequest 的 ID
     * @param signResponse    是否对 LogoutResponse 签名
     */
    public static Document build(String idpEntityId, String destination, String inResponseTo,
                                 String topLevelStatus, String secondLevelStatus, String statusMessage,
                                 PrivateKey privateKey, String certificatePem, String signatureMethod) {
        boolean sign = privateKey != null && SamlXmlSupport.hasText(certificatePem)
                && SamlXmlSupport.hasText(signatureMethod);
        Instant now = Instant.now();
        Document document = SamlXmlSupport.newDocument();
        Element root = document.createElementNS(SamlConstants.NS_SAMLP, SamlConstants.PFX_SAMLP + ":LogoutResponse");
        document.appendChild(root);
        declarePrefix(root, SamlConstants.PFX_SAMLP, SamlConstants.NS_SAMLP);
        declarePrefix(root, SamlConstants.PFX_SAML, SamlConstants.NS_SAML);
        declarePrefix(root, SamlConstants.PFX_DS, SamlConstants.NS_DS);

        root.setAttribute("ID", SamlResponseBuilder.newId());
        root.setAttribute("Version", "2.0");
        root.setAttribute("IssueInstant", SamlTime.format(now));
        if (SamlXmlSupport.hasText(destination)) {
            root.setAttribute("Destination", destination);
        }
        if (SamlXmlSupport.hasText(inResponseTo)) {
            root.setAttribute("InResponseTo", inResponseTo);
        }

        SamlXmlSupport.appendTextElement(document, root, SamlConstants.NS_SAML, SamlConstants.PFX_SAML,
                "Issuer", idpEntityId);

        Element status = SamlXmlSupport.appendElement(document, root,
                SamlConstants.NS_SAMLP, SamlConstants.PFX_SAMLP, "Status");
        Element statusCode = SamlXmlSupport.appendElement(document, status,
                SamlConstants.NS_SAMLP, SamlConstants.PFX_SAMLP, "StatusCode");
        statusCode.setAttribute("Value",
                topLevelStatus == null ? SamlConstants.STATUS_SUCCESS : topLevelStatus);
        if (SamlXmlSupport.hasText(secondLevelStatus)
                && !SamlConstants.STATUS_SUCCESS.equals(statusCode.getAttribute("Value"))) {
            Element nested = SamlXmlSupport.appendElement(document, statusCode,
                    SamlConstants.NS_SAMLP, SamlConstants.PFX_SAMLP, "StatusCode");
            nested.setAttribute("Value", secondLevelStatus);
        }
        if (SamlXmlSupport.hasText(statusMessage)) {
            SamlXmlSupport.appendTextElement(document, status, SamlConstants.NS_SAMLP,
                    SamlConstants.PFX_SAMLP, "StatusMessage", statusMessage);
        }

        if (sign) {
            SamlXmlSignature.sign(root, privateKey, certificatePem, signatureMethod, SamlConstants.PFX_DS);
        } else if (signRequested(privateKey, certificatePem, signatureMethod)) {
            throw SamlProtocolException.responder(null,
                    "IdP 签名材料未就绪，无法对 LogoutResponse 签名");
        }
        return document;
    }

    /** 调用方要求签名但材料不完整时必须报错，不能静默发出未签名的 LogoutResponse。 */
    private static boolean signRequested(PrivateKey privateKey, String certificatePem, String signatureMethod) {
        return privateKey != null || SamlXmlSupport.hasText(certificatePem)
                || SamlXmlSupport.hasText(signatureMethod);
    }

    private static void declarePrefix(Element element, String prefix, String namespace) {
        element.setAttributeNS("http://www.w3.org/2000/xmlns/", "xmlns:" + prefix, namespace);
    }
}
