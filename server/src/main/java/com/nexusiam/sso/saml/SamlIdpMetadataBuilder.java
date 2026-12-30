package com.nexusiam.sso.saml;

import org.w3c.dom.Document;
import org.w3c.dom.Element;

import java.util.List;

/**
 * 构造 IdP 元数据（md:EntityDescriptor / md:IDPSSODescriptor）。
 *
 * <p>SP 侧一般直接导入这份 XML，所以元素顺序必须符合 SAML 2.0 metadata schema：
 * KeyDescriptor* -> SingleLogoutService* -> NameIDFormat* -> SingleSignOnService+。</p>
 */
public final class SamlIdpMetadataBuilder {

    private SamlIdpMetadataBuilder() {
    }

    public static Document build(String entityId, String ssoUrl, String sloUrl,
                                 SamlSigningKeyResolver.SamlPublicMaterial keyMaterial,
                                 List<String> nameIdFormats) {
        Document document = SamlXmlSupport.newDocument();
        Element descriptorRoot = document.createElementNS(SamlConstants.NS_METADATA,
                SamlConstants.PFX_MD + ":EntityDescriptor");
        document.appendChild(descriptorRoot);
        declarePrefix(descriptorRoot, SamlConstants.PFX_MD, SamlConstants.NS_METADATA);
        declarePrefix(descriptorRoot, SamlConstants.PFX_DS, SamlConstants.NS_DS);
        descriptorRoot.setAttribute("entityID", entityId);

        Element idp = SamlXmlSupport.appendElement(document, descriptorRoot,
                SamlConstants.NS_METADATA, SamlConstants.PFX_MD, "IDPSSODescriptor");
        idp.setAttribute("protocolSupportEnumeration", SamlConstants.PROTOCOL_ENUMERATION);
        // 是否强制 AuthnRequest 签名是按 SP 配置的，IdP 级元数据只能声明"不强制"
        idp.setAttribute("WantAuthnRequestsSigned", "false");

        Element keyDescriptor = SamlXmlSupport.appendElement(document, idp,
                SamlConstants.NS_METADATA, SamlConstants.PFX_MD, "KeyDescriptor");
        keyDescriptor.setAttribute("use", "signing");
        Element keyInfo = SamlXmlSupport.appendElement(document, keyDescriptor,
                SamlConstants.NS_DS, SamlConstants.PFX_DS, "KeyInfo");
        Element x509Data = SamlXmlSupport.appendElement(document, keyInfo,
                SamlConstants.NS_DS, SamlConstants.PFX_DS, "X509Data");
        SamlXmlSupport.appendTextElement(document, x509Data, SamlConstants.NS_DS, SamlConstants.PFX_DS,
                "X509Certificate", SamlCertificateSupport.base64Der(keyMaterial.certificatePem()));

        if (SamlXmlSupport.hasText(sloUrl)) {
            appendEndpoint(document, idp, "SingleLogoutService", SamlConstants.BINDING_HTTP_REDIRECT, sloUrl);
            appendEndpoint(document, idp, "SingleLogoutService", SamlConstants.BINDING_HTTP_POST, sloUrl);
        }

        List<String> formats = nameIdFormats == null || nameIdFormats.isEmpty()
                ? SamlConstants.NAMEID_FORMATS : nameIdFormats;
        for (String format : formats) {
            SamlXmlSupport.appendTextElement(document, idp, SamlConstants.NS_METADATA,
                    SamlConstants.PFX_MD, "NameIDFormat", format);
        }

        appendEndpoint(document, idp, "SingleSignOnService", SamlConstants.BINDING_HTTP_REDIRECT, ssoUrl);
        appendEndpoint(document, idp, "SingleSignOnService", SamlConstants.BINDING_HTTP_POST, ssoUrl);

        return document;
    }

    private static void appendEndpoint(Document document, Element parent, String localName,
                                       String binding, String location) {
        Element endpoint = SamlXmlSupport.appendElement(document, parent,
                SamlConstants.NS_METADATA, SamlConstants.PFX_MD, localName);
        endpoint.setAttribute("Binding", binding);
        endpoint.setAttribute("Location", location);
        if ("SingleLogoutService".equals(localName)) {
            endpoint.setAttribute("ResponseLocation", location);
        }
    }

    private static void declarePrefix(Element element, String prefix, String namespace) {
        element.setAttributeNS("http://www.w3.org/2000/xmlns/", "xmlns:" + prefix, namespace);
    }
}
