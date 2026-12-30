package com.nexusiam.sso.saml;

import org.w3c.dom.Document;
import org.w3c.dom.Element;

import java.util.List;

/**
 * 构造本平台作为 SP 的元数据（md:EntityDescriptor / md:SPSSODescriptor）。
 *
 * <p>供上游 IdP 导入，避免手工录入 entityID 与 ACS。手工录入的常见错误是大小写与结尾斜杠，
 * 而 entityID 精确匹配，出错时上游只回 {@code Invalid audience}。</p>
 *
 * <p><b>{@code AuthnRequestsSigned} 必须与实际发出的请求一致</b>：上游按登记值判定，
 * 元数据说签了而请求没签名会被直接拒收，反之则放弃一层来源保证。所以取值由调用方
 * 从上游配置的 {@code signAuthnRequest} 传入，不在这里写死。元数据始终带
 * {@code KeyDescriptor}：多数 IdP 的导入界面在没有证书时会直接报错，而且开启请求签名时
 * 不必改动已登记的元数据。</p>
 *
 * <p>元素顺序遵循 metadata schema：KeyDescriptor* → NameIDFormat* → AssertionConsumerService+，
 * 与 {@link SamlIdpMetadataBuilder} 同一套写法。刻意不输出 SingleLogoutService：
 * 本平台目前不会向上游发起单点登出，声明一个自身不应答的端点会使上游的登出按钮指向无效地址。</p>
 */
public final class SamlSpMetadataBuilder {

    private SamlSpMetadataBuilder() {
    }

    /**
     * @param entityId        SP entityID，由 {@link SamlUpstreamEndpoints#spEntityId} 推导
     * @param acsUrl          断言消费地址（{@code /sso/upstream/{code}/callback}）
     * @param certificatePems 本平台签名证书，可为空列表（空则不输出 KeyDescriptor）
     * @param nameIdFormats   可接受的 NameIDFormat，为空时用 {@link SamlConstants#NAMEID_FORMATS}
     * @param authnRequestsSigned 是否与登录链路一致地开启了 AuthnRequest 签名
     */
    public static Document build(String entityId, String acsUrl, List<String> certificatePems,
                                 List<String> nameIdFormats, boolean authnRequestsSigned) {
        Document document = SamlXmlSupport.newDocument();
        Element descriptorRoot = document.createElementNS(SamlConstants.NS_METADATA,
                SamlConstants.PFX_MD + ":EntityDescriptor");
        document.appendChild(descriptorRoot);
        declarePrefix(descriptorRoot, SamlConstants.PFX_MD, SamlConstants.NS_METADATA);
        declarePrefix(descriptorRoot, SamlConstants.PFX_DS, SamlConstants.NS_DS);
        descriptorRoot.setAttribute("entityID", entityId);

        Element sp = SamlXmlSupport.appendElement(document, descriptorRoot,
                SamlConstants.NS_METADATA, SamlConstants.PFX_MD, "SPSSODescriptor");
        sp.setAttribute("protocolSupportEnumeration", SamlConstants.PROTOCOL_ENUMERATION);
        sp.setAttribute("AuthnRequestsSigned", String.valueOf(authnRequestsSigned));
        // 本平台永远要求断言或响应上有一处能被验通的签名，这里如实写 true
        sp.setAttribute("WantAssertionsSigned", "true");

        if (certificatePems != null) {
            for (String certificatePem : certificatePems) {
                if (!SamlXmlSupport.hasText(certificatePem)) {
                    continue;
                }
                appendKeyDescriptor(document, sp, certificatePem);
            }
        }

        List<String> formats = nameIdFormats == null || nameIdFormats.isEmpty()
                ? SamlConstants.NAMEID_FORMATS : nameIdFormats;
        for (String format : formats) {
            SamlXmlSupport.appendTextElement(document, sp, SamlConstants.NS_METADATA,
                    SamlConstants.PFX_MD, "NameIDFormat", format);
        }

        Element acs = SamlXmlSupport.appendElement(document, sp, SamlConstants.NS_METADATA,
                SamlConstants.PFX_MD, "AssertionConsumerService");
        acs.setAttribute("Binding", SamlConstants.BINDING_HTTP_POST);
        acs.setAttribute("Location", acsUrl);
        acs.setAttribute("index", "0");
        acs.setAttribute("isDefault", "true");
        // 本平台只实现 POST 收断言。Artifact 没有 ArtifactResolutionService，
        // 写进元数据会让上游用一条本站无法接收的绑定回送断言。
        return document;
    }

    private static void appendKeyDescriptor(Document document, Element sp, String certificatePem) {
        Element keyDescriptor = SamlXmlSupport.appendElement(document, sp, SamlConstants.NS_METADATA,
                SamlConstants.PFX_MD, "KeyDescriptor");
        keyDescriptor.setAttribute("use", "signing");
        Element keyInfo = SamlXmlSupport.appendElement(document, keyDescriptor,
                SamlConstants.NS_DS, SamlConstants.PFX_DS, "KeyInfo");
        Element x509Data = SamlXmlSupport.appendElement(document, keyInfo,
                SamlConstants.NS_DS, SamlConstants.PFX_DS, "X509Data");
        SamlXmlSupport.appendTextElement(document, x509Data, SamlConstants.NS_DS, SamlConstants.PFX_DS,
                "X509Certificate", SamlCertificateSupport.base64Der(certificatePem));
    }

    private static void declarePrefix(Element element, String prefix, String namespace) {
        element.setAttributeNS(SamlConstants.NS_XMLNS, "xmlns:" + prefix, namespace);
    }
}
