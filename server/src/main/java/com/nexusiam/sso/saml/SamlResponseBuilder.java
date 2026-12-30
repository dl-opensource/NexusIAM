package com.nexusiam.sso.saml;

import com.nexusiam.common.util.CodecUtils;
import org.w3c.dom.Document;
import org.w3c.dom.Element;

import java.security.PrivateKey;
import java.time.Duration;
import java.time.Instant;
import java.util.List;

/**
 * 构造 samlp:Response / saml:Assertion 并按配置签名。
 *
 * <p>所有来自 SP 的字符串（entityID、acsUrl、RelayState 之外的任何值）都以 DOM 文本节点写入，
 * 由序列化器负责转义，不做字符串拼接。</p>
 *
 * <p>元素顺序严格遵循 SAML 2.0 schema：Response = Issuer, Signature?, Status, Assertion?；
 * Assertion = Issuer, Signature?, Subject, Conditions, AuthnStatement*, AttributeStatement*。</p>
 *
 * <p>开启断言加密时，{@code Assertion} 在<b>签完名之后</b>被换成 {@code saml:EncryptedAssertion}，
 * 然后才签 Response。顺序写死在这里，调用方不需要（也不应该）自己拼：
 * 先加密再签名，签名就落在密文上，SP 无法验证「这段明文确实出自 IdP」。</p>
 */
public final class SamlResponseBuilder {

    private static final String XS_NS = "http://www.w3.org/2001/XMLSchema";
    private static final String XSI_NS = "http://www.w3.org/2001/XMLSchema-instance";

    private SamlResponseBuilder() {
    }

    /**
     * @param idpEntityId        Issuer 文本，IdP entityID
     * @param spEntityId         AudienceRestriction/Audience，必须是发起方 entityID
     * @param acsUrl             Destination 与 SubjectConfirmationData/@Recipient，必须是注册的 ACS 地址
     * @param inResponseTo       AuthnRequest 的 ID；<b>null 表示 IdP-Initiated 的主动响应（unsolicited）</b>，
     *                           此时 Response 与 SubjectConfirmationData 两处都不能出现该属性 ——
     *                           按 Web SSO Profile，InResponseTo 的存在就是「这份响应在回答某个请求」的声明，
     *                           写成空串或随便填一个值都会让 SP 去做一次永远查不到的请求关联，
     *                           主流 SP 对此一律拒收
     * @param nameId             已解析的 NameID
     * @param attributes         要下发的属性集合，可为空列表
     * @param sessionIndex       AuthnStatement/@SessionIndex，用平台会话 ID 以便 SLO 精确匹配
     * @param authnInstant       AuthnStatement/@AuthnInstant
     * @param signAssertion      是否对 Assertion 签名
     * @param signResponse       是否对 Response 签名
     * @param encryptAssertion   是否把 Assertion 加密成 EncryptedAssertion
     * @param spCertificate      SP 证书 PEM，用作加密公钥；encryptAssertion=true 时必填
     * @param privateKey         IdP 签名私钥
     * @param certificatePem     IdP 证书 PEM，写入 ds:X509Data
     * @param signatureMethod    XML-DSig 签名算法 URI
     */
    public record AssertionSpec(String idpEntityId,
                                String spEntityId,
                                String acsUrl,
                                String inResponseTo,
                                SamlNameIdResolver.ResolvedNameId nameId,
                                List<SamlAttributeResolver.SamlAttribute> attributes,
                                String sessionIndex,
                                Instant authnInstant,
                                boolean signAssertion,
                                boolean signResponse,
                                boolean encryptAssertion,
                                String spCertificate,
                                PrivateKey privateKey,
                                String certificatePem,
                                String signatureMethod) {
    }

    /**
     * 构造成品。{@code assertionId} 单独回传：断言一旦加密，报文里就再也读不到这个 ID，
     * 而审计需要它 —— SP 解密后记的正是这个值，排障时是唯一的关联点。
     */
    public record BuiltResponse(Document document, String assertionId) {
    }

    public static String newId() {
        return "_" + CodecUtils.uuid().replace("-", "");
    }

    // ================================================================== 成功响应

    public static BuiltResponse buildSuccess(AssertionSpec spec) {
        requireText(spec.idpEntityId(), "IdP entityID");
        requireText(spec.spEntityId(), "SP entityID");
        requireText(spec.acsUrl(), "ACS URL");
        if (spec.nameId() == null || !SamlXmlSupport.hasText(spec.nameId().value())) {
            throw SamlProtocolException.responder(null, "NameID 解析结果为空");
        }

        Instant now = Instant.now();
        Instant notBefore = now.minusSeconds(SamlConstants.CLOCK_SKEW_SECONDS);
        Instant notOnOrAfter = now.plus(Duration.ofMinutes(5));

        Document document = SamlXmlSupport.newDocument();
        Element response = createResponseRoot(document, spec, now, SamlConstants.STATUS_SUCCESS, null, null);

        Element assertion = SamlXmlSupport.appendElement(document, response,
                SamlConstants.NS_SAML, SamlConstants.PFX_SAML, "Assertion");
        assertion.setAttribute("ID", newId());
        assertion.setAttribute("Version", "2.0");
        assertion.setAttribute("IssueInstant", SamlTime.format(now));
        SamlXmlSupport.appendTextElement(document, assertion, SamlConstants.NS_SAML, SamlConstants.PFX_SAML,
                "Issuer", spec.idpEntityId());

        // ---- Subject
        Element subject = SamlXmlSupport.appendElement(document, assertion,
                SamlConstants.NS_SAML, SamlConstants.PFX_SAML, "Subject");
        Element nameId = SamlXmlSupport.appendTextElement(document, subject,
                SamlConstants.NS_SAML, SamlConstants.PFX_SAML, "NameID", spec.nameId().value());
        nameId.setAttribute("Format", spec.nameId().format());
        Element confirmation = SamlXmlSupport.appendElement(document, subject,
                SamlConstants.NS_SAML, SamlConstants.PFX_SAML, "SubjectConfirmation");
        confirmation.setAttribute("Method", SamlConstants.CM_BEARER);
        Element confirmationData = SamlXmlSupport.appendElement(document, confirmation,
                SamlConstants.NS_SAML, SamlConstants.PFX_SAML, "SubjectConfirmationData");
        confirmationData.setAttribute("NotOnOrAfter", SamlTime.format(notOnOrAfter));
        confirmationData.setAttribute("Recipient", spec.acsUrl());
        if (SamlXmlSupport.hasText(spec.inResponseTo())) {
            confirmationData.setAttribute("InResponseTo", spec.inResponseTo());
        }

        // ---- Conditions
        Element conditions = SamlXmlSupport.appendElement(document, assertion,
                SamlConstants.NS_SAML, SamlConstants.PFX_SAML, "Conditions");
        conditions.setAttribute("NotBefore", SamlTime.format(notBefore));
        conditions.setAttribute("NotOnOrAfter", SamlTime.format(notOnOrAfter));
        Element audienceRestriction = SamlXmlSupport.appendElement(document, conditions,
                SamlConstants.NS_SAML, SamlConstants.PFX_SAML, "AudienceRestriction");
        SamlXmlSupport.appendTextElement(document, audienceRestriction, SamlConstants.NS_SAML,
                SamlConstants.PFX_SAML, "Audience", spec.spEntityId());

        // ---- AuthnStatement
        Element authnStatement = SamlXmlSupport.appendElement(document, assertion,
                SamlConstants.NS_SAML, SamlConstants.PFX_SAML, "AuthnStatement");
        authnStatement.setAttribute("AuthnInstant",
                SamlTime.format(spec.authnInstant() == null ? now : spec.authnInstant()));
        authnStatement.setAttribute("SessionIndex",
                SamlXmlSupport.hasText(spec.sessionIndex()) ? spec.sessionIndex() : assertion.getAttribute("ID"));
        Element authnContext = SamlXmlSupport.appendElement(document, authnStatement,
                SamlConstants.NS_SAML, SamlConstants.PFX_SAML, "AuthnContext");
        SamlXmlSupport.appendTextElement(document, authnContext, SamlConstants.NS_SAML,
                SamlConstants.PFX_SAML, "AuthnContextClassRef",
                SamlConstants.AC_PASSWORD_PROTECTED_TRANSPORT);

        // ---- AttributeStatement
        if (spec.attributes() != null && !spec.attributes().isEmpty()) {
            Element attributeStatement = SamlXmlSupport.appendElement(document, assertion,
                    SamlConstants.NS_SAML, SamlConstants.PFX_SAML, "AttributeStatement");
            declarePrefix(attributeStatement, "xs", XS_NS);
            declarePrefix(attributeStatement, "xsi", XSI_NS);
            for (SamlAttributeResolver.SamlAttribute attribute : spec.attributes()) {
                Element attributeElement = SamlXmlSupport.appendElement(document, attributeStatement,
                        SamlConstants.NS_SAML, SamlConstants.PFX_SAML, "Attribute");
                attributeElement.setAttribute("Name", attribute.name());
                attributeElement.setAttribute("NameFormat", SamlConstants.ATTRNAME_FORMAT_BASIC);
                for (String value : attribute.values()) {
                    Element valueElement = SamlXmlSupport.appendTextElement(document, attributeElement,
                            SamlConstants.NS_SAML, SamlConstants.PFX_SAML, "AttributeValue", value);
                    valueElement.setAttributeNS(XSI_NS, "xsi:type", "xs:string");
                }
            }
        }

        String assertionId = assertion.getAttribute("ID");
        signIfNeeded(assertion, spec);
        if (spec.encryptAssertion()) {
            // 断言已签名，密文里包着「可验签的明文」；Response 的签名（如果开）随后盖在密文上
            SamlXmlEncryption.replaceWithEncryptedAssertion(document, response, assertion, spec.spCertificate());
        }
        signIfNeeded(response, spec);
        return new BuiltResponse(document, assertionId);
    }

    // ================================================================== 错误响应

    /**
     * 构造失败 Response（无 Assertion）。SP 收到后应展示错误而不是白屏，
     * 所以协议端点在能确定 Issuer / ACS 时优先用它，而不是直接返回 HTML 错误页。
     */
    public static Document buildFailure(String idpEntityId, String spEntityId, String acsUrl,
                                        String inResponseTo, String topLevelStatus, String secondLevelStatus,
                                        String statusMessage, boolean signResponse,
                                        PrivateKey privateKey, String certificatePem, String signatureMethod) {
        Document document = SamlXmlSupport.newDocument();
        AssertionSpec spec = new AssertionSpec(idpEntityId, spEntityId, acsUrl, inResponseTo,
                null, List.of(), null, Instant.now(), false, signResponse, false, null,
                privateKey, certificatePem, signatureMethod);
        Element response = createResponseRoot(document, spec, Instant.now(),
                topLevelStatus == null ? SamlConstants.STATUS_REQUESTER : topLevelStatus,
                secondLevelStatus, statusMessage);
        if (signResponse) {
            SamlXmlSignature.sign(response, privateKey, certificatePem, signatureMethod, SamlConstants.PFX_DS);
        }
        return document;
    }

    // ================================================================== 内部

    private static Element createResponseRoot(Document document, AssertionSpec spec, Instant now,
                                              String topLevelStatus, String secondLevelStatus,
                                              String statusMessage) {
        Element response = document.createElementNS(SamlConstants.NS_SAMLP,
                SamlConstants.PFX_SAMLP + ":Response");
        document.appendChild(response);
        declarePrefix(response, SamlConstants.PFX_SAMLP, SamlConstants.NS_SAMLP);
        declarePrefix(response, SamlConstants.PFX_SAML, SamlConstants.NS_SAML);
        declarePrefix(response, SamlConstants.PFX_DS, SamlConstants.NS_DS);

        response.setAttribute("ID", newId());
        response.setAttribute("Version", "2.0");
        response.setAttribute("IssueInstant", SamlTime.format(now));
        if (SamlXmlSupport.hasText(spec.acsUrl())) {
            response.setAttribute("Destination", spec.acsUrl());
        }
        if (SamlXmlSupport.hasText(spec.inResponseTo())) {
            response.setAttribute("InResponseTo", spec.inResponseTo());
        }

        SamlXmlSupport.appendTextElement(document, response, SamlConstants.NS_SAML, SamlConstants.PFX_SAML,
                "Issuer", spec.idpEntityId());

        Element status = SamlXmlSupport.appendElement(document, response,
                SamlConstants.NS_SAMLP, SamlConstants.PFX_SAMLP, "Status");
        Element statusCode = SamlXmlSupport.appendElement(document, status,
                SamlConstants.NS_SAMLP, SamlConstants.PFX_SAMLP, "StatusCode");
        statusCode.setAttribute("Value", topLevelStatus);
        if (SamlXmlSupport.hasText(secondLevelStatus)
                && !SamlConstants.STATUS_SUCCESS.equals(topLevelStatus)) {
            Element nested = SamlXmlSupport.appendElement(document, statusCode,
                    SamlConstants.NS_SAMLP, SamlConstants.PFX_SAMLP, "StatusCode");
            nested.setAttribute("Value", secondLevelStatus);
        }
        if (SamlXmlSupport.hasText(statusMessage)) {
            SamlXmlSupport.appendTextElement(document, status, SamlConstants.NS_SAMLP,
                    SamlConstants.PFX_SAMLP, "StatusMessage", statusMessage);
        }
        return response;
    }

    /**
     * 签名顺序很关键：先签 Assertion，再签 Response。
     * 反过来会让 Response 的摘要覆盖到 Assertion 的 Signature，
     * 而 SP 验 Assertion 签名时那份 Signature 还没算进去，两层校验会互相冲突。
     */
    private static void signIfNeeded(Element target, AssertionSpec spec) {
        boolean shouldSign = "Response".equals(target.getLocalName())
                ? spec.signResponse() : spec.signAssertion();
        if (!shouldSign) {
            return;
        }
        if (spec.privateKey() == null || !SamlXmlSupport.hasText(spec.certificatePem())) {
            throw SamlProtocolException.responder(null,
                    "IdP 签名材料未就绪，无法对 " + target.getLocalName() + " 签名");
        }
        SamlXmlSignature.sign(target, spec.privateKey(), spec.certificatePem(),
                spec.signatureMethod(), SamlConstants.PFX_DS);
    }

    private static void declarePrefix(Element element, String prefix, String namespace) {
        element.setAttributeNS("http://www.w3.org/2000/xmlns/", "xmlns:" + prefix, namespace);
    }

    private static void requireText(String value, String what) {
        if (!SamlXmlSupport.hasText(value)) {
            throw SamlProtocolException.responder(null, what + " 未配置");
        }
    }
}
