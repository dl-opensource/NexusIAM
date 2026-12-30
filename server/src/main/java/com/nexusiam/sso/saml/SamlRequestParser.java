package com.nexusiam.sso.saml;

import com.nexusiam.common.api.BizException;
import com.nexusiam.common.api.ErrorCode;
import org.w3c.dom.Document;
import org.w3c.dom.Element;

import java.net.URLDecoder;
import java.nio.charset.StandardCharsets;
import java.security.PublicKey;
import java.security.Signature;
import java.security.SignatureException;
import java.time.Duration;
import java.time.Instant;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/**
 * SAML 请求解析：AuthnRequest / LogoutRequest。
 *
 * <p>两条验签通道都实现了：</p>
 * <ul>
 *   <li><b>HTTP-Redirect</b>：按绑定规范 3.4.4.1 对
 *       {@code SAMLRequest=<原始编码值>&RelayState=<原始编码值>&SigAlg=<原始编码值>}
 *       这段"查询串原文"验签，不能先解码再拼，摘要必然对不上；</li>
 *   <li><b>HTTP-POST</b>：验 XML 内嵌 ds:Signature，走 {@link SamlXmlSignature#verify}。</li>
 * </ul>
 */
public final class SamlRequestParser {

    /** AuthnRequest 允许的最大年龄，超过即视为重放。 */
    private static final Duration MAX_REQUEST_AGE = Duration.ofMinutes(5);

    private SamlRequestParser() {
    }

    /**
     * @param id                    samlp:AuthnRequest/@ID，回填到 InResponseTo
     * @param issuer                saml:Issuer 文本，即 SP entityID
     * @param acsUrl                AssertionConsumerServiceURL，可能为 null（SP 用 index 表达）
     * @param acsIndex              AssertionConsumerServiceIndex，可能为 null
     * @param protocolBinding       ProtocolBinding，可能为 null
     * @param nameIdPolicyFormat    NameIDPolicy/@Format，可能为 null
     * @param allowCreate           NameIDPolicy/@AllowCreate，未声明时按 true
     * @param forceAuthn            ForceAuthn
     * @param isPassive             IsPassive
     * @param issueInstant          IssueInstant，可能为 null
     */
    public record AuthnRequest(String id,
                               String issuer,
                               String acsUrl,
                               String acsIndex,
                               String protocolBinding,
                               String nameIdPolicyFormat,
                               boolean allowCreate,
                               boolean forceAuthn,
                               boolean isPassive,
                               Instant issueInstant,
                               Element element) {
    }

    public record LogoutRequest(String id,
                                String issuer,
                                String nameId,
                                String nameIdFormat,
                                String sessionIndex,
                                String reason,
                                Instant issueInstant,
                                Instant notOnOrAfter,
                                Element element) {
    }

    // ================================================================== 解析

    public static AuthnRequest parseAuthnRequest(byte[] xml) {
        Document document = SamlXmlSupport.parse(xml);
        Element root = document.getDocumentElement();
        requireRootElement(root, "AuthnRequest");
        // XSW：文档里除了根元素本身，不允许再出现第二个 AuthnRequest
        if (SamlXmlSupport.countDescendants(root, SamlConstants.NS_SAMLP, "AuthnRequest") > 0) {
            throw new BizException(ErrorCode.SAML_REQUEST_INVALID,
                    "AuthnRequest 内部嵌套了另一个 AuthnRequest，疑似签名包裹攻击");
        }

        String id = SamlXmlSupport.attribute(root, "ID");
        if (!SamlXmlSupport.hasText(id)) {
            throw new BizException(ErrorCode.SAML_REQUEST_INVALID, "AuthnRequest 缺少 ID 属性");
        }
        requireVersion2(root);

        List<Element> issuers = SamlXmlSupport.children(root, SamlConstants.NS_SAML, "Issuer");
        if (issuers.size() != 1) {
            throw new BizException(ErrorCode.SAML_REQUEST_INVALID,
                    "AuthnRequest 必须且只能有一个 saml:Issuer，实际 " + issuers.size() + " 个");
        }
        String issuer = SamlXmlSupport.textContent(issuers.get(0));
        if (!SamlXmlSupport.hasText(issuer)) {
            throw new BizException(ErrorCode.SAML_REQUEST_INVALID, "AuthnRequest 的 Issuer 为空");
        }

        Element nameIdPolicy = SamlXmlSupport.firstChild(root, SamlConstants.NS_SAMLP, "NameIDPolicy");
        boolean allowCreate = nameIdPolicy == null || SamlXmlSupport.booleanAttribute(nameIdPolicy, "AllowCreate");

        return new AuthnRequest(
                id,
                issuer,
                SamlXmlSupport.attribute(root, "AssertionConsumerServiceURL"),
                SamlXmlSupport.attribute(root, "AssertionConsumerServiceIndex"),
                SamlXmlSupport.attribute(root, "ProtocolBinding"),
                nameIdPolicy == null ? null : SamlXmlSupport.attribute(nameIdPolicy, "Format"),
                allowCreate,
                SamlXmlSupport.booleanAttribute(root, "ForceAuthn"),
                SamlXmlSupport.booleanAttribute(root, "IsPassive"),
                SamlTime.parse(SamlXmlSupport.attribute(root, "IssueInstant")),
                root);
    }

    public static LogoutRequest parseLogoutRequest(byte[] xml) {
        Document document = SamlXmlSupport.parse(xml);
        Element root = document.getDocumentElement();
        requireRootElement(root, "LogoutRequest");
        if (SamlXmlSupport.countDescendants(root, SamlConstants.NS_SAMLP, "LogoutRequest") > 0) {
            throw new BizException(ErrorCode.SAML_REQUEST_INVALID,
                    "LogoutRequest 内部嵌套了另一个 LogoutRequest，疑似签名包裹攻击");
        }
        String id = SamlXmlSupport.attribute(root, "ID");
        if (!SamlXmlSupport.hasText(id)) {
            throw new BizException(ErrorCode.SAML_REQUEST_INVALID, "LogoutRequest 缺少 ID 属性");
        }
        requireVersion2(root);

        List<Element> issuers = SamlXmlSupport.children(root, SamlConstants.NS_SAML, "Issuer");
        String issuer = issuers.isEmpty() ? null : SamlXmlSupport.textContent(issuers.get(0));
        if (!SamlXmlSupport.hasText(issuer)) {
            throw new BizException(ErrorCode.SAML_REQUEST_INVALID, "LogoutRequest 缺少 saml:Issuer");
        }

        Element nameIdElement = SamlXmlSupport.firstChild(root, SamlConstants.NS_SAML, "NameID");
        String nameId = SamlXmlSupport.textContent(nameIdElement);
        String nameIdFormat = nameIdElement == null ? null : SamlXmlSupport.attribute(nameIdElement, "Format");
        String sessionIndex = SamlXmlSupport.text(root, SamlConstants.NS_SAMLP, "SessionIndex");

        return new LogoutRequest(
                id,
                issuer,
                nameId,
                nameIdFormat,
                sessionIndex,
                SamlXmlSupport.attribute(root, "Reason"),
                SamlTime.parse(SamlXmlSupport.attribute(root, "IssueInstant")),
                SamlTime.parse(SamlXmlSupport.attribute(root, "NotOnOrAfter")),
                root);
    }

    /** 请求新鲜度校验：IssueInstant 不能是未来，也不能太旧。 */
    public static void requireFresh(Instant issueInstant) {
        SamlTime.requireRecent(issueInstant, MAX_REQUEST_AGE, "SAML 请求");
    }

    private static void requireRootElement(Element root, String expectedLocalName) {
        if (root == null) {
            throw new BizException(ErrorCode.SAML_REQUEST_INVALID, "SAML XML 没有根元素");
        }
        if (!SamlConstants.NS_SAMLP.equals(root.getNamespaceURI())
                || !expectedLocalName.equals(root.getLocalName())) {
            throw new BizException(ErrorCode.SAML_REQUEST_INVALID,
                    "期望根元素 samlp:" + expectedLocalName + "，实际 {"
                            + root.getNamespaceURI() + "}" + root.getLocalName());
        }
    }

    private static void requireVersion2(Element root) {
        String version = SamlXmlSupport.attribute(root, "Version");
        if (version != null && !"2.0".equals(version)) {
            throw new BizException(ErrorCode.SAML_REQUEST_INVALID,
                    "仅支持 SAML 2.0，收到 Version=" + version);
        }
    }

    // ================================================================== Redirect 绑定验签

    /**
     * 解析原始查询串，保留百分号编码原样并保留重复参数（用于检测参数污染）。
     */
    public static Map<String, List<String>> rawQueryParams(String queryString) {
        Map<String, List<String>> params = new LinkedHashMap<>();
        if (!SamlXmlSupport.hasText(queryString)) {
            return params;
        }
        for (String pair : queryString.split("&")) {
            if (pair.isEmpty()) {
                continue;
            }
            int eq = pair.indexOf('=');
            String key = eq < 0 ? pair : pair.substring(0, eq);
            String value = eq < 0 ? "" : pair.substring(eq + 1);
            params.computeIfAbsent(key, k -> new ArrayList<>()).add(value);
        }
        return params;
    }

    /** 取唯一一次的原始参数值；缺失或重复都抛错（重复即参数污染攻击）。 */
    public static String singleRawParam(Map<String, List<String>> params, String name, String what) {
        List<String> values = params.get(name);
        if (values == null || values.isEmpty()) {
            throw new BizException(ErrorCode.SAML_REQUEST_INVALID, what + " 缺少参数 " + name);
        }
        if (values.size() > 1) {
            throw new BizException(ErrorCode.SAML_REQUEST_INVALID,
                    what + " 的参数 " + name + " 出现了 " + values.size() + " 次，拒绝处理（参数污染）");
        }
        return values.get(0);
    }

    public static String firstRawParam(Map<String, List<String>> params, String name) {
        List<String> values = params.get(name);
        return values == null || values.isEmpty() ? null : values.get(0);
    }

    /** 只解 %XX，保留 '+' 原义 —— SAML 的 Base64 载荷里 '+' 是合法字符，不能被当成空格。 */
    public static String percentDecode(String raw) {
        if (raw == null) {
            return null;
        }
        return URLDecoder.decode(raw.replace("+", "%2B"), StandardCharsets.UTF_8);
    }

    /**
     * HTTP-Redirect 绑定签名校验：被签内容是查询串原文（百分号编码保持原样）。
     *
     * @param params    {@link #rawQueryParams(String)} 的结果
     * @param samlParam SAMLRequest 或 SAMLResponse
     */
    public static void verifyRedirectSignature(Map<String, List<String>> params, PublicKey publicKey,
                                               String samlParam, String what) {
        String sigAlgRaw = singleRawParam(params, SamlConstants.PARAM_SIG_ALG, what);
        String signatureRaw = singleRawParam(params, SamlConstants.PARAM_SIGNATURE, what);
        String sigAlg = percentDecode(sigAlgRaw);
        String jcaAlgorithm = SamlConstants.REDIRECT_SIG_ALGS.get(sigAlg);
        if (jcaAlgorithm == null) {
            throw new BizException(ErrorCode.SAML_REQUEST_INVALID,
                    what + " 使用了不受支持的签名算法: " + sigAlg);
        }
        String samlRaw = singleRawParam(params, samlParam, what);
        StringBuilder signed = new StringBuilder(samlRaw.length() + sigAlgRaw.length() + 64);
        signed.append(samlParam).append('=').append(samlRaw);
        String relayStateRaw = firstRawParam(params, SamlConstants.PARAM_RELAY_STATE);
        if (relayStateRaw != null) {
            signed.append('&').append(SamlConstants.PARAM_RELAY_STATE).append('=').append(relayStateRaw);
        }
        signed.append('&').append(SamlConstants.PARAM_SIG_ALG).append('=').append(sigAlgRaw);

        byte[] signatureBytes = SamlBindingCodec.decodeBase64(percentDecode(signatureRaw));
        try {
            Signature signature = Signature.getInstance(jcaAlgorithm);
            signature.initVerify(publicKey);
            signature.update(signed.toString().getBytes(StandardCharsets.UTF_8));
            if (!signature.verify(signatureBytes)) {
                throw new BizException(ErrorCode.SAML_REQUEST_INVALID, what + " 的签名校验未通过");
            }
        } catch (BizException e) {
            throw e;
        } catch (java.security.NoSuchAlgorithmException | java.security.InvalidKeyException | SignatureException e) {
            throw new BizException(ErrorCode.SAML_REQUEST_INVALID,
                    what + " 签名校验失败: " + SamlXmlSupport.safeMessage(e));
        }
    }

    /**
     * POST 绑定的内嵌签名校验。
     *
     * @param signedElement 必须就是随后读取业务数据的那个元素（XSW 防护的关键）
     */
    public static void verifyEmbeddedSignature(Element signedElement, PublicKey publicKey, String what) {
        if (!SamlXmlSignature.verify(signedElement, publicKey)) {
            throw new BizException(ErrorCode.SAML_REQUEST_INVALID,
                    what + " 的 XML 内嵌签名校验失败（可能未签名、签名不覆盖该元素或摘要不匹配）");
        }
    }
}
