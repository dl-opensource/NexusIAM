package com.nexusiam.sso.saml;

import java.util.List;
import java.util.Map;
import java.util.Set;

/**
 * SAML 2.0 常量：命名空间、绑定、NameID 格式、状态码、XML-DSig 算法标识。
 *
 * <p>全部取自 OASIS SAML 2.0 Core / Bindings / Metadata 与 W3C XML-DSig 规范原文，
 * 不允许出现拼写变体 —— SP 侧是按 URI 精确匹配的。</p>
 */
public final class SamlConstants {

    private SamlConstants() {
    }

    // ------------------------------------------------------------ 命名空间

    public static final String NS_SAMLP = "urn:oasis:names:tc:SAML:2.0:protocol";
    public static final String NS_SAML = "urn:oasis:names:tc:SAML:2.0:assertion";
    public static final String NS_METADATA = "urn:oasis:names:tc:SAML:2.0:metadata";
    public static final String NS_DS = "http://www.w3.org/2000/09/xmldsig#";
    public static final String NS_XENC = "http://www.w3.org/2001/04/xmlenc#";
    public static final String NS_XMLNS = "http://www.w3.org/2000/xmlns/";

    public static final String PFX_SAMLP = "samlp";
    public static final String PFX_SAML = "saml";
    public static final String PFX_MD = "md";
    public static final String PFX_DS = "ds";
    public static final String PFX_XENC = "xenc";

    public static final String PROTOCOL_ENUMERATION = NS_SAMLP;

    // ------------------------------------------------------------ 绑定

    public static final String BINDING_HTTP_POST = "urn:oasis:names:tc:SAML:2.0:bindings:HTTP-POST";
    public static final String BINDING_HTTP_REDIRECT = "urn:oasis:names:tc:SAML:2.0:bindings:HTTP-Redirect";
    public static final String BINDING_HTTP_ARTIFACT = "urn:oasis:names:tc:SAML:2.0:bindings:HTTP-Artifact";
    public static final String BINDING_SOAP = "urn:oasis:names:tc:SAML:2.0:bindings:SOAP";

    // ------------------------------------------------------------ NameID 格式

    public static final String NAMEID_UNSPECIFIED = "urn:oasis:names:tc:SAML:1.1:nameid-format:unspecified";
    public static final String NAMEID_EMAIL = "urn:oasis:names:tc:SAML:1.1:nameid-format:emailAddress";
    public static final String NAMEID_PERSISTENT = "urn:oasis:names:tc:SAML:2.0:nameid-format:persistent";
    public static final String NAMEID_TRANSIENT = "urn:oasis:names:tc:SAML:2.0:nameid-format:transient";

    public static final List<String> NAMEID_FORMATS = List.of(
            NAMEID_UNSPECIFIED, NAMEID_EMAIL, NAMEID_PERSISTENT, NAMEID_TRANSIENT);

    public static final Set<String> NAMEID_FORMAT_SET = Set.copyOf(NAMEID_FORMATS);

    // ------------------------------------------------------------ 状态码

    public static final String STATUS_SUCCESS = "urn:oasis:names:tc:SAML:2.0:status:Success";
    public static final String STATUS_REQUESTER = "urn:oasis:names:tc:SAML:2.0:status:Requester";
    public static final String STATUS_RESPONDER = "urn:oasis:names:tc:SAML:2.0:status:Responder";
    public static final String STATUS_REQUEST_DENIED = "urn:oasis:names:tc:SAML:2.0:status:RequestDenied";
    public static final String STATUS_REQUEST_UNSUPPORTED = "urn:oasis:names:tc:SAML:2.0:status:RequestUnsupported";
    public static final String STATUS_INVALID_NAMEID_POLICY =
            "urn:oasis:names:tc:SAML:2.0:status:InvalidNameIDPolicy";
    public static final String STATUS_NO_PASSIVE = "urn:oasis:names:tc:SAML:2.0:status:NoPassive";
    public static final String STATUS_UNKNOWN_PRINCIPAL =
            "urn:oasis:names:tc:SAML:2.0:status:UnknownPrincipal";

    // ------------------------------------------------------------ Subject / AuthnContext

    public static final String CM_BEARER = "urn:oasis:names:tc:SAML:2.0:cm:bearer";
    public static final String AC_PASSWORD_PROTECTED_TRANSPORT =
            "urn:oasis:names:tc:SAML:2.0:ac:classes:PasswordProtectedTransport";

    // ------------------------------------------------------------ Attribute

    public static final String ATTRNAME_FORMAT_BASIC = "urn:oasis:names:tc:SAML:2.0:attrname-format:basic";
    public static final String ATTRNAME_FORMAT_URI = "urn:oasis:names:tc:SAML:2.0:attrname-format:uri";

    /** 未配置 attribute_mapping 时下发的默认属性集。 */
    public static final List<String> DEFAULT_ATTRIBUTE_NAMES = List.of(
            "username", "email", "displayName", "phone", "orgName", "roles");

    // ------------------------------------------------------------ XML-DSig 算法

    public static final String SIG_RSA_SHA256 = "http://www.w3.org/2001/04/xmldsig-more#rsa-sha256";
    public static final String SIG_RSA_SHA384 = "http://www.w3.org/2001/04/xmldsig-more#rsa-sha384";
    public static final String SIG_RSA_SHA512 = "http://www.w3.org/2001/04/xmldsig-more#rsa-sha512";
    public static final String SIG_ECDSA_SHA256 = "http://www.w3.org/2001/04/xmldsig-more#ecdsa-sha256";
    public static final String SIG_ECDSA_SHA384 = "http://www.w3.org/2001/04/xmldsig-more#ecdsa-sha384";

    public static final String CANON_EXCLUSIVE = "http://www.w3.org/2001/10/xml-exc-c14n#";
    public static final String DIGEST_SHA256 = "http://www.w3.org/2001/04/xmlenc#sha256";
    public static final String TRANSFORM_ENVELOPED = "http://www.w3.org/2000/09/xmldsig#enveloped-signature";

    // ------------------------------------------------------------ XML Encryption

    /**
     * Element 级加密。断言必须用这个：Content 级只加密文本节点，元素结构仍以明文留在 Response 里，
     * 等于什么都没保护。
     */
    public static final String XENC_TYPE_ELEMENT = "http://www.w3.org/2001/04/xmlenc#Element";

    /**
     * 内容加密选 AES-256-CBC 而不是 AES-GCM：XML Encryption 1.0 §5.2 规定 IV 前置在 CipherValue 里，
     * 这是主流 SP 普遍实现的那一档；XMLEnc 1.1 的 aes256-gcm 各家对 IV 的摆放不一致，
     * 作为默认值会在对接时才暴露问题。
     */
    public static final String XENC_AES256_CBC = "http://www.w3.org/2001/04/xmlenc#aes256-cbc";

    /** 密钥传输选 RSA-OAEP(MGF1-SHA1)：XML Encryption 1.0 的默认值，也是 SAML 事实上的默认值。 */
    public static final String XENC_RSA_OAEP = "http://www.w3.org/2001/04/xmlenc#rsa-oaep-mgf1p";

    public static final String JCA_AES_CBC = "AES/CBC/PKCS5Padding";
    public static final String JCA_RSA_OAEP = "RSA/ECB/OAEPWithSHA-1AndMGF1Padding";

    public static final int AES_KEY_BYTES = 32;
    public static final int AES_BLOCK_BYTES = 16;

    /**
     * Redirect 绑定签名允许的 SigAlg -> JCA 算法。
     * rsa-sha1 刻意不在表内：SHA-1 已不可用于新签发，验签侧同样不接受。
     */
    public static final Map<String, String> REDIRECT_SIG_ALGS = Map.of(
            SIG_RSA_SHA256, "SHA256withRSA",
            SIG_RSA_SHA384, "SHA384withRSA",
            SIG_RSA_SHA512, "SHA512withRSA",
            SIG_ECDSA_SHA256, "SHA256withECDSA",
            SIG_ECDSA_SHA384, "SHA384withECDSA");

    // ------------------------------------------------------------ 端点

    public static final String PATH_METADATA = "/saml2/metadata";
    public static final String PATH_SSO = "/saml2/sso";
    public static final String PATH_SLO = "/saml2/slo";

    public static final String PARAM_SAML_REQUEST = "SAMLRequest";
    public static final String PARAM_SAML_RESPONSE = "SAMLResponse";
    public static final String PARAM_RELAY_STATE = "RelayState";
    public static final String PARAM_SIG_ALG = "SigAlg";
    public static final String PARAM_SIGNATURE = "Signature";

    /** RelayState 上限（SAML 绑定规范：不超过 80 字节）。 */
    public static final int RELAY_STATE_MAX = 80;

    /** 断言/响应体量上限，防御解压炸弹。 */
    public static final int MAX_INFLATED_BYTES = 512 * 1024;
    public static final int MAX_METADATA_BYTES = 2 * 1024 * 1024;

    /** 时钟偏移容忍，秒。 */
    public static final int CLOCK_SKEW_SECONDS = 300;
}
