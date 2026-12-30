package com.nexusiam.sso.saml;

import com.nexusiam.common.api.BizException;
import com.nexusiam.common.api.ErrorCode;
import org.w3c.dom.Document;
import org.w3c.dom.Element;

import java.nio.charset.StandardCharsets;
import java.security.PrivateKey;
import java.time.Instant;

/**
 * 构造 {@code samlp:AuthnRequest}，并按绑定完成出站编码。
 *
 * <p>NexusIAM 在这里是<b>服务提供方（SP）</b>，方向与 {@link SamlResponseBuilder} 相反：
 * 那边作为 IdP 发断言，这里作为 SP 向上游 IdP 请求断言。
 * 报文骨架、ID 生成、时间格式复用同一套基础设施（{@link SamlResponseBuilder#newId()}、
 * {@link SamlTime}、{@link SamlXmlSupport}）。</p>
 *
 * <p><b>两种绑定的签名位置完全不同，混用会永远验不过：</b></p>
 * <ul>
 *   <li>HTTP-Redirect：XML 里<b>不嵌入</b>签名。签名落在
 *       {@code SAMLRequest=<编码值>&RelayState=<编码值>&SigAlg=<编码值>} 这段<b>百分号编码原文</b>上，
 *       且必须与浏览器最终发出的字节逐字相同。先编码再签名、签名结果再编码，顺序写死在
 *       {@link #redirectUrl}；</li>
 *   <li>HTTP-POST：签名以 enveloped 方式嵌在 XML 内（{@link SamlXmlSignature#sign}），
 *       位置由 SAML 顺序约束决定（Issuer 之后）。</li>
 * </ul>
 *
 * <p>{@code AssertionConsumerServiceURL} 与 {@code ProtocolBinding} 成对写出，
 * 上游据此决定把断言投回哪个地址、用什么绑定。写错的表现是上游登录成功、
 * 但浏览器跳回时本站收不到任何请求，因此取值一律由调用方从
 * {@code SamlUpstreamEndpoints} 取，适配器不得自己拼。</p>
 */
public final class SamlAuthnRequestBuilder {

    private SamlAuthnRequestBuilder() {
    }

    /**
     * @param spEntityId   {@code saml:Issuer} 文本，即本平台的 SP entityID
     * @param destination  上游 {@code SingleSignOnService/@Location}，写进 {@code Destination}；
     *                     多数 IdP 会核对这一项，缺了会被判 destination mismatch
     * @param acsUrl       {@code AssertionConsumerServiceURL}，必须与登记到上游的断言投递地址逐字一致
     * @param binding      {@code ProtocolBinding}，即期望上游回断言用的绑定 URI
     * @param nameIdFormat {@code NameIDPolicy/@Format}，null 表示不请求特定格式
     * @param allowCreate  {@code NameIDPolicy/@AllowCreate}
     * @param forceAuthn   {@code ForceAuthn}，true 表示忽略上游已有会话重新认证
     * @param isPassive    {@code IsPassive}，true 表示要求上游静默返回，不弹登录页
     * @param providerName {@code ProviderName}，上游登录页上展示的名称，可为 null
     */
    public record Spec(String spEntityId,
                       String destination,
                       String acsUrl,
                       String binding,
                       String nameIdFormat,
                       boolean allowCreate,
                       boolean forceAuthn,
                       boolean isPassive,
                       String providerName) {
    }

    /**
     * @param id  AuthnRequest 的 {@code ID}，必须与 state 一起保管，回调时用作
     *            {@code InResponseTo} 与 {@code SubjectConfirmationData/@InResponseTo} 的比对基准
     * @param xml 序列化后的报文（可能已按 {@link #buildSigned} 嵌入签名）
     */
    public record Built(String id, byte[] xml) {
    }

    // ================================================================== 构造

    /** 构造未签名的 AuthnRequest。Redirect 绑定用这份，签名走查询串上的分离签名。 */
    public static Built build(Spec spec) {
        return buildInternal(spec, null, null, null);
    }

    /**
     * 构造并嵌入 enveloped 签名，只给 <b>HTTP-POST</b> 绑定用。
     *
     * <p>Redirect 绑定误用这个，上游会收到「XML 里有签名、查询串上没有 Signature」的请求。
     * 按规范 Redirect 请求要么不带签名，要么带查询串签名，XML 内嵌签名在该通道上不参与判定。</p>
     */
    public static Built buildSigned(Spec spec, PrivateKey privateKey, String certificatePem,
                                    String signatureMethod) {
        if (privateKey == null || !SamlXmlSupport.hasText(certificatePem)) {
            throw new BizException(ErrorCode.CRYPTO_ERROR, "AuthnRequest 签名材料未就绪，无法签名");
        }
        return buildInternal(spec, privateKey, certificatePem, signatureMethod);
    }

    private static Built buildInternal(Spec spec, PrivateKey privateKey, String certificatePem,
                                       String signatureMethod) {
        requireText(spec.spEntityId(), "spEntityId");
        requireText(spec.acsUrl(), "acsUrl");
        String id = SamlResponseBuilder.newId();

        Document document = SamlXmlSupport.newDocument();
        Element request = document.createElementNS(SamlConstants.NS_SAMLP,
                SamlConstants.PFX_SAMLP + ":AuthnRequest");
        document.appendChild(request);
        declarePrefix(request, SamlConstants.PFX_SAMLP, SamlConstants.NS_SAMLP);
        declarePrefix(request, SamlConstants.PFX_SAML, SamlConstants.NS_SAML);
        declarePrefix(request, SamlConstants.PFX_DS, SamlConstants.NS_DS);

        request.setAttribute("ID", id);
        request.setAttribute("Version", "2.0");
        request.setAttribute("IssueInstant", SamlTime.format(Instant.now()));
        if (SamlXmlSupport.hasText(spec.destination())) {
            request.setAttribute("Destination", spec.destination());
        }
        if (SamlXmlSupport.hasText(spec.binding())) {
            request.setAttribute("ProtocolBinding", spec.binding());
        }
        request.setAttribute("AssertionConsumerServiceURL", spec.acsUrl());
        if (spec.forceAuthn()) {
            request.setAttribute("ForceAuthn", "true");
        }
        if (spec.isPassive()) {
            request.setAttribute("IsPassive", "true");
        }
        if (SamlXmlSupport.hasText(spec.providerName())) {
            request.setAttribute("ProviderName", spec.providerName());
        }

        SamlXmlSupport.appendTextElement(document, request, SamlConstants.NS_SAML, SamlConstants.PFX_SAML,
                "Issuer", spec.spEntityId());

        if (SamlXmlSupport.hasText(spec.nameIdFormat())) {
            Element policy = SamlXmlSupport.appendElement(document, request,
                    SamlConstants.NS_SAMLP, SamlConstants.PFX_SAMLP, "NameIDPolicy");
            policy.setAttribute("Format", spec.nameIdFormat());
            policy.setAttribute("AllowCreate", String.valueOf(spec.allowCreate()));
        }

        if (privateKey != null) {
            SamlXmlSignature.sign(request, privateKey, certificatePem, signatureMethod, SamlConstants.PFX_DS);
        }
        return new Built(id, SamlXmlSupport.toBytes(request));
    }

    // ================================================================== Redirect 绑定

    /**
     * 拼出上游 IdP 的完整跳转地址。
     *
     * <p>查询串的拼法（DEFLATE、参数顺序、分离签名的落点）与 IdP 侧回送 LogoutResponse 共用
     * {@link SamlBindingCodec#redirectQuery}：两处实现分叉会导致上游一直报
     * signature validation failed。</p>
     *
     * @param relayState            本站保管的一次性 state
     * @param privateKey            非 null 时按规范对查询串原文做分离签名
     * @param signatureMethodUri    XML-DSig 算法 URI，必须在
     *                              {@link SamlConstants#REDIRECT_SIG_ALGS} 的键集合里
     */
    public static String redirectUrl(String ssoUrl, Built built, String relayState,
                                     PrivateKey privateKey, String signatureMethodUri) {
        requireText(ssoUrl, "上游 SingleSignOnService 地址");
        if (relayState != null
                && relayState.getBytes(StandardCharsets.UTF_8).length > SamlConstants.RELAY_STATE_MAX) {
            /*
             * 绑定规范给 RelayState 定了 80 字节上限，超长的做法是「放进 Request 而丢弃 RelayState」，
             * 但那会关闭 state 校验通道。这里的 80 字节只约束本站生成的 state：
             * 它是无符号十六进制串，超了只能说明拼接写错，所以当场报错而不是静默截断。
             */
            throw new BizException(ErrorCode.VALIDATION_FAILED, "RelayState 超过 SAML 绑定规范的 "
                    + SamlConstants.RELAY_STATE_MAX + " 字节上限: " + relayState.length());
        }
        String query = SamlBindingCodec.redirectQuery(SamlConstants.PARAM_SAML_REQUEST,
                built.xml(), relayState, privateKey, signatureMethodUri);
        return trimTrailingQuestion(ssoUrl) + "?" + query;
    }

    /** HTTP-POST 绑定的自动提交表单，字段名是 SAMLRequest（与 IdP 侧回断言的 SAMLResponse 相对）。 */
    public static String postBindingForm(String ssoUrl, Built built, String relayState) {
        return SamlBindingSupport.postBindingForm(SamlConstants.PARAM_SAML_REQUEST, ssoUrl,
                SamlBindingCodec.encodeBase64(built.xml()), relayState, "正在跳转到身份提供方");
    }

    private static String trimTrailingQuestion(String url) {
        return url.endsWith("?") ? url.substring(0, url.length() - 1) : url;
    }

    private static void requireText(String value, String what) {
        if (!SamlXmlSupport.hasText(value)) {
            throw new BizException(ErrorCode.VALIDATION_FAILED, "AuthnRequest 缺少 " + what);
        }
    }

    private static void declarePrefix(Element element, String prefix, String namespace) {
        element.setAttributeNS("http://www.w3.org/2000/xmlns/", "xmlns:" + prefix, namespace);
    }
}
