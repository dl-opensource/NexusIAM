package com.nexusiam.sso.saml;

import com.nexusiam.common.api.BizException;
import com.nexusiam.common.api.ErrorCode;
import org.w3c.dom.Document;
import org.w3c.dom.Element;

import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.List;

/**
 * SAML 元数据（md:EntityDescriptor）的公共解析骨架。
 *
 * <p>SP 侧（向本站送断言的下游）与 IdP 侧（本站向其请求断言的上游）读的是<b>同一份 schema</b>：
 * 实体定位、端点挑选、KeyDescriptor 证书提取的规则完全一致。两侧各写一份会让
 * 「isDefault 优先」这类细节漂移，表现为对端一直选中错误的端点。</p>
 */
public final class SamlMetadataSupport {

    /** 元数据里的绑定代号，与 {@link SamlSpEntity} 的取值保持一致。 */
    public static final String BINDING_POST = "POST";
    public static final String BINDING_REDIRECT = "REDIRECT";
    public static final String BINDING_ARTIFACT = "ARTIFACT";

    public static final String USE_SIGNING = "signing";
    public static final String USE_ENCRYPTION = "encryption";

    private SamlMetadataSupport() {
    }

    // ---------------------------------------------------------------- 实体定位

    /** 读入元数据文本，返回可继续解析的单个 EntityDescriptor。{@code what} 是人读语境（"SP" / "IdP"）。 */
    public static Element readEntityDescriptor(String xml, String what) {
        if (!SamlXmlSupport.hasText(xml)) {
            throw new BizException(ErrorCode.VALIDATION_FAILED, what + " 元数据内容为空");
        }
        byte[] bytes = xml.getBytes(StandardCharsets.UTF_8);
        if (bytes.length > SamlConstants.MAX_METADATA_BYTES) {
            throw new BizException(ErrorCode.PAYLOAD_TOO_LARGE,
                    what + " 元数据超过 " + SamlConstants.MAX_METADATA_BYTES + " 字节上限");
        }
        return readEntityDescriptor(bytes, what);
    }

    public static Element readEntityDescriptor(byte[] xml, String what) {
        if (xml != null && xml.length > SamlConstants.MAX_METADATA_BYTES) {
            throw new BizException(ErrorCode.PAYLOAD_TOO_LARGE,
                    what + " 元数据超过 " + SamlConstants.MAX_METADATA_BYTES + " 字节上限");
        }
        Document document = SamlXmlSupport.parse(xml);
        Element root = document.getDocumentElement();
        if (root == null) {
            throw new BizException(ErrorCode.VALIDATION_FAILED, what + " 元数据没有根元素");
        }
        if (!SamlConstants.NS_METADATA.equals(root.getNamespaceURI())) {
            throw new BizException(ErrorCode.VALIDATION_FAILED,
                    what + " 根元素不是 SAML 2.0 元数据（期望命名空间 " + SamlConstants.NS_METADATA + "）");
        }
        String rootName = root.getLocalName();
        if ("EntityDescriptor".equals(rootName)) {
            return requireAttribute(root, "entityID", what + " 的 EntityDescriptor");
        }
        if (!"EntitiesDescriptor".equals(rootName)) {
            throw new BizException(ErrorCode.VALIDATION_FAILED,
                    what + " 根元素必须是 EntityDescriptor 或 EntitiesDescriptor，实际为 " + rootName);
        }
        List<Element> entities = SamlXmlSupport.children(root, SamlConstants.NS_METADATA, "EntityDescriptor");
        if (entities.isEmpty()) {
            throw new BizException(ErrorCode.VALIDATION_FAILED,
                    what + " 的 EntitiesDescriptor 中没有任何 EntityDescriptor");
        }
        if (entities.size() > 1) {
            throw new BizException(ErrorCode.VALIDATION_FAILED,
                    what + " 这是包含 " + entities.size() + " 个实体的联合元数据，请上传单个实体的 EntityDescriptor");
        }
        return requireAttribute(entities.get(0), "entityID", what + " 的 EntityDescriptor");
    }

    /** 在 EntityDescriptor 下找指定 RoleDescriptor，并确认它声明支持 SAML 2.0 协议。 */
    public static Element findRoleDescriptor(Element entityDescriptor, String localName, String what,
                                             String notFoundHint) {
        List<Element> descriptors = SamlXmlSupport.children(entityDescriptor, SamlConstants.NS_METADATA, localName);
        Element fallback = null;
        for (Element descriptor : descriptors) {
            String enumeration = SamlXmlSupport.attribute(descriptor, "protocolSupportEnumeration");
            if (enumeration == null) {
                fallback = descriptor;
                continue;
            }
            for (String uri : enumeration.split("\\s+")) {
                if (SamlConstants.NS_SAMLP.equals(uri.trim())) {
                    return descriptor;
                }
            }
            fallback = descriptor;
        }
        if (fallback != null) {
            return fallback;
        }
        throw new BizException(ErrorCode.VALIDATION_FAILED,
                "这不是 " + what + " 元数据：找不到 md:" + localName + notFoundHint);
    }

    // ---------------------------------------------------------------- 端点挑选

    /**
     * 端点选择：isDefault="true" 优先，其次 index 最小，再次优先 HTTP-POST 绑定。
     *
     * <p>没有任何候选带 Location 时返回 null，由调用方给出「缺哪个端点」的说明，
     * 而不是回一个空地址让下游协议层报错。</p>
     */
    public static Element pickEndpoint(List<Element> endpoints) {
        if (endpoints == null || endpoints.isEmpty()) {
            return null;
        }
        return endpoints.stream()
                .filter(e -> SamlXmlSupport.hasText(SamlXmlSupport.attribute(e, "Location")))
                .min(Comparator
                        .comparing((Element e) -> SamlXmlSupport.booleanAttribute(e, "isDefault") ? 0 : 1)
                        .thenComparing(e -> parseIndex(SamlXmlSupport.attribute(e, "index")))
                        .thenComparing(e -> SamlConstants.BINDING_HTTP_POST.equals(
                                SamlXmlSupport.attribute(e, "Binding")) ? 0 : 1))
                .orElse(null);
    }

    /** 指定标签名的全部端点里，挑一个并返回 (Location, BindingCode)。 */
    public static Endpoint pickEndpoint(Element roleDescriptor, String elementName) {
        Element endpoint = pickEndpoint(SamlXmlSupport.children(roleDescriptor,
                SamlConstants.NS_METADATA, elementName));
        if (endpoint == null) {
            return null;
        }
        return new Endpoint(SamlXmlSupport.attribute(endpoint, "Location"),
                bindingCode(SamlXmlSupport.attribute(endpoint, "Binding"), BINDING_POST));
    }

    /** @param binding 归一化后的绑定代号：POST / REDIRECT / ARTIFACT */
    public record Endpoint(String location, String binding) {
    }

    public static String bindingCode(String bindingUri, String fallback) {
        if (bindingUri == null) {
            return fallback;
        }
        return switch (bindingUri.trim()) {
            case SamlConstants.BINDING_HTTP_POST -> BINDING_POST;
            case SamlConstants.BINDING_HTTP_ARTIFACT -> BINDING_ARTIFACT;
            case SamlConstants.BINDING_HTTP_REDIRECT -> BINDING_REDIRECT;
            default -> fallback;
        };
    }

    // ---------------------------------------------------------------- 证书提取

    /**
     * 取指定用途 KeyDescriptor 里的全部证书（PEM），按元数据出现顺序返回。
     *
     * <p>返回<b>列表</b>而不是第一张：密钥轮转窗口里上游会同时公布新旧两张 signing 证书，
     * 只取一张会使轮转后的一部分断言验签失败。验签侧按列表逐张尝试即可，
     * XML-DSig 的 Reference 已确定被签名的内容，逐张尝试不会放宽信任。</p>
     *
     * <p>{@code use} 缺省按规范等价于 {@code both}，所以两种用途都接受不带 use 的描述符；
     * 但带另一个 use 值的必须跳过——用加密证书验签（或反过来）在两个密钥不同的配对上
     * 会导致签名始终不通过，且报错点在对方系统里。</p>
     */
    public static List<String> certificates(Element roleDescriptor, String wantedUse) {
        List<String> result = new ArrayList<>();
        for (Element keyDescriptor : SamlXmlSupport.children(roleDescriptor, SamlConstants.NS_METADATA,
                "KeyDescriptor")) {
            String use = SamlXmlSupport.attribute(keyDescriptor, "use");
            if (use != null && !wantedUse.equalsIgnoreCase(use)) {
                continue;
            }
            Element keyInfo = SamlXmlSupport.firstChild(keyDescriptor, SamlConstants.NS_DS, "KeyInfo");
            Element x509Data = keyInfo == null ? null
                    : SamlXmlSupport.firstChild(keyInfo, SamlConstants.NS_DS, "X509Data");
            if (x509Data == null) {
                continue;
            }
            for (Element certificate : SamlXmlSupport.children(x509Data, SamlConstants.NS_DS, "X509Certificate")) {
                String raw = certificate.getTextContent();
                if (SamlXmlSupport.hasText(raw)) {
                    String pem = SamlCertificateSupport.normalizePem(raw);
                    if (!result.contains(pem)) {
                        result.add(pem);
                    }
                }
            }
        }
        return result;
    }

    /** 第一张证书；没有则 null。只关心单张证书的场景（例如落库到旧字段）用它。 */
    public static String firstCertificate(Element roleDescriptor, String wantedUse) {
        List<String> certificates = certificates(roleDescriptor, wantedUse);
        return certificates.isEmpty() ? null : certificates.get(0);
    }

    // ---------------------------------------------------------------- 内部

    private static Element requireAttribute(Element element, String name, String what) {
        if (!SamlXmlSupport.hasText(SamlXmlSupport.attribute(element, name))) {
            throw new BizException(ErrorCode.VALIDATION_FAILED, what + " 缺少 " + name + " 属性");
        }
        return element;
    }

    private static int parseIndex(String raw) {
        if (raw == null) {
            return Integer.MAX_VALUE;
        }
        try {
            return Integer.parseInt(raw.trim());
        } catch (NumberFormatException e) {
            return Integer.MAX_VALUE;
        }
    }
}
