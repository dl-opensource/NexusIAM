package com.nexusiam.sso.saml;

import com.nexusiam.common.api.BizException;
import com.nexusiam.common.api.ErrorCode;
import org.w3c.dom.Element;

import java.util.ArrayList;
import java.util.List;

/**
 * 解析 SP 提供的 SAML 2.0 元数据（md:EntityDescriptor），抽取建 SP 配置所需的全部字段。
 *
 * <p>管理员粘贴一份 metadata 就能建好配置，比手填 entityID / ACS / SLO / 证书可靠得多，
 * 也能避免 entityID 大小写或结尾斜杠写错导致协议层永远匹配不上。</p>
 */
public final class SamlSpMetadataParser {

    private SamlSpMetadataParser() {
    }

    /**
     * @param entityId                md:EntityDescriptor/@entityID
     * @param acsUrl                  选中的 AssertionConsumerService/@Location
     * @param acsBinding              POST / ARTIFACT / REDIRECT
     * @param sloUrl                  选中的 SingleLogoutService/@Location，可能为 null
     * @param sloBinding              POST / REDIRECT，可能为 null
     * @param nameIdFormat            元数据里第一个平台支持的 NameIDFormat，缺省 unspecified
     * @param nameIdFormats           元数据声明的全部 NameIDFormat
     * @param certificatePem          signing KeyDescriptor 里的 X.509 证书 PEM，可能为 null
     * @param encryptionCertificatePem 元数据里单独的加密证书（use="encryption"）；
     *                                  与签名证书是同一张时为 null（运行时自然回落）
     * @param wantAuthnRequestsSigned SPSSODescriptor/@AuthnRequestsSigned，可能为 null
     */
    public record ParsedMetadata(String entityId,
                                 String acsUrl,
                                 String acsBinding,
                                 String sloUrl,
                                 String sloBinding,
                                 String nameIdFormat,
                                 List<String> nameIdFormats,
                                 String certificatePem,
                                 String encryptionCertificatePem,
                                 Boolean wantAuthnRequestsSigned) {
    }

    public static ParsedMetadata parse(String xml) {
        return parseDescriptor(SamlMetadataSupport.readEntityDescriptor(xml, "SP"));
    }

    public static ParsedMetadata parse(byte[] xml) {
        return parseDescriptor(SamlMetadataSupport.readEntityDescriptor(xml, "SP"));
    }

    private static ParsedMetadata parseDescriptor(Element entityDescriptor) {
        String entityId = SamlXmlSupport.attribute(entityDescriptor, "entityID");
        Element spDescriptor = SamlMetadataSupport.findRoleDescriptor(entityDescriptor,
                "SPSSODescriptor", "SP", "（若上传的是 IdP 元数据请改用身份源配置）");

        SamlMetadataSupport.Endpoint acs = SamlMetadataSupport.pickEndpoint(spDescriptor,
                "AssertionConsumerService");
        SamlMetadataSupport.Endpoint slo = SamlMetadataSupport.pickEndpoint(spDescriptor, "SingleLogoutService");

        List<String> formats = new ArrayList<>();
        for (Element format : SamlXmlSupport.children(spDescriptor, SamlConstants.NS_METADATA, "NameIDFormat")) {
            String value = SamlXmlSupport.textContent(format);
            if (value != null && !formats.contains(value)) {
                formats.add(value);
            }
        }
        String nameIdFormat = formats.stream()
                .filter(SamlConstants.NAMEID_FORMAT_SET::contains)
                .findFirst()
                .orElse(SamlConstants.NAMEID_UNSPECIFIED);

        String certificatePem = SamlMetadataSupport.firstCertificate(spDescriptor,
                SamlMetadataSupport.USE_SIGNING);
        /*
         * 元数据里 use 缺省为 both，所以「只公布一张证书」是合法且最常见的形态；
         * 该情况下不另存一份，留 null 让运行时回落到签名证书，避免管理员面对两张完全相同的证书。
         */
        String encryptionPem = SamlMetadataSupport.firstCertificate(spDescriptor,
                SamlMetadataSupport.USE_ENCRYPTION);
        if (encryptionPem != null && encryptionPem.equals(certificatePem)) {
            encryptionPem = null;
        }
        Boolean wantSigned = null;
        String authnRequestsSigned = SamlXmlSupport.attribute(spDescriptor, "AuthnRequestsSigned");
        if (authnRequestsSigned != null) {
            wantSigned = Boolean.parseBoolean(authnRequestsSigned);
        }

        if (acs == null || !SamlXmlSupport.hasText(acs.location())) {
            throw new BizException(ErrorCode.VALIDATION_FAILED,
                    "元数据中没有 AssertionConsumerService，无法确定断言投递地址");
        }

        return new ParsedMetadata(entityId, acs.location(), acs.binding(),
                slo == null ? null : slo.location(), slo == null ? null : slo.binding(),
                nameIdFormat, List.copyOf(formats), certificatePem, encryptionPem, wantSigned);
    }
}
