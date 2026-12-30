package com.nexusiam.sso.saml;

import com.nexusiam.common.api.BizException;
import com.nexusiam.common.api.ErrorCode;
import org.w3c.dom.Element;

import java.util.List;

/**
 * 解析上游 IdP 的 SAML 2.0 元数据（md:IDPSSODescriptor），供「身份源」配置直接导入。
 *
 * <p>这是 {@link SamlSpMetadataParser} 的镜像方向：那边读的是下游 SP 的 ACS 与证书，
 * 这边读的是上游 IdP 的 SSO 地址与签名证书。实体定位、端点挑选、KeyDescriptor 取证书的
 * 规则完全同源，因此骨架复用 {@link SamlMetadataSupport}，不在此处重复实现一份。</p>
 *
 * <p>签名证书返回<b>列表</b>：密钥轮转窗口里上游会同时公布新旧两张，
 * 只留一张会使轮转期间的断言始终验签失败。</p>
 */
public final class SamlIdpMetadataParser {

    private SamlIdpMetadataParser() {
    }

    /**
     * @param entityId              md:EntityDescriptor/@entityID，即上游 IdP 的 issuer
     * @param ssoUrl                选中的 SingleSignOnService/@Location
     * @param ssoBinding            POST / REDIRECT / ARTIFACT
     * @param sloUrl                SingleLogoutService/@Location，可为 null（本平台不向上游发起登出）
     * @param sloBinding            可为 null
     * @param signingCertificates   signing KeyDescriptor 里的全部证书 PEM，按元数据顺序
     * @param wantAssertionsSigned  IDPSSODescriptor/@WantAssertionsSigned，可能为 null。
     *                               {@code true} 是上游声明「必须接受已签名断言」，
     *                               本平台默认就要求断言签名，所以这一项只用于展示与排障
     */
    public record ParsedIdpMetadata(String entityId,
                                    String ssoUrl,
                                    String ssoBinding,
                                    String sloUrl,
                                    String sloBinding,
                                    List<String> signingCertificates,
                                    Boolean wantAssertionsSigned) {
    }

    public static ParsedIdpMetadata parse(String xml) {
        return parseDescriptor(SamlMetadataSupport.readEntityDescriptor(xml, "IdP"));
    }

    public static ParsedIdpMetadata parse(byte[] xml) {
        return parseDescriptor(SamlMetadataSupport.readEntityDescriptor(xml, "IdP"));
    }

    /**
     * 联合元数据（多个 {@code EntityDescriptor} 打包）不在支持范围内：
     * {@link SamlMetadataSupport#readEntityDescriptor} 会带回明确错误。
     * 本平台每个上游只对应一个 IdP，按 entityID 从联合元数据里取子集会引入
     * 「管理员粘了 A 的元数据、实际配的是 B」这种难以发现的错配。
     */
    private static ParsedIdpMetadata parseDescriptor(Element entityDescriptor) {
        String entityId = SamlXmlSupport.attribute(entityDescriptor, "entityID");
        Element idpDescriptor = SamlMetadataSupport.findRoleDescriptor(entityDescriptor,
                "IDPSSODescriptor", "IdP", "（若上传的是 SP 元数据请改用「应用（SP）」配置）");

        SamlMetadataSupport.Endpoint sso = SamlMetadataSupport.pickEndpoint(idpDescriptor, "SingleSignOnService");
        if (sso == null || !SamlXmlSupport.hasText(sso.location())) {
            throw new BizException(ErrorCode.VALIDATION_FAILED,
                    "IdP 元数据里没有带 Location 的 SingleSignOnService，无法确定认证地址");
        }
        if (SamlMetadataSupport.BINDING_ARTIFACT.equals(sso.binding())) {
            /*
             * Artifact 绑定需要 SOAP 的 ArtifactResolutionService 才能真正取回断言，本平台没有那条通道。
             * 此处当场拒收，而不是收下后在登录时才失败：后者管理员只会看到「上游未返回内容」。
             */
            throw new BizException(ErrorCode.VALIDATION_FAILED,
                    "该 IdP 元数据的 SingleSignOnService 只提供 HTTP-Artifact 绑定，"
                            + "本平台不支持 Artifact 绑定（没有 ArtifactResolutionService），"
                            + "请改用该 IdP 的 HTTP-Redirect 或 HTTP-POST SSO 地址");
        }
        SamlMetadataSupport.Endpoint slo = SamlMetadataSupport.pickEndpoint(idpDescriptor, "SingleLogoutService");

        List<String> certificates = SamlMetadataSupport.certificates(idpDescriptor,
                SamlMetadataSupport.USE_SIGNING);
        if (certificates.isEmpty()) {
            throw new BizException(ErrorCode.VALIDATION_FAILED,
                    "IdP 元数据里没有 signing KeyDescriptor 证书，无法验证断言签名");
        }

        Boolean wantAssertionsSigned = null;
        String attribute = SamlXmlSupport.attribute(idpDescriptor, "WantAssertionsSigned");
        if (attribute != null) {
            wantAssertionsSigned = Boolean.parseBoolean(attribute);
        }

        return new ParsedIdpMetadata(entityId, sso.location(), sso.binding(),
                slo == null ? null : slo.location(), slo == null ? null : slo.binding(),
                List.copyOf(certificates), wantAssertionsSigned);
    }
}
