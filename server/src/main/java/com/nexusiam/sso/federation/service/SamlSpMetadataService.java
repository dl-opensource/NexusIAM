package com.nexusiam.sso.federation.service;

import com.nexusiam.common.api.BizException;
import com.nexusiam.common.api.ErrorCode;
import com.nexusiam.common.tenant.TenantResolver;
import com.nexusiam.sso.federation.entity.UpstreamIdpEntity;
import com.nexusiam.sso.federation.provider.ProviderConfig;
import com.nexusiam.sso.federation.provider.impl.SamlUpstreamProviderAdapter;
import com.nexusiam.sso.saml.SamlConstants;
import com.nexusiam.sso.saml.SamlSigningKeyResolver;
import com.nexusiam.sso.saml.SamlSpMetadataBuilder;
import com.nexusiam.sso.saml.SamlUpstreamEndpoints;
import com.nexusiam.sso.saml.SamlXmlSupport;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.stereotype.Service;
import org.w3c.dom.Document;

import java.util.List;

/**
 * 本平台作为 SAML 服务提供方（SP）的元数据发布。
 *
 * <p>供上游 IdP <b>导入</b>而不是<b>手工录入</b>。手工录入的常见错误是大小写与结尾斜杠，
 * 而 entityID 按字符串精确匹配，出错时上游只回 {@code Invalid audience}。</p>
 *
 * <p>它落在 {@code sso.federation} 而不是 {@code sso.saml} 包里，是因为这里读的是
 * {@code nxi_upstream_idp}（上游身份源）；{@code sso.saml} 那一边服务的是「本平台当 IdP」，
 * 两边的数据模型完全不同，混在一个包里会使「这条 SP 记录属于哪张表」不明确。</p>
 *
 * <p>不检查上游身份源的启用状态：管理员必须能「先把它登记进上游、再回来启用」。
 * 元数据里只有 entityID、ACS 与本平台的公钥，提前发布一条未启用的记录不泄露任何机密。</p>
 */
@Slf4j
@Service
@RequiredArgsConstructor
public class SamlSpMetadataService {

    private final FederationLoginService loginService;
    private final UpstreamIdpService idpService;
    private final SamlSigningKeyResolver keyResolver;
    private final FederationAnonymousRateLimiter anonymousRateLimiter;

    /**
     * 生成该条上游对应的 SP 元数据 XML。
     *
     * @param tenantCode 租户编码；解析规则与发起登录<b>完全一致</b>（见
     *                   {@link FederationLoginService#resolvePublicTenant}），否则管理员拿到的
     *                   entityID 可能与实际登录链路推导出的不是同一个值
     * @param idpCode    {@code nxi_upstream_idp.code}
     * @param clientIp   来源 IP，只用于匿名端点限流。该调用要执行查库、解密配置、解析证书三项高开销操作，
     *                   且匿名可达；没有计数时，它构成最低成本的服务耗尽路径
     */
    public byte[] metadataXml(String tenantCode, String idpCode, String clientIp) {
        anonymousRateLimiter.acquireSpMetadata(clientIp);
        TenantResolver.TenantInfo tenant = loginService.resolvePublicTenant(tenantCode);
        UpstreamIdpEntity idp = idpService.requireByCode(tenant.id(), idpCode);
        if (!UpstreamIdpService.TYPE_SAML.equalsIgnoreCase(idp.getType())) {
            throw new BizException(ErrorCode.NOT_FOUND, "上游身份源 " + idp.getCode() + " 的类型是 "
                    + idp.getType() + "，不是 SAML，没有 SP 元数据");
        }
        String acs = samlAcsUri(tenant, idp);
        String spEntityId = SamlUpstreamEndpoints.spEntityId(acs);
        ProviderConfig config = idpService.decryptedConfig(idp);
        // 开关与密钥都读登录链路那一份：元数据里的 AuthnRequestsSigned 与 KeyDescriptor
        // 必须描述真正会用来签名请求的那把密钥，否则上游按登记值验签必然失败。
        SamlUpstreamProviderAdapter.AuthnRequestSigning signing =
                SamlUpstreamProviderAdapter.authnRequestSigning(config);
        SamlSigningKeyResolver.SamlPublicMaterial material =
                keyResolver.resolveForMetadata(tenant.id(), signing.signingKeyId());

        String nameIdFormat = config.str("nameIdFormat");
        List<String> formats = SamlXmlSupport.hasText(nameIdFormat)
                ? List.of(nameIdFormat) : SamlConstants.NAMEID_FORMATS;

        Document document = SamlSpMetadataBuilder.build(spEntityId, acs,
                List.of(material.certificatePem()), formats, signing.enabled());
        return SamlXmlSupport.toBytes(document);
    }

    /**
     * 这条记录的 ACS 绝对地址，必须与登录链路实际监听的地址逐字符相同。
     *
     * <p>它是三项内容的同一来源：元数据里的 {@code AssertionConsumerServiceURL}、由它推导的
     * entityID、以及上游断言里 {@code Destination}/{@code Recipient}/{@code Audience} 的比对目标。
     * 地址必须带租户段，否则两个租户各自登记同一个 code 时发布的 ACS 完全相同，
     * 断言归属只能由 state 决定。</p>
     *
     * <p>租户取自解析后的 {@code tenant.code()}，而不是直接用路径里传入的字符串：发起登录那一侧
     * 也是这么取的，两边同源才能保证管理员导入的 entityID 与实际比对值不存在大小写差异。</p>
     */
    private String samlAcsUri(TenantResolver.TenantInfo tenant, UpstreamIdpEntity idp) {
        return idpService.samlAcsUri(tenant.code(), idp.getCode());
    }
}
