package com.nexusiam.sso.saml;

import io.swagger.v3.oas.annotations.media.Schema;
import lombok.AllArgsConstructor;
import lombok.Builder;
import lombok.Data;
import lombok.NoArgsConstructor;

import java.time.LocalDateTime;
import java.util.Map;

/**
 * SAML SP 配置视图。
 *
 * <p>只回显公开信息：sp_certificate 是 SP 的公钥证书，可以给管理员核对；
 * IdP 侧私钥永远不出现在任何 VO 里。</p>
 */
@Data
@Builder
@NoArgsConstructor
@AllArgsConstructor
@Schema(description = "SAML SP 配置")
public class SamlSpVO {

    private Long id;
    private Long tenantId;
    private String entityId;
    private String name;
    private String acsUrl;
    private String acsBinding;
    private String sloUrl;
    private String sloBinding;
    private String nameIdFormat;
    private Boolean signAssertion;
    private Boolean signResponse;
    private Boolean encryptAssertion;
    private Boolean wantAuthnRequestsSigned;
    private Boolean forceAuthn;
    private Map<String, Object> attributeMapping;
    private String defaultRelayState;
    private Long signingKeyId;

    @Schema(description = "指定密钥的 kid；密钥已失效时为空")
    private String signingKeyKid;

    private String status;

    @Schema(description = "SP X.509 签名证书 PEM（公钥，非机密）")
    private String spCertificate;

    @Schema(description = "SP X.509 加密证书 PEM；为空表示没单独登记，加密断言时沿用签名证书")
    private String encryptionCertificate;

    @Schema(description = "是否留档了 SP 元数据原文")
    private Boolean spMetadataPresent;

    @Schema(description = "SP 元数据 XML 原文，仅详情接口返回")
    private String spMetadata;

    @Schema(description = "IdP 侧 entityID，SP 需要配置成信任的 Issuer")
    private String idpEntityId;

    @Schema(description = "IdP 元数据地址，直接贴给 SP 管理员导入")
    private String idpMetadataUrl;

    @Schema(description = "IdP SSO 地址（HTTP-Redirect）")
    private String idpSsoRedirectUrl;

    @Schema(description = "IdP SSO 地址（HTTP-POST）")
    private String idpSsoPostUrl;

    @Schema(description = "IdP SLO 地址")
    private String idpSloUrl;

    private LocalDateTime createdAt;
    private LocalDateTime updatedAt;
}
