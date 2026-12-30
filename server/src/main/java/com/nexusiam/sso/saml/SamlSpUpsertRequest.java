package com.nexusiam.sso.saml;

import io.swagger.v3.oas.annotations.media.Schema;
import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.Size;
import lombok.Data;

import java.util.Map;

@Data
@Schema(description = "SAML SP 新增/修改请求")
public class SamlSpUpsertRequest {

    @Schema(description = "SP 的 SAML entityID，必须与 SP 发出的 Issuer 完全一致")
    @NotBlank
    @Size(max = 255)
    private String entityId;

    @Schema(description = "展示名称")
    @NotBlank
    @Size(max = 128)
    private String name;

    @Schema(description = "AssertionConsumerService URL，断言只投递到这个地址")
    @NotBlank
    @Size(max = 512)
    private String acsUrl;

    @Schema(description = "POST / ARTIFACT")
    @Size(max = 16)
    private String acsBinding;

    @Schema(description = "SingleLogoutService URL")
    @Size(max = 512)
    private String sloUrl;

    @Schema(description = "POST / REDIRECT")
    @Size(max = 16)
    private String sloBinding;

    @Schema(description = "SP 元数据 XML 原文，仅留档与重新解析")
    private String spMetadata;

    @Schema(description = "SP 的 X.509 签名证书 PEM，用于验证 SP 发来的 AuthnRequest / LogoutRequest 签名")
    private String spCertificate;

    @Schema(description = "SP 的 X.509 加密证书 PEM（元数据里 use=\"encryption\" 那张）；"
            + "与签名证书同一张时不用填，开启断言加密时两者至少提供一个")
    private String encryptionCertificate;

    @Schema(description = "NameID 格式：unspecified/emailAddress/persistent/transient")
    @Size(max = 128)
    private String nameIdFormat;

    @Schema(description = "是否对 Assertion 签名")
    private Boolean signAssertion;

    @Schema(description = "是否对 Response 签名")
    private Boolean signResponse;

    @Schema(description = "是否加密断言（EncryptedAssertion，AES-256-CBC + RSA-OAEP，需同时提供 RSA 证书）")
    private Boolean encryptAssertion;

    @Schema(description = "是否强制校验 AuthnRequest 签名")
    private Boolean wantAuthnRequestsSigned;

    @Schema(description = "是否强制重新认证")
    private Boolean forceAuthn;

    @Schema(description = "IAM 字段 -> SAML Attribute 名称映射；为空时下发默认属性集")
    private Map<String, Object> attributeMapping;

    @Schema(description = "SP 未提供 RelayState 时使用的默认回跳地址")
    @Size(max = 512)
    private String defaultRelayState;

    @Schema(description = "指定签名密钥 ID；为空时用租户 ACTIVE 的 RS256 SIGNING 密钥")
    private Long signingKeyId;

    @Schema(description = "ACTIVE / DISABLED")
    @Size(max = 16)
    private String status;
}
