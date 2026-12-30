package com.nexusiam.sso.saml;

import io.swagger.v3.oas.annotations.media.Schema;
import lombok.AllArgsConstructor;
import lombok.Builder;
import lombok.Data;
import lombok.NoArgsConstructor;

import java.util.List;

@Data
@Builder
@NoArgsConstructor
@AllArgsConstructor
@Schema(description = "SP 元数据解析结果")
public class SamlSpMetadataVO {

    @Schema(description = "是否已把解析结果写回 SP 配置")
    private Boolean applied;

    private String entityId;
    private String acsUrl;
    private String acsBinding;
    private String sloUrl;
    private String sloBinding;
    private String nameIdFormat;

    @Schema(description = "元数据声明的全部 NameIDFormat")
    private List<String> nameIdFormats;

    @Schema(description = "元数据里的 signing 证书 PEM；为空表示 SP 没有公布证书")
    private String certificatePem;

    @Schema(description = "元数据里单独的 encryption 证书 PEM；与签名证书同一张时为空")
    private String encryptionCertificatePem;

    @Schema(description = "元数据 AuthnRequestsSigned；为 null 表示未声明")
    private Boolean wantAuthnRequestsSigned;

    @Schema(description = "写回后的 SP 配置；apply=false 时为 null")
    private SamlSpVO sp;
}
