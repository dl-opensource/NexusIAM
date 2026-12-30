package com.nexusiam.sso.cas.dto;

import io.swagger.v3.oas.annotations.media.Schema;
import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.NotNull;
import jakarta.validation.constraints.Size;
import lombok.Data;

@Data
@Schema(description = "协议转换网关创建/更新请求")
public class ProtocolBridgeSaveRequest {

    @NotBlank(message = "规则名称不能为空")
    @Size(max = 128, message = "规则名称长度不能超过 128")
    @Schema(description = "规则名称", requiredMode = Schema.RequiredMode.REQUIRED)
    private String name;

    @NotNull(message = "下游应用不能为空")
    @Schema(description = "下游应用 ID（nxi_app.id）", requiredMode = Schema.RequiredMode.REQUIRED)
    private Long appId;

    @NotNull(message = "上游身份源不能为空")
    @Schema(description = "上游身份源 ID（nxi_upstream_idp.id）", requiredMode = Schema.RequiredMode.REQUIRED)
    private Long upstreamIdpId;

    @NotBlank(message = "下游协议不能为空")
    @Schema(description = "下游协议 CAS/SAML2/OIDC/JWT，默认 CAS", requiredMode = Schema.RequiredMode.REQUIRED)
    private String downstreamProtocol;

    @Schema(description = "上游协议，留空则取上游身份源自身的 type")
    private String upstreamProtocol;

    @Schema(description = "claim 映射：{\"下游属性名\":\"上游claim名\"} 或 {\"下游属性名\":[\"候选1\",\"候选2\"]}")
    private Object claimMapping;

    @Schema(description = "ACTIVE/DISABLED，默认 ACTIVE")
    private String status;
}
