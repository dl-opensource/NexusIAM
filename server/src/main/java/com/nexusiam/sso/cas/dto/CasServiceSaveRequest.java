package com.nexusiam.sso.cas.dto;

import io.swagger.v3.oas.annotations.media.Schema;
import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.Size;
import lombok.Data;

import java.util.List;

@Data
@Schema(description = "CAS 服务创建/更新请求")
public class CasServiceSaveRequest {

    @NotBlank(message = "服务名称不能为空")
    @Size(max = 128, message = "服务名称长度不能超过 128")
    @Schema(description = "服务名称，租户内唯一", requiredMode = Schema.RequiredMode.REQUIRED)
    private String name;

    @NotBlank(message = "service 匹配正则不能为空")
    @Size(max = 512, message = "service 匹配正则长度不能超过 512")
    @Schema(description = "允许的 service URL 正则（全匹配语义）", requiredMode = Schema.RequiredMode.REQUIRED)
    private String serviceUrlPattern;

    @Schema(description = "协议版本 1.0/2.0/3.0，默认 3.0")
    private String protocolVersion;

    @Size(max = 512, message = "登出回调地址长度不能超过 512")
    @Schema(description = "单点登出 back-channel 回调地址，必须为 http/https URL")
    private String logoutUrl;

    @Schema(description = "允许释放的属性白名单：字符串数组表示同名释放，或 Map<CAS属性名, 源属性名>")
    private Object attributeRelease;

    @Schema(description = "允许的 pgtUrl 白名单：字符串数组（前缀匹配）或正则数组")
    private List<String> allowedProxies;

    @Schema(description = "是否对断言签名。CAS 1.0/2.0/3.0 没有校验响应签名机制，传 true 会被拒绝"
            + "（UNSUPPORTED，1007）；需要签名断言请改用 SAML 2.0")
    private Boolean signAssertion;

    @Schema(description = "ACTIVE/DISABLED，默认 ACTIVE")
    private String status;
}
