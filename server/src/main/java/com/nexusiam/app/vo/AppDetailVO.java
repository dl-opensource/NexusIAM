package com.nexusiam.app.vo;

import io.swagger.v3.oas.annotations.media.Schema;
import lombok.Data;
import lombok.EqualsAndHashCode;

import java.time.LocalDateTime;
import java.util.List;
import java.util.Map;

@Data
@EqualsAndHashCode(callSuper = true)
@Schema(description = "应用详情：含协议参数与脱敏后的凭据信息")
public class AppDetailVO extends AppVO {

    @Schema(description = "协议参数（已剔除内部凭据键）")
    private Map<String, Object> config;

    @Schema(description = "SCIM 下游开通参数")
    private Map<String, Object> provisioningConfig;

    @Schema(description = "回调地址白名单")
    private List<String> redirectUris;

    @Schema(description = "登出回跳地址白名单")
    private List<String> postLogoutRedirectUris;

    @Schema(description = "客户端密钥脱敏指纹，明文只在创建/轮换时返回一次")
    private String secretFingerprint;

    @Schema(description = "密钥最近轮换时间")
    private LocalDateTime secretUpdatedAt;

    @Schema(description = "上一版密钥脱敏指纹")
    private String previousSecretFingerprint;

    @Schema(description = "上一版密钥宽限期截止时间")
    private LocalDateTime previousSecretExpireAt;

    @Schema(description = "客户端密钥明文，仅创建/轮换的当次响应返回，之后任何接口都不再回显")
    private String clientSecret;
}
