package com.nexusiam.app.dto;

import io.swagger.v3.oas.annotations.media.Schema;
import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.Size;
import lombok.Data;

@Data
@Schema(description = "签名密钥轮换请求：生成新密钥并立即激活")
public class SigningKeyRotateRequest {

    @Schema(description = "密钥规格或 JWS 算法：RSA2048/RS256/EC-P256/ES256/SM2 ...")
    @NotBlank
    @Size(max = 16)
    private String algorithm;

    @Schema(description = "用途：SIGNING/ENCRYPTION", defaultValue = "SIGNING")
    @Size(max = 32)
    private String usage;

    @Schema(description = "目标租户，留空为当前租户；平台管理员可指定 0 轮换平台级密钥")
    private Long tenantId;

    @Schema(description = "轮换原因，写入审计")
    @Size(max = 255)
    private String reason;
}
