package com.nexusiam.app.dto;

import io.swagger.v3.oas.annotations.media.Schema;
import jakarta.validation.constraints.Max;
import jakarta.validation.constraints.Min;
import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.Size;
import lombok.Data;

@Data
@Schema(description = "签名密钥生成请求")
public class SigningKeyGenerateRequest {

    @Schema(description = "密钥规格：RSA2048/RSA4096/EC-P256/EC-P384/SM2（也接受 RS256/ES256/ES384/SM2）")
    @NotBlank
    @Size(max = 16)
    private String algorithm;

    @Schema(description = "用途：SIGNING/ENCRYPTION", defaultValue = "SIGNING")
    @Size(max = 32)
    private String usage;

    @Schema(description = "归属租户，留空为当前租户；平台管理员可指定 0 生成平台级共享密钥")
    private Long tenantId;

    @Schema(description = "密钥别名，仅用于审计与运维辨识")
    @Size(max = 64)
    private String keyAlias;

    @Schema(description = "有效期天数，默认 730（2 年）")
    @Min(1)
    @Max(3650)
    private Integer validityDays;
}
