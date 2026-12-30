package com.nexusiam.auth.dto;

import io.swagger.v3.oas.annotations.media.Schema;
import jakarta.validation.constraints.NotBlank;
import lombok.Data;

@Data
@Schema(description = "Magic Link 校验并登录")
public class MagicLinkVerifyRequest {

    @Schema(description = "邮件中的一次性令牌", requiredMode = Schema.RequiredMode.REQUIRED)
    @NotBlank
    private String token;

    @Schema(description = "浏览器端设备指纹")
    private String deviceFingerprint;
}
