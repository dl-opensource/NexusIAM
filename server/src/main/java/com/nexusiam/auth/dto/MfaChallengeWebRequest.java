package com.nexusiam.auth.dto;

import io.swagger.v3.oas.annotations.media.Schema;
import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.Size;
import lombok.Data;

@Data
@Schema(description = "下发 MFA 验证码请求")
public class MfaChallengeWebRequest {

    @Schema(description = "一段认证下发的待验证票据", requiredMode = Schema.RequiredMode.REQUIRED)
    @NotBlank
    private String mfaToken;

    @Schema(description = "因子类型：EMAIL_OTP / SMS_OTP / PUSH / MAGIC_LINK", requiredMode = Schema.RequiredMode.REQUIRED)
    @NotBlank
    @Size(max = 32)
    private String factor;

    @Schema(description = "强制重发，忽略重发间隔限制")
    private Boolean forceResend;

    @Schema(description = "浏览器端设备指纹")
    private String deviceFingerprint;
}
