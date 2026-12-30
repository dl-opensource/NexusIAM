package com.nexusiam.auth.dto;

import io.swagger.v3.oas.annotations.media.Schema;
import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.Size;
import lombok.Data;

@Data
@Schema(description = "MFA 二段校验请求")
public class MfaVerifyWebRequest {

    @Schema(description = "一段认证下发的待验证票据", requiredMode = Schema.RequiredMode.REQUIRED)
    @NotBlank
    private String mfaToken;

    @Schema(description = "因子类型：TOTP / WEBAUTHN / EMAIL_OTP / SMS_OTP / PUSH / RECOVERY_CODE",
            requiredMode = Schema.RequiredMode.REQUIRED)
    @NotBlank
    @Size(max = 32)
    private String factor;

    @Schema(description = "验证码；WEBAUTHN 时留空")
    @Size(max = 512)
    private String code;

    @Schema(description = "WEBAUTHN 断言的 credentialId")
    private String credentialId;

    @Schema(description = "WEBAUTHN 认证器响应的 JSON 原文")
    private String authenticatorResponseJson;

    @Schema(description = "下发验证码时返回的 challengeId")
    private String challengeId;

    @Schema(description = "浏览器端设备指纹")
    private String deviceFingerprint;
}
