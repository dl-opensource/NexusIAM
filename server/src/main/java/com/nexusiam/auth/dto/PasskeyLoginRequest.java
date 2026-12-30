package com.nexusiam.auth.dto;

import io.swagger.v3.oas.annotations.media.Schema;
import jakarta.validation.constraints.NotBlank;
import lombok.Data;

@Data
@Schema(description = "Passkey 无密码登录请求。用户名由认证器挑出的可发现凭证反查，无需提交")
public class PasskeyLoginRequest {

    @Schema(description = "beginPasskeyLogin 返回的 challengeId", requiredMode = Schema.RequiredMode.REQUIRED)
    @NotBlank
    private String challengeId;

    @Schema(description = "WebAuthn 断言的 credentialId", requiredMode = Schema.RequiredMode.REQUIRED)
    @NotBlank
    private String credentialId;

    @Schema(description = "navigator.credentials.get 返回的认证器响应 JSON 原文",
            requiredMode = Schema.RequiredMode.REQUIRED)
    @NotBlank
    private String authenticatorResponseJson;

    @Schema(description = "浏览器端设备指纹")
    private String deviceFingerprint;
}
