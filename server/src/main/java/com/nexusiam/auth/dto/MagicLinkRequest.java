package com.nexusiam.auth.dto;

import io.swagger.v3.oas.annotations.media.Schema;
import jakarta.validation.constraints.Email;
import jakarta.validation.constraints.NotBlank;
import lombok.Data;

@Data
@Schema(description = "Magic Link 无密码登录请求")
public class MagicLinkRequest {

    @Schema(description = "登录标识：用户名 / 邮箱 / 手机号", requiredMode = Schema.RequiredMode.REQUIRED)
    @NotBlank
    private String loginId;

    @Schema(description = "登录后跳转地址，会做同源/白名单校验")
    private String redirectUri;

    @Schema(description = "浏览器端设备指纹")
    private String deviceFingerprint;

    @Schema(description = "界面语言")
    private String locale;
}
