package com.nexusiam.auth.dto;

import io.swagger.v3.oas.annotations.media.Schema;
import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.Size;
import lombok.Data;

@Data
@Schema(description = "口令登录请求")
public class LoginRequest {

    @Schema(description = "登录标识：用户名 / 邮箱 / 手机号", requiredMode = Schema.RequiredMode.REQUIRED)
    @NotBlank
    @Size(max = 128)
    private String loginId;

    @Schema(description = "口令", requiredMode = Schema.RequiredMode.REQUIRED)
    @NotBlank
    @Size(max = 256)
    private String password;

    @Schema(description = "记住我：延长会话绝对超时")
    private Boolean rememberMe;

    @Schema(description = "浏览器端生成的设备指纹")
    @Size(max = 128)
    private String deviceFingerprint;

    @Schema(description = "发起登录的目标应用 ID；为空表示登录控制台自身")
    private Long appId;

    @Schema(description = "图形验证码票据")
    private String captchaToken;

    @Schema(description = "图形验证码答案")
    private String captchaCode;

    @Schema(description = "界面语言")
    private String locale;
}
