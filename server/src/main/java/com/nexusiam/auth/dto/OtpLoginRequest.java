package com.nexusiam.auth.dto;

import io.swagger.v3.oas.annotations.media.Schema;
import jakarta.validation.constraints.NotBlank;
import lombok.Data;

@Data
@Schema(description = "验证码首因子登录：申请下发")
public class OtpLoginRequest {

    @Schema(description = "登录标识：用户名 / 邮箱 / 手机号", requiredMode = Schema.RequiredMode.REQUIRED)
    @NotBlank
    private String loginId;

    @Schema(description = "投递通道：EMAIL / SMS，默认 EMAIL。由登录页上选中的方式决定")
    private String channel;

    @Schema(description = "图形验证码票据，login-options 下发 captchaEnabled=true 时必填")
    private String captchaToken;

    @Schema(description = "图中算式的答案，与票据成对提交，服务端核销")
    private String captchaCode;

    @Schema(description = "浏览器端设备指纹")
    private String deviceFingerprint;

    @Schema(description = "界面语言")
    private String locale;
}
