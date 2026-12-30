package com.nexusiam.auth.dto;

import io.swagger.v3.oas.annotations.media.Schema;
import jakarta.validation.constraints.Email;
import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.Pattern;
import jakarta.validation.constraints.Size;
import lombok.Data;

import java.util.Map;

@Data
@Schema(description = "自助注册请求")
public class RegisterRequest {

    @Schema(description = "登录用户名", requiredMode = Schema.RequiredMode.REQUIRED)
    @NotBlank(message = "用户名不能为空")
    @Pattern(regexp = "^[A-Za-z0-9._@-]{2,64}$", message = "用户名只能包含字母、数字和 . _ @ -，长度 2-64")
    private String username;

    @Schema(description = "明文口令，仅用于本次创建，不落日志", requiredMode = Schema.RequiredMode.REQUIRED)
    @NotBlank(message = "口令不能为空")
    @Size(max = 128, message = "口令长度不能超过 128")
    private String password;

    @Schema(description = "邮箱")
    @Email(message = "邮箱格式不正确")
    @Size(max = 128, message = "邮箱长度不能超过 128")
    private String email;

    @Schema(description = "手机号")
    @Size(max = 32, message = "手机号长度不能超过 32")
    private String mobile;

    @Schema(description = "手机号国家码，默认 +86")
    @Size(max = 8, message = "国家码长度不能超过 8")
    private String mobileCountryCode;

    @Schema(description = "显示名")
    @Size(max = 128, message = "显示名长度不能超过 128")
    private String displayName;

    @Schema(description = "管理员在注册页额外配置的字段值")
    private Map<String, Object> extras;

    @Schema(description = "注册邀请码。本页把 invitationCode 配成必填时不可为空；"
            + "填写后必须有效，即使本页未强制要求")
    @Size(max = 64, message = "邀请码长度不能超过 64")
    private String invitationCode;

    @Schema(description = "邮箱 / 短信验证码，needVerify=true 时必填")
    @Size(max = 32, message = "验证码长度不能超过 32")
    private String verificationCode;

    @Schema(description = "是否已同意协议")
    private Boolean agreementAccepted;

    @Schema(description = "图形验证码票据，register-options 返回 captcha=true 时必填")
    @Size(max = 64, message = "验证码票据长度不能超过 64")
    private String captchaToken;

    @Schema(description = "图形验证码答案")
    @Size(max = 8, message = "验证码长度不能超过 8")
    private String captchaCode;
}
