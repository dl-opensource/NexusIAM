package com.nexusiam.auth.dto;

import io.swagger.v3.oas.annotations.media.Schema;
import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.Size;
import lombok.Data;

@Data
@Schema(description = "注册验证码申请")
public class RegisterVerificationCodeRequest {

    @Schema(description = "接收方：邮箱地址或手机号", requiredMode = Schema.RequiredMode.REQUIRED)
    @NotBlank(message = "接收方不能为空")
    @Size(max = 128, message = "接收方长度不能超过 128")
    private String target;

    @Schema(description = "EMAIL / MOBILE", requiredMode = Schema.RequiredMode.REQUIRED)
    @NotBlank(message = "核验通道不能为空")
    private String channel;

    @Schema(description = "界面语言")
    private String locale;
}
