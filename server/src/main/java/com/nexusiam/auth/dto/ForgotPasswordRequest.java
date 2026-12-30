package com.nexusiam.auth.dto;

import io.swagger.v3.oas.annotations.media.Schema;
import jakarta.validation.constraints.NotBlank;
import lombok.Data;

@Data
@Schema(description = "忘记密码：申请重置口令的一次性令牌")
public class ForgotPasswordRequest {

    @Schema(description = "登录标识：用户名 / 邮箱 / 手机号", requiredMode = Schema.RequiredMode.REQUIRED)
    @NotBlank
    private String loginId;

    @Schema(description = "接收渠道 EMAIL / SMS，默认 EMAIL")
    private String channel;

    @Schema(description = "界面语言")
    private String locale;
}
