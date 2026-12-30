package com.nexusiam.identity.dto;

import io.swagger.v3.oas.annotations.media.Schema;
import jakarta.validation.constraints.NotBlank;
import lombok.Data;

@Data
@Schema(description = "密码策略校验请求")
public class PasswordValidateRequest {

    @NotBlank(message = "密码不能为空")
    private String password;

    @Schema(description = "关联用户名，用于校验密码是否包含用户名")
    private String username;
}
