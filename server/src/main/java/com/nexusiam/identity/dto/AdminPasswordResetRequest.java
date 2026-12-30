package com.nexusiam.identity.dto;

import io.swagger.v3.oas.annotations.media.Schema;
import jakarta.validation.constraints.Size;
import lombok.Data;

@Data
@Schema(description = "管理员重置密码请求")
public class AdminPasswordResetRequest {

    @Schema(description = "新密码，为空则自动生成随机密码并在响应中返回")
    @Size(max = 128)
    private String newPassword;

    @Schema(description = "是否强制用户下次登录改密，默认 true")
    private Boolean mustChange = true;

    @Size(max = 512)
    private String reason;
}
