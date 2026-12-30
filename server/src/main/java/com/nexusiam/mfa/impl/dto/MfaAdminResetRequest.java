package com.nexusiam.mfa.impl.dto;

import io.swagger.v3.oas.annotations.media.Schema;
import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.Size;
import lombok.Data;

@Data
@Schema(description = "管理员重置用户 MFA 请求")
public class MfaAdminResetRequest {

    @NotBlank
    @Size(max = 512)
    @Schema(description = "操作理由，必填并原样进审计：重置会拿掉该账号的全部第二因子，理由是唯一的事后依据")
    private String reason;
}