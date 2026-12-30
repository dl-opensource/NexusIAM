package com.nexusiam.authz.dto;

import io.swagger.v3.oas.annotations.media.Schema;
import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.Pattern;
import lombok.Data;

@Data
@Schema(description = "角色启停请求")
public class RoleStatusRequest {

    @NotBlank(message = "状态不能为空")
    @Pattern(regexp = "ACTIVE|DISABLED", message = "状态只允许 ACTIVE/DISABLED")
    @Schema(description = "ACTIVE/DISABLED", requiredMode = Schema.RequiredMode.REQUIRED)
    private String status;
}
