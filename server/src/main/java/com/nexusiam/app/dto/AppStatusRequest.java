package com.nexusiam.app.dto;

import io.swagger.v3.oas.annotations.media.Schema;
import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.Size;
import lombok.Data;

@Data
@Schema(description = "应用状态变更请求")
public class AppStatusRequest {

    @Schema(description = "目标状态：ACTIVE/DISABLED/ARCHIVED")
    @NotBlank
    @Size(max = 16)
    private String status;

    @Schema(description = "变更原因，写入审计")
    @Size(max = 255)
    private String reason;
}
