package com.nexusiam.identity.dto;

import io.swagger.v3.oas.annotations.media.Schema;
import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.Size;
import lombok.Data;

@Data
@Schema(description = "状态流转请求（租户/用户通用）")
public class StatusChangeRequest {

    @Schema(description = "目标状态")
    @NotBlank(message = "目标状态不能为空")
    private String status;

    @Schema(description = "变更原因")
    @Size(max = 512)
    private String reason;
}
