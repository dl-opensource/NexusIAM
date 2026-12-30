package com.nexusiam.nhi.dto;

import io.swagger.v3.oas.annotations.media.Schema;
import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.Size;
import lombok.Data;

@Data
@Schema(description = "服务账号启停请求")
public class ServiceAccountStatusRequest {

    @Schema(description = "目标状态：ACTIVE（启用）/ DISABLED（停用）/ REVOKED（吊销，不可逆）",
            requiredMode = Schema.RequiredMode.REQUIRED)
    @NotBlank
    private String status;

    @Schema(description = "变更原因，写入审计")
    @Size(max = 255)
    private String reason;
}
