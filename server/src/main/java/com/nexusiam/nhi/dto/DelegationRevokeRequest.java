package com.nexusiam.nhi.dto;

import io.swagger.v3.oas.annotations.media.Schema;
import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.Size;
import lombok.Data;

@Data
@Schema(description = "权限委派撤销/暂停/恢复请求")
public class DelegationRevokeRequest {

    @Schema(description = "目标状态：REVOKED（撤销，不可逆）/ SUSPENDED（暂停，可恢复）/ ACTIVE（恢复）",
            requiredMode = Schema.RequiredMode.REQUIRED)
    @NotBlank
    private String status;

    @Schema(description = "原因；撤销时必填，写入审计与委派记录", requiredMode = Schema.RequiredMode.REQUIRED)
    @NotBlank
    @Size(max = 255)
    private String reason;
}
