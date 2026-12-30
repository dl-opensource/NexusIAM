package com.nexusiam.sso.federation.dto;

import io.swagger.v3.oas.annotations.media.Schema;
import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.Pattern;
import lombok.Data;

/**
 * 上游身份提供方启停请求。
 */
@Data
@Schema(description = "上游身份提供方状态变更")
public class UpstreamIdpStatusRequest {

    @Schema(description = "目标状态", example = "INACTIVE")
    @NotBlank(message = "状态不能为空")
    @Pattern(regexp = "ACTIVE|INACTIVE", message = "status 只能是 ACTIVE 或 INACTIVE")
    private String status;
}
