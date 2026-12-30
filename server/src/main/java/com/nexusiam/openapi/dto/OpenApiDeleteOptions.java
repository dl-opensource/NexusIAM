package com.nexusiam.openapi.dto;

import io.swagger.v3.oas.annotations.media.Schema;
import lombok.Data;

@Data
@Schema(description = "开放 API 删除类操作的附加参数")
public class OpenApiDeleteOptions {

    @Schema(description = "强制删除，跳过状态前置校验", defaultValue = "false")
    private Boolean force = false;

    @Schema(description = "删除原因，写入审计明细")
    private String reason;
}
