package com.nexusiam.nhi.dto;

import io.swagger.v3.oas.annotations.media.Schema;
import jakarta.validation.constraints.Max;
import jakarta.validation.constraints.Min;
import lombok.Data;

@Data
@Schema(description = "API Key 轮换请求")
public class ApiKeyRotateRequest {

    @Schema(description = "旧 Key 宽限天数，宽限期内新旧 Key 同时可用；0 表示立即失效，默认取配置值")
    @Min(0)
    @Max(90)
    private Integer graceDays;

    @Schema(description = "轮换原因，写入审计")
    private String reason;
}
