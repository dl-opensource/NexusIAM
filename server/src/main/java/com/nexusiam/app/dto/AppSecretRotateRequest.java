package com.nexusiam.app.dto;

import io.swagger.v3.oas.annotations.media.Schema;
import jakarta.validation.constraints.Max;
import jakarta.validation.constraints.Min;
import jakarta.validation.constraints.Size;
import lombok.Data;

@Data
@Schema(description = "客户端密钥轮换请求")
public class AppSecretRotateRequest {

    @Schema(description = "旧密钥宽限天数，宽限期内新旧密钥均可通过校验，默认取系统配置", defaultValue = "7")
    @Min(0)
    @Max(90)
    private Integer graceDays;

    @Schema(description = "轮换原因，写入审计")
    @Size(max = 255)
    private String reason;
}
