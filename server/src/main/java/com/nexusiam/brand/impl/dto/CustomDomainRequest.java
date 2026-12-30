package com.nexusiam.brand.impl.dto;

import io.swagger.v3.oas.annotations.media.Schema;
import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.Pattern;
import lombok.Data;

@Data
@Schema(description = "自定义域名请求")
public class CustomDomainRequest {

    @NotBlank
    @Pattern(regexp = "^(?=.{1,253}$)([a-zA-Z0-9]([a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?\\.)+[a-zA-Z]{2,63}$",
            message = "域名格式非法")
    private String domain;

    @Schema(description = "LOGIN/API/CONSOLE")
    private String purpose;

    @Schema(description = "MANUAL/ACME/NONE")
    private String sslMode;

    private Integer isPrimary;
}
