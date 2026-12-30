package com.nexusiam.brand.impl.dto;

import io.swagger.v3.oas.annotations.media.Schema;
import jakarta.validation.constraints.NotBlank;
import lombok.Data;

@Data
@Schema(description = "证书上传请求，私钥将加密存储")
public class CertUploadRequest {

    @NotBlank
    @Schema(description = "PEM 证书链")
    private String certificatePem;

    @NotBlank
    @Schema(description = "PEM 私钥（PKCS#8 或 PKCS#1）")
    private String privateKeyPem;
}
