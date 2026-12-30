package com.nexusiam.nhi.dto;

import io.swagger.v3.oas.annotations.media.Schema;
import jakarta.validation.constraints.Max;
import jakarta.validation.constraints.Min;
import jakarta.validation.constraints.Size;
import lombok.Data;

@Data
@Schema(description = "Agent 凭证轮换请求")
public class AgentCredentialRotateRequest {

    @Schema(description = "轮换后的凭证类型：CLIENT_SECRET/JWT_BEARER/MTLS/API_KEY；留空表示保持原类型")
    @Size(max = 16)
    private String credentialType;

    @Schema(description = "新的验签公钥（PEM 或裸 Base64）；JWT_BEARER / MTLS 必填")
    private String publicKeyPem;

    @Schema(description = "是否同时轮换所复用服务账号的客户端密钥，默认 false")
    private Boolean rotateServiceAccountSecret;

    @Schema(description = "旧服务账号密钥的宽限天数，仅在同时轮换服务账号密钥时生效")
    @Min(0)
    @Max(90)
    private Integer graceDays;

    @Schema(description = "轮换原因，写入生命周期事件与审计")
    @Size(max = 512)
    private String reason;
}
