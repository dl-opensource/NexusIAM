package com.nexusiam.nhi.dto;

import io.swagger.v3.oas.annotations.media.Schema;
import jakarta.validation.constraints.Size;
import lombok.Data;

/**
 * 服务账号密钥轮换请求。
 *
 * <p>刻意不提供"旧密钥宽限期"参数：{@code nxi_service_account} 只有一个 {@code secret_cipher} 列，
 * 没有 previous_secret / grace_until 的存放位置，轮换即刻生效。确实需要新旧并存过渡的场景，
 * 请为同一工作负载并存两个服务账号，或改用天然带宽限期的 API Key
 * （{@code nxi_api_key.previous_secret_hash} + {@code rotation_grace_until}）。</p>
 */
@Data
@Schema(description = "服务账号密钥轮换请求")
public class ServiceAccountSecretRotateRequest {

    @Schema(description = "轮换原因，写入审计明细；疑似泄露时请说明")
    @Size(max = 255)
    private String reason;
}
