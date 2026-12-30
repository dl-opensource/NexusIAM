package com.nexusiam.nhi.vo;

import io.swagger.v3.oas.annotations.media.Schema;
import lombok.Data;

import java.time.LocalDateTime;

/**
 * 服务账号密钥下发结果。{@link #clientSecret} 是明文，只在本响应里出现一次，
 * 服务端仅保留租户 DEK 加密后的密文，之后任何接口都无法再取回。
 *
 * <p>轮换即刻生效，没有旧密钥宽限期 —— 表里只有一个 {@code secret_cipher} 列，
 * 不存在存放旧密文的位置。</p>
 */
@Data
@Schema(description = "服务账号密钥（明文仅返回一次）")
public class ServiceAccountSecretVO {

    private Long id;
    private String clientId;

    @Schema(description = "客户端密钥明文，仅本次响应返回，请立即妥善保存")
    private String clientSecret;

    @Schema(description = "密钥脱敏指纹，用于日后人工比对是否同一把")
    private String secretFingerprint;

    @Schema(description = "本次轮换/签发时间")
    private LocalDateTime rotatedAt;

    @Schema(description = "按策略推算的下次轮换截止时间")
    private LocalDateTime rotationDueAt;

    @Schema(description = "账号过期时间")
    private LocalDateTime expiresAt;
}
