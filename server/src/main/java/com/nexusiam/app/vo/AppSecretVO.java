package com.nexusiam.app.vo;

import io.swagger.v3.oas.annotations.media.Schema;
import lombok.Data;

import java.time.LocalDateTime;

@Data
@Schema(description = "客户端密钥轮换结果：明文只在本响应出现一次，请立即妥善保存")
public class AppSecretVO {

    private Long appId;

    private String code;

    private String clientId;

    @Schema(description = "新密钥明文，仅本次返回")
    private String clientSecret;

    @Schema(description = "新密钥脱敏指纹")
    private String secretFingerprint;

    @Schema(description = "旧密钥脱敏指纹")
    private String previousSecretFingerprint;

    @Schema(description = "旧密钥宽限期截止时间，宽限期内新旧密钥均可通过校验")
    private LocalDateTime previousSecretExpireAt;

    private LocalDateTime rotatedAt;
}
