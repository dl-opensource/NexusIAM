package com.nexusiam.nhi.vo;

import io.swagger.v3.oas.annotations.media.Schema;
import lombok.Data;

import java.time.LocalDateTime;
import java.util.ArrayList;
import java.util.List;

/**
 * API Key 签发/轮换结果。{@link #apiKey} 是完整明文，只在本响应里出现一次；
 * 服务端只保留摘要与非机密前缀，之后任何接口都无法再取回明文。
 */
@Data
@Schema(description = "API Key 签发结果（明文仅返回一次）")
public class ApiKeyIssuedVO {

    private Long id;

    @Schema(description = "公开的 Key 标识，明文 Key 的第一段")
    private String keyId;

    private String name;

    @Schema(description = "完整明文 Key（keyId.secret），仅本次响应返回，请立即妥善保存")
    private String apiKey;

    @Schema(description = "非机密前缀，用于日后在界面上认出这把 Key")
    private String secretPrefix;

    @Schema(description = "SHA256/SHA512/SM3")
    private String algorithm;

    @Schema(description = "USER/SERVICE_ACCOUNT/AGENT")
    private String ownerType;

    private Long ownerId;

    @Schema(description = "限定的 OAuth2 scope")
    private List<String> scopes = new ArrayList<>();

    @Schema(description = "直接授予的权限点")
    private List<String> permissionCodes = new ArrayList<>();

    @Schema(description = "每分钟调用上限，0 表示不限")
    private Integer rateLimitPerMinute;

    @Schema(description = "本次签发/轮换时间")
    private LocalDateTime issuedAt;

    @Schema(description = "过期时间，null 表示永不过期")
    private LocalDateTime expiresAt;

    @Schema(description = "旧 Key 宽限期截止时间；宽限期内新旧 Key 同时可用，null 表示无宽限")
    private LocalDateTime rotationGraceUntil;

    @Schema(description = "是否为轮换产生：true 表示存在需要尽快替换的旧 Key")
    private boolean rotated;
}
