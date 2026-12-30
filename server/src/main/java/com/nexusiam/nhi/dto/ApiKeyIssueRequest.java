package com.nexusiam.nhi.dto;

import io.swagger.v3.oas.annotations.media.Schema;
import jakarta.validation.constraints.Max;
import jakarta.validation.constraints.Min;
import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.NotNull;
import jakarta.validation.constraints.Size;
import lombok.Data;

import java.time.LocalDateTime;
import java.util.ArrayList;
import java.util.List;

@Data
@Schema(description = "API Key 签发请求")
public class ApiKeyIssueRequest {

    @Schema(description = "名称", requiredMode = Schema.RequiredMode.REQUIRED)
    @NotBlank
    @Size(max = 128)
    private String name;

    @Size(max = 512)
    private String description;

    @Schema(description = "属主类型：USER/SERVICE_ACCOUNT/AGENT", requiredMode = Schema.RequiredMode.REQUIRED)
    @NotBlank
    private String ownerType;

    @Schema(description = "属主主键：用户 / 服务账号 / Agent 的 id", requiredMode = Schema.RequiredMode.REQUIRED)
    @NotNull
    private Long ownerId;

    @Schema(description = "摘要算法：SHA256（默认）/SHA512/SM3")
    @Size(max = 32)
    private String algorithm;

    @Schema(description = "限定的 OAuth2 scope；必须是属主自身 scope 的子集")
    private List<String> scopes = new ArrayList<>();

    @Schema(description = "直接授予的权限点；必须是属主自身权限的子集，留空表示完全继承属主权限")
    private List<String> permissionCodes = new ArrayList<>();

    @Schema(description = "直接绑定的角色 ID")
    private List<Long> roleIds = new ArrayList<>();

    @Schema(description = "来源 IP 白名单（CIDR），空表示不限制")
    private List<String> ipAllowList = new ArrayList<>();

    @Schema(description = "每分钟调用上限，0 表示不限")
    @Min(0)
    @Max(1000000)
    private Integer rateLimitPerMinute;

    @Schema(description = "强制轮换周期（天），0 表示不强制")
    @Min(0)
    @Max(3650)
    private Integer rotateAfterDays;

    @Schema(description = "有效期天数；与 expiresAt 二选一，同时给出时以 expiresAt 为准")
    @Min(1)
    @Max(3650)
    private Integer expiresInDays;

    @Schema(description = "过期时间，null 表示永不过期")
    private LocalDateTime expiresAt;
}
