package com.nexusiam.nhi.dto;

import io.swagger.v3.oas.annotations.media.Schema;
import jakarta.validation.constraints.Max;
import jakarta.validation.constraints.Min;
import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.Pattern;
import jakarta.validation.constraints.Size;
import lombok.Data;

import java.time.LocalDateTime;
import java.util.ArrayList;
import java.util.List;

@Data
@Schema(description = "服务账号创建/更新请求")
public class ServiceAccountSaveRequest {

    @Schema(description = "对外标识；创建时留空由平台生成 nxi_sa_xxx，更新时不可修改")
    @Size(max = 128)
    @Pattern(regexp = "^[A-Za-z0-9._-]*$", message = "client_id 只允许字母、数字、点、下划线与短横线")
    private String clientId;

    @Schema(description = "名称", requiredMode = Schema.RequiredMode.REQUIRED)
    @NotBlank
    @Size(max = 128)
    private String name;

    @Size(max = 512)
    private String description;

    @Schema(description = "SERVICE/CICD/SCRIPT/WORKLOAD/BOT，默认 SERVICE")
    @Size(max = 32)
    private String kind;

    @Schema(description = "责任人用户 ID；非人类身份必须可追溯到人")
    private Long ownerUserId;

    private Long ownerOrgId;

    @Schema(description = "dev/test/staging/prod")
    @Size(max = 32)
    private String environment;

    @Schema(description = "创建时是否同时签发客户端密钥，默认 true")
    private Boolean generateSecret;

    @Schema(description = "强制轮换周期（天），0 表示不强制，默认 90")
    @Min(0)
    @Max(3650)
    private Integer rotationPolicyDays;

    @Schema(description = "轮换预警提前天数，默认 7")
    @Min(0)
    @Max(365)
    private Integer rotationWarnDays;

    @Schema(description = "SYMMETRIC/RSA/SM2，默认 SYMMETRIC")
    @Size(max = 16)
    private String keyPairType;

    @Schema(description = "mTLS / JWT 断言验签公钥（PEM 或裸 Base64）")
    private String publicKeyPem;

    @Schema(description = "是否启用 mTLS 双向认证")
    private Boolean mtlsEnabled;

    @Schema(description = "允许的客户端证书链 CA 指纹（SHA-256 hex）")
    @Size(max = 128)
    private String mtlsCaFingerprint;

    @Schema(description = "来源 IP 白名单（CIDR），空表示不限制")
    private List<String> ipAllowList = new ArrayList<>();

    @Schema(description = "期望的单次令牌最大 TTL（秒，治理登记值，默认 3600）；平台不给服务账号签发令牌，不参与运行时拦截")
    @Min(0)
    @Max(86400)
    private Integer maxTokenTtlSeconds;

    @Schema(description = "允许的 OAuth2 scope")
    private List<String> scopes = new ArrayList<>();

    @Schema(description = "账号过期时间，null 表示永不过期")
    private LocalDateTime expiresAt;

    @Schema(description = "创建时一并绑定的角色 ID")
    private List<Long> roleIds = new ArrayList<>();
}
