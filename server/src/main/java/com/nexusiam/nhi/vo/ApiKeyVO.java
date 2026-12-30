package com.nexusiam.nhi.vo;

import com.nexusiam.nhi.entity.NhiApiKeyEntity;
import com.nexusiam.nhi.support.NhiConstants;
import com.nexusiam.nhi.support.NhiScopeMatcher;
import io.swagger.v3.oas.annotations.media.Schema;
import lombok.Data;

import java.time.LocalDateTime;
import java.util.ArrayList;
import java.util.List;

/**
 * API Key 视图。刻意不含 secret_hash / previous_secret_hash —— 摘要是校验材料，
 * 出现在响应里等于把离线爆破的靶子交出去。界面识别靠 {@link #secretPrefix}。
 */
@Data
@Schema(description = "API Key")
public class ApiKeyVO {

    private Long id;
    private Long tenantId;

    @Schema(description = "公开的 Key 标识（明文 Key 的第一段）")
    private String keyId;

    private String name;
    private String description;

    @Schema(description = "USER/SERVICE_ACCOUNT/AGENT")
    private String ownerType;

    private Long ownerId;

    @Schema(description = "属主名称，由服务层回填")
    private String ownerName;

    @Schema(description = "非机密前缀，用于界面识别，如 nxi_ak_9f3c1a2b")
    private String secretPrefix;

    @Schema(description = "SHA256/SHA512/SM3")
    private String algorithm;

    @Schema(description = "限定的 OAuth2 scope")
    private List<String> scopes = new ArrayList<>();

    @Schema(description = "直接授予的权限点；为空表示完全继承属主权限")
    private List<String> permissionCodes = new ArrayList<>();

    @Schema(description = "直接绑定的角色 ID")
    private List<Long> roleIds = new ArrayList<>();

    @Schema(description = "来源 IP 白名单（CIDR），空表示不限制")
    private List<String> ipAllowList = new ArrayList<>();

    @Schema(description = "每分钟调用上限，0 表示不限")
    private Integer rateLimitPerMinute;

    @Schema(description = "当前这一分钟已消费的次数")
    private Integer currentMinuteCalls;

    @Schema(description = "强制轮换周期（天），0 表示不强制")
    private Integer rotateAfterDays;

    private LocalDateTime lastRotatedAt;

    @Schema(description = "按轮换策略推算的下次轮换截止时间")
    private LocalDateTime rotateDueAt;

    @Schema(description = "是否已超出强制轮换周期")
    private boolean rotateOverdue;

    @Schema(description = "旧 Key 宽限期截止时间")
    private LocalDateTime rotationGraceUntil;

    @Schema(description = "宽限期是否仍然有效")
    private boolean inGracePeriod;

    private LocalDateTime expiresAt;
    private boolean expired;
    private LocalDateTime revokedAt;
    private String revokeReason;
    private LocalDateTime lastUsedAt;
    private String lastUsedIp;
    private Long useCount;

    @Schema(description = "ACTIVE/EXPIRED/REVOKED/DISABLED")
    private String status;

    @Schema(description = "是否可用于认证")
    private boolean usable;

    private String createdBy;
    private LocalDateTime createdAt;
    private LocalDateTime updatedAt;

    public static ApiKeyVO from(NhiApiKeyEntity e) {
        if (e == null) {
            return null;
        }
        LocalDateTime now = LocalDateTime.now();
        ApiKeyVO vo = new ApiKeyVO();
        vo.setId(e.getId());
        vo.setTenantId(e.getTenantId());
        vo.setKeyId(e.getKeyId());
        vo.setName(e.getName());
        vo.setDescription(e.getDescription());
        vo.setOwnerType(e.getOwnerType());
        vo.setOwnerId(e.getOwnerId());
        vo.setSecretPrefix(e.getSecretPrefix());
        vo.setAlgorithm(e.getAlgorithm());
        vo.setScopes(new ArrayList<>(NhiScopeMatcher.split(e.getScopes())));
        vo.setPermissionCodes(new ArrayList<>(NhiScopeMatcher.split(e.getPermissionCodes())));
        vo.setRoleIds(NhiScopeMatcher.parseIds(e.getRoleIds()));
        vo.setIpAllowList(new ArrayList<>(NhiScopeMatcher.split(e.getIpAllowList())));
        vo.setRateLimitPerMinute(e.getRateLimitPerMinute());
        vo.setRotateAfterDays(e.getRotateAfterDays());
        vo.setLastRotatedAt(e.getLastRotatedAt());
        vo.setRotationGraceUntil(e.getRotationGraceUntil());
        vo.setInGracePeriod(e.getRotationGraceUntil() != null && e.getRotationGraceUntil().isAfter(now));
        vo.setExpiresAt(e.getExpiresAt());
        vo.setExpired(e.getExpiresAt() != null && !e.getExpiresAt().isAfter(now));
        vo.setRevokedAt(e.getRevokedAt());
        vo.setRevokeReason(e.getRevokeReason());
        vo.setLastUsedAt(e.getLastUsedAt());
        vo.setLastUsedIp(e.getLastUsedIp());
        vo.setUseCount(e.getUseCount());
        vo.setStatus(e.getStatus());
        vo.setUsable(NhiConstants.STATUS_ACTIVE.equals(e.getStatus()) && !vo.isExpired());
        vo.setCreatedBy(e.getCreatedBy());
        vo.setCreatedAt(e.getCreatedAt());
        vo.setUpdatedAt(e.getUpdatedAt());

        int rotateDays = e.getRotateAfterDays() == null ? 0 : e.getRotateAfterDays();
        LocalDateTime baseline = e.getLastRotatedAt() == null ? e.getCreatedAt() : e.getLastRotatedAt();
        if (rotateDays > 0 && baseline != null) {
            LocalDateTime dueAt = baseline.plusDays(rotateDays);
            vo.setRotateDueAt(dueAt);
            vo.setRotateOverdue(!dueAt.isAfter(now));
        }
        return vo;
    }
}
