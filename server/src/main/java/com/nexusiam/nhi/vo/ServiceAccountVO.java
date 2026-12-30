package com.nexusiam.nhi.vo;

import com.nexusiam.app.support.SecretMasking;
import com.nexusiam.nhi.entity.NhiServiceAccountEntity;
import com.nexusiam.nhi.support.NhiConstants;
import com.nexusiam.nhi.support.NhiScopeMatcher;
import io.swagger.v3.oas.annotations.media.Schema;
import lombok.Data;

import java.time.LocalDateTime;
import java.util.ArrayList;
import java.util.List;

/**
 * 服务账号视图。密钥密文与任何摘要都不出现在这里 —— 对外只暴露"是否已配置密钥"
 * 与轮换时间，需要比对时走公钥指纹。
 */
@Data
@Schema(description = "服务账号")
public class ServiceAccountVO {

    private Long id;
    private Long tenantId;

    @Schema(description = "对外使用的标识，等同 OIDC client_id")
    private String clientId;

    private String name;
    private String description;

    @Schema(description = "SERVICE/CICD/SCRIPT/WORKLOAD/BOT")
    private String kind;

    private Long ownerUserId;
    @Schema(description = "责任人显示名，由服务层回填")
    private String ownerUserName;
    private Long ownerOrgId;
    private String environment;

    @Schema(description = "是否已配置客户端密钥")
    private boolean secretConfigured;

    private LocalDateTime secretLastRotated;
    private Integer rotationPolicyDays;
    private Integer rotationWarnDays;

    @Schema(description = "按轮换策略推算的下次轮换截止时间；0 天策略表示不强制，返回 null")
    private LocalDateTime rotationDueAt;

    @Schema(description = "是否已超出强制轮换周期")
    private boolean rotationOverdue;

    @Schema(description = "是否已进入轮换预警窗口")
    private boolean rotationWarning;

    @Schema(description = "SYMMETRIC/RSA/SM2")
    private String keyPairType;

    @Schema(description = "验签公钥的短指纹，供人工比对；公钥本身不在此返回")
    private String publicKeyFingerprint;

    private boolean mtlsEnabled;
    private String mtlsCaFingerprint;

    @Schema(description = "来源 IP 白名单（CIDR），空表示不限制")
    private List<String> ipAllowList = new ArrayList<>();

    @Schema(description = "期望的单次令牌最大 TTL（秒，治理登记值，不参与运行时拦截）")
    private Integer maxTokenTtlSeconds;

    @Schema(description = "允许的 OAuth2 scope")
    private List<String> scopes = new ArrayList<>();

    private LocalDateTime expiresAt;
    private boolean expired;
    private LocalDateTime lastUsedAt;
    private String lastUsedIp;

    @Schema(description = "ACTIVE/DISABLED/EXPIRED/REVOKED")
    private String status;

    @Schema(description = "是否可用于认证：状态 ACTIVE 且未过期且未吊销")
    private boolean usable;

    @Schema(description = "已绑定的角色编码，由服务层回填")
    private List<String> roleCodes = new ArrayList<>();

    @Schema(description = "生效的权限点编码，由服务层回填")
    private List<String> permissionCodes = new ArrayList<>();

    private String createdBy;
    private LocalDateTime createdAt;
    private LocalDateTime updatedAt;

    public static ServiceAccountVO from(NhiServiceAccountEntity e) {
        if (e == null) {
            return null;
        }
        LocalDateTime now = LocalDateTime.now();
        ServiceAccountVO vo = new ServiceAccountVO();
        vo.setId(e.getId());
        vo.setTenantId(e.getTenantId());
        vo.setClientId(e.getClientId());
        vo.setName(e.getName());
        vo.setDescription(e.getDescription());
        vo.setKind(e.getKind());
        vo.setOwnerUserId(e.getOwnerUserId());
        vo.setOwnerOrgId(e.getOwnerOrgId());
        vo.setEnvironment(e.getEnvironment());
        vo.setSecretConfigured(e.getSecretCipher() != null && !e.getSecretCipher().isBlank());
        vo.setSecretLastRotated(e.getSecretLastRotated());
        vo.setRotationPolicyDays(e.getRotationPolicyDays());
        vo.setRotationWarnDays(e.getRotationWarnDays());
        vo.setKeyPairType(e.getKeyPairType());
        vo.setPublicKeyFingerprint(SecretMasking.fingerprint(e.getPublicKeyPem()));
        vo.setMtlsEnabled(e.getMtlsEnabled() != null && e.getMtlsEnabled() == 1);
        vo.setMtlsCaFingerprint(e.getMtlsCaFingerprint());
        vo.setIpAllowList(new ArrayList<>(NhiScopeMatcher.split(e.getIpAllowList())));
        vo.setMaxTokenTtlSeconds(e.getMaxTokenTtlSeconds());
        vo.setScopes(new ArrayList<>(NhiScopeMatcher.split(e.getScopes())));
        vo.setExpiresAt(e.getExpiresAt());
        vo.setExpired(e.getExpiresAt() != null && !e.getExpiresAt().isAfter(now));
        vo.setLastUsedAt(e.getLastUsedAt());
        vo.setLastUsedIp(e.getLastUsedIp());
        vo.setStatus(e.getStatus());
        vo.setUsable(NhiConstants.STATUS_ACTIVE.equals(e.getStatus()) && !vo.isExpired());
        vo.setCreatedBy(e.getCreatedBy());
        vo.setCreatedAt(e.getCreatedAt());
        vo.setUpdatedAt(e.getUpdatedAt());

        int policyDays = e.getRotationPolicyDays() == null ? 0 : e.getRotationPolicyDays();
        LocalDateTime baseline = e.getSecretLastRotated() == null ? e.getCreatedAt() : e.getSecretLastRotated();
        if (policyDays > 0 && baseline != null) {
            LocalDateTime dueAt = baseline.plusDays(policyDays);
            vo.setRotationDueAt(dueAt);
            vo.setRotationOverdue(!dueAt.isAfter(now));
            int warnDays = e.getRotationWarnDays() == null ? 0 : e.getRotationWarnDays();
            vo.setRotationWarning(!vo.isRotationOverdue() && warnDays > 0
                    && !dueAt.isAfter(now.plusDays(warnDays)));
        }
        return vo;
    }
}
