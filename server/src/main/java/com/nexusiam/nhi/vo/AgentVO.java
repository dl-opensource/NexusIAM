package com.nexusiam.nhi.vo;

import com.nexusiam.app.support.SecretMasking;
import com.nexusiam.common.util.JsonUtils;
import com.nexusiam.nhi.entity.NhiAgentEntity;
import com.nexusiam.nhi.support.NhiConstants;
import com.nexusiam.nhi.support.NhiScopeMatcher;
import io.swagger.v3.oas.annotations.media.Schema;
import lombok.Data;

import java.time.LocalDateTime;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/**
 * AI Agent 身份视图。
 *
 * <p>{@link #usable} 是治理层的"现在能不能让它干活"的单一判据：状态 ACTIVE、
 * 生命周期处于 ACTIVE 阶段、未过退役时间。认证路径与工具调用路径都以它为准，
 * 避免各处各判一套导致"控制台显示已停用但网关还在放行"。</p>
 */
@Data
@Schema(description = "AI Agent 身份")
public class AgentVO {

    private Long id;
    private Long tenantId;

    @Schema(description = "Agent 全局唯一标识")
    private String agentId;

    private String name;
    private String description;

    @Schema(description = "GENERIC/CHATBOT/AUTOMATION/COPILOT")
    private String kind;

    private String vendor;
    private String model;
    private String version;

    private Long ownerUserId;
    @Schema(description = "责任人显示名，由服务层回填")
    private String ownerUserName;
    private Long ownerOrgId;

    @Schema(description = "复用的服务账号 ID")
    private Long serviceAccountId;

    @Schema(description = "CLIENT_SECRET/JWT_BEARER/MTLS/API_KEY")
    private String credentialType;

    @Schema(description = "验签公钥短指纹，供人工比对")
    private String publicKeyFingerprint;

    @Schema(description = "是否已登记验签公钥")
    private boolean publicKeyConfigured;

    private boolean mtlsEnabled;

    @Schema(description = "SANDBOX/STANDARD/TRUSTED")
    private String trustLevel;

    @Schema(description = "是否强制人工确认高危操作")
    private boolean sandboxMode;

    private Integer maxConcurrency;
    private Integer rateLimitPerMinute;

    @Schema(description = "每日 Token 预算（治理登记值，不参与运行时拦截）")
    private Long dailyTokenBudget;

    @Schema(description = "可访问的数据范围（组织/标签/行级），JSON 原文解析结果")
    private Map<String, Object> dataScope = new LinkedHashMap<>();

    @Schema(description = "可调用工具白名单模式，支持 * 通配；空表示未限定")
    private List<String> allowedToolPatterns = new ArrayList<>();

    @Schema(description = "可调用工具黑名单模式，一票否决")
    private List<String> deniedToolPatterns = new ArrayList<>();

    @Schema(description = "是否允许代表用户行动")
    private boolean delegationEnabled;

    @Schema(description = "委派链最大深度")
    private Integer delegationMaxLevel;

    @Schema(description = "需人工确认的工具/动作")
    private List<String> requireHumanApprovalFor = new ArrayList<>();

    @Schema(description = "DRAFT/REVIEW/ACTIVE/SUSPENDED/DECOMMISSIONED")
    private String lifecycleStage;

    private LocalDateTime decommissionAt;
    private Integer reviewIntervalDays;
    private LocalDateTime lastReviewAt;

    @Schema(description = "下次审查截止时间")
    private LocalDateTime reviewDueAt;

    @Schema(description = "是否已逾期未审查")
    private boolean reviewOverdue;

    private LocalDateTime lastActiveAt;

    @Schema(description = "ACTIVE/DISABLED/REVOKED")
    private String status;

    @Schema(description = "是否可用于认证与工具调用")
    private boolean usable;

    @Schema(description = "已绑定的角色编码，由服务层回填")
    private List<String> roleCodes = new ArrayList<>();

    @Schema(description = "生效的权限点编码，由服务层回填")
    private List<String> permissionCodes = new ArrayList<>();

    @Schema(description = "当前有效的委派数量，由服务层回填")
    private Long activeDelegations;

    private String createdBy;
    private LocalDateTime createdAt;
    private LocalDateTime updatedAt;

    public static AgentVO from(NhiAgentEntity e) {
        if (e == null) {
            return null;
        }
        LocalDateTime now = LocalDateTime.now();
        AgentVO vo = new AgentVO();
        vo.setId(e.getId());
        vo.setTenantId(e.getTenantId());
        vo.setAgentId(e.getAgentId());
        vo.setName(e.getName());
        vo.setDescription(e.getDescription());
        vo.setKind(e.getKind());
        vo.setVendor(e.getVendor());
        vo.setModel(e.getModel());
        vo.setVersion(e.getVersion());
        vo.setOwnerUserId(e.getOwnerUserId());
        vo.setOwnerOrgId(e.getOwnerOrgId());
        vo.setServiceAccountId(e.getServiceAccountId());
        vo.setCredentialType(e.getCredentialType());
        vo.setPublicKeyFingerprint(SecretMasking.fingerprint(e.getPublicKeyPem()));
        vo.setPublicKeyConfigured(e.getPublicKeyPem() != null && !e.getPublicKeyPem().isBlank());
        vo.setMtlsEnabled(e.getMtlsEnabled() != null && e.getMtlsEnabled() == 1);
        vo.setTrustLevel(e.getTrustLevel());
        vo.setSandboxMode(e.getSandboxMode() != null && e.getSandboxMode() == 1);
        vo.setMaxConcurrency(e.getMaxConcurrency());
        vo.setRateLimitPerMinute(e.getRateLimitPerMinute());
        vo.setDailyTokenBudget(e.getDailyTokenBudget());
        vo.setDataScope(new LinkedHashMap<>(JsonUtils.toMap(e.getDataScope())));
        vo.setAllowedToolPatterns(new ArrayList<>(NhiScopeMatcher.split(e.getAllowedToolPatterns())));
        vo.setDeniedToolPatterns(new ArrayList<>(NhiScopeMatcher.split(e.getDeniedToolPatterns())));
        vo.setDelegationEnabled(e.getDelegationEnabled() != null && e.getDelegationEnabled() == 1);
        vo.setDelegationMaxLevel(e.getDelegationMaxLevel());
        vo.setRequireHumanApprovalFor(new ArrayList<>(NhiScopeMatcher.split(e.getRequireHumanApprovalFor())));
        vo.setLifecycleStage(e.getLifecycleStage());
        vo.setDecommissionAt(e.getDecommissionAt());
        vo.setReviewIntervalDays(e.getReviewIntervalDays());
        vo.setLastReviewAt(e.getLastReviewAt());
        vo.setLastActiveAt(e.getLastActiveAt());
        vo.setStatus(e.getStatus());
        vo.setCreatedBy(e.getCreatedBy());
        vo.setCreatedAt(e.getCreatedAt());
        vo.setUpdatedAt(e.getUpdatedAt());

        int intervalDays = e.getReviewIntervalDays() == null ? 0 : e.getReviewIntervalDays();
        LocalDateTime baseline = e.getLastReviewAt() == null ? e.getCreatedAt() : e.getLastReviewAt();
        if (intervalDays > 0 && baseline != null) {
            LocalDateTime dueAt = baseline.plusDays(intervalDays);
            vo.setReviewDueAt(dueAt);
            vo.setReviewOverdue(!dueAt.isAfter(now));
        }
        boolean decommissioned = e.getDecommissionAt() != null && !e.getDecommissionAt().isAfter(now);
        vo.setUsable(NhiConstants.STATUS_ACTIVE.equals(e.getStatus())
                && NhiConstants.STAGE_ACTIVE.equals(e.getLifecycleStage())
                && !decommissioned);
        return vo;
    }
}
