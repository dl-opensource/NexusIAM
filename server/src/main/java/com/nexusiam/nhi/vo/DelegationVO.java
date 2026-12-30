package com.nexusiam.nhi.vo;

import com.fasterxml.jackson.core.type.TypeReference;
import com.nexusiam.common.util.JsonUtils;
import com.nexusiam.nhi.entity.NhiDelegationEntity;
import com.nexusiam.nhi.support.NhiConstants;
import io.swagger.v3.oas.annotations.media.Schema;
import lombok.Data;

import java.time.LocalDateTime;
import java.util.ArrayList;
import java.util.List;

/**
 * 权限委派视图。
 *
 * <p>{@link #effectiveScope} 与 {@link #scopeValues} 同时暴露，使审查者可直接比对
 * 申请范围与实际批准范围；两者不一致说明发生过收窄（通常是再委派时受父委派限制）。</p>
 */
@Data
@Schema(description = "权限委派")
public class DelegationVO {

    private Long id;
    private Long tenantId;

    @Schema(description = "对外委派标识")
    private String delegationId;

    @Schema(description = "USER/SERVICE_ACCOUNT/AGENT")
    private String delegatorType;

    private Long delegatorId;

    @Schema(description = "授权方名称，由服务层回填")
    private String delegatorName;

    @Schema(description = "USER/AGENT/SERVICE_ACCOUNT")
    private String delegateType;

    private Long delegateId;

    @Schema(description = "受托方名称，由服务层回填")
    private String delegateName;

    @Schema(description = "ROLE/PERMISSION/RESOURCE/TOOL")
    private String scopeType;

    @Schema(description = "申请的范围")
    private List<String> scopeValues = new ArrayList<>();

    @Schema(description = "实际生效范围（与授权方权限取交集后）")
    private List<String> effectiveScope = new ArrayList<>();

    @Schema(description = "委派链深度，1 表示由授权方直接授予")
    private Integer chainDepth;

    @Schema(description = "父委派标识，非空表示这是一次再委派")
    private String parentDelegationId;

    @Schema(description = "完整委派链（自根委派到本条），由服务层回填")
    private List<String> chain = new ArrayList<>();

    @Schema(description = "行使时是否要求人工确认")
    private boolean requireConfirmation;

    @Schema(description = "最大可用次数，0 表示不限")
    private Integer maxUses;

    @Schema(description = "已使用次数")
    private Integer usedCount;

    @Schema(description = "剩余可用次数，null 表示不限次")
    private Integer remainingUses;

    private LocalDateTime effectiveAt;
    private LocalDateTime expireAt;

    @Schema(description = "距过期剩余秒数，已过期为负数")
    private Long remainingSeconds;

    private LocalDateTime revokedAt;
    private String revokedBy;
    private String revokeReason;

    @Schema(description = "ACTIVE/EXPIRED/REVOKED/SUSPENDED")
    private String status;

    @Schema(description = "当前是否可行使：状态 ACTIVE、已生效、未过期且仍有额度")
    private boolean usable;

    @Schema(description = "不可行使的原因，可行使时为 null")
    private String unusableReason;

    private LocalDateTime createdAt;
    private LocalDateTime updatedAt;

    public static DelegationVO from(NhiDelegationEntity e) {
        if (e == null) {
            return null;
        }
        LocalDateTime now = LocalDateTime.now();
        DelegationVO vo = new DelegationVO();
        vo.setId(e.getId());
        vo.setTenantId(e.getTenantId());
        vo.setDelegationId(e.getDelegationId());
        vo.setDelegatorType(e.getDelegatorType());
        vo.setDelegatorId(e.getDelegatorId());
        vo.setDelegateType(e.getDelegateType());
        vo.setDelegateId(e.getDelegateId());
        vo.setScopeType(e.getScopeType());
        vo.setScopeValues(readStringArray(e.getScopeValues()));
        vo.setEffectiveScope(readStringArray(e.getEffectiveScope()));
        vo.setChainDepth(e.getChainDepth());
        vo.setParentDelegationId(e.getParentDelegationId());
        vo.setRequireConfirmation(e.getRequireConfirmation() != null && e.getRequireConfirmation() == 1);
        vo.setMaxUses(e.getMaxUses());
        vo.setUsedCount(e.getUsedCount());
        int maxUses = e.getMaxUses() == null ? 0 : e.getMaxUses();
        int usedCount = e.getUsedCount() == null ? 0 : e.getUsedCount();
        vo.setRemainingUses(maxUses <= 0 ? null : Math.max(0, maxUses - usedCount));
        vo.setEffectiveAt(e.getEffectiveAt());
        vo.setExpireAt(e.getExpireAt());
        vo.setRevokedAt(e.getRevokedAt());
        vo.setRevokedBy(e.getRevokedBy());
        vo.setRevokeReason(e.getRevokeReason());
        vo.setStatus(e.getStatus());
        vo.setCreatedAt(e.getCreatedAt());
        vo.setUpdatedAt(e.getUpdatedAt());

        if (e.getExpireAt() != null) {
            vo.setRemainingSeconds(java.time.Duration.between(now, e.getExpireAt()).getSeconds());
        }
        vo.setUsable(isUsable(e, now));
        vo.setUnusableReason(vo.isUsable() ? null : unusableReason(e, now));
        return vo;
    }

    /** 行使条件与 {@code NhiDelegationService} 的校验保持一致，供列表页直接展示可用性。 */
    public static boolean isUsable(NhiDelegationEntity e, LocalDateTime now) {
        return unusableReason(e, now) == null;
    }

    private static String unusableReason(NhiDelegationEntity e, LocalDateTime now) {
        if (NhiConstants.STATUS_REVOKED.equals(e.getStatus())) {
            return "委派已被撤销";
        }
        if (NhiConstants.STATUS_SUSPENDED.equals(e.getStatus())) {
            return "委派已被暂停";
        }
        if (!NhiConstants.STATUS_ACTIVE.equals(e.getStatus())) {
            return "委派状态为 " + e.getStatus();
        }
        if (e.getEffectiveAt() != null && e.getEffectiveAt().isAfter(now)) {
            return "委派尚未生效";
        }
        if (e.getExpireAt() == null || !e.getExpireAt().isAfter(now)) {
            return "委派已过期";
        }
        int maxUses = e.getMaxUses() == null ? 0 : e.getMaxUses();
        int usedCount = e.getUsedCount() == null ? 0 : e.getUsedCount();
        if (maxUses > 0 && usedCount >= maxUses) {
            return "委派次数已用尽";
        }
        return null;
    }

    private static List<String> readStringArray(String json) {
        if (json == null || json.isBlank()) {
            return new ArrayList<>();
        }
        List<String> values = JsonUtils.parse(json, new TypeReference<List<String>>() {
        });
        return values == null ? new ArrayList<>() : new ArrayList<>(values);
    }
}
