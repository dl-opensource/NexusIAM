package com.nexusiam.identity.dto;

import com.nexusiam.authz.support.SubjectTypes;
import com.nexusiam.common.tenant.TenantStamped;
import com.nexusiam.identity.entity.InvitationEntity;
import io.swagger.v3.oas.annotations.media.Schema;
import lombok.Data;

import java.time.LocalDateTime;
import java.util.List;

@Data
@Schema(description = "注册邀请码")
public class InvitationVO implements TenantStamped {

    private Long id;
    private Long tenantId;

    @Schema(description = "租户编码；开放 API 按 tenantId 回填，控制台接口不返回")
    private String tenantCode;

    private String code;
    private String name;

    @Schema(description = "可注册人数上限，0 表示不限次数")
    private Integer quota;

    private Integer usedCount;

    @Schema(description = "剩余可用次数；不限次数时为 null，不要当成 0 显示")
    private Integer remaining;

    private Long defaultOrgId;
    private List<String> defaultRoles;
    private String userType;
    private LocalDateTime expireAt;
    private String status;
    private String remark;
    private String createdBy;
    private LocalDateTime createdAt;
    private LocalDateTime updatedAt;

    @Schema(description = "当前是否可用于注册：启用、未过期、配额未耗尽三者同时成立")
    private Boolean usable;

    @Schema(description = "不可用原因，可用时为 null。停用与配额耗尽属不同状态，处置动作不同")
    private String unusableReason;

    public static InvitationVO from(InvitationEntity e) {
        InvitationVO vo = new InvitationVO();
        vo.setId(e.getId());
        vo.setTenantId(e.getTenantId());
        vo.setCode(e.getCode());
        vo.setName(e.getName());
        vo.setQuota(e.getQuota());
        vo.setUsedCount(e.getUsedCount());
        vo.setRemaining(remainingOf(e));
        vo.setDefaultOrgId(e.getDefaultOrgId());
        vo.setDefaultRoles(List.copyOf(SubjectTypes.splitTokens(e.getDefaultRoles())));
        vo.setUserType(e.getUserType());
        vo.setExpireAt(e.getExpireAt());
        vo.setStatus(e.getStatus());
        vo.setRemark(e.getRemark());
        vo.setCreatedBy(e.getCreatedBy());
        vo.setCreatedAt(e.getCreatedAt());
        vo.setUpdatedAt(e.getUpdatedAt());
        String reason = unusableReasonOf(e, LocalDateTime.now());
        vo.setUsable(reason == null);
        vo.setUnusableReason(reason);
        return vo;
    }

    /** 不限次数时返回 null 而不是一个假的余量：界面上要显示「不限」，不是「还剩 0 次」。 */
    public static Integer remainingOf(InvitationEntity e) {
        if (e.getQuota() == null || e.getQuota() <= 0) {
            return null;
        }
        int used = e.getUsedCount() == null ? 0 : e.getUsedCount();
        return Math.max(0, e.getQuota() - used);
    }

    /**
     * 「此刻能不能用」的唯一裁决，可用返回 {@code null}，否则返回一句能照着处置的中文原因。
     *
     * <p>它是 {@code InvitationMapper.consumeAtomically} 那条 SQL 谓词的 Java 镜像，供列表展示与
     * 注册前置校验共用。<b>并发下真正说话的是那条 SQL</b>：本方法读到的 usedCount 可能已经过期，
     * 所以它只用来提前给出可读的报错，不用来放行。两边的条件必须逐项对齐，
     * 否则会出现「列表显示可用、注册说无效」这种没人查得动的偏差。</p>
     */
    public static String unusableReasonOf(InvitationEntity e, LocalDateTime now) {
        if (!InvitationEntity.STATUS_ACTIVE.equals(e.getStatus())) {
            return "已停用";
        }
        if (e.getExpireAt() != null && !e.getExpireAt().isAfter(now)) {
            return "已过期";
        }
        Integer remaining = remainingOf(e);
        if (remaining != null && remaining <= 0) {
            return "配额已用完";
        }
        return null;
    }
}