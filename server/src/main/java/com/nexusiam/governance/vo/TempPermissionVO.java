package com.nexusiam.governance.vo;

import com.nexusiam.governance.entity.TempPermissionEntity;
import io.swagger.v3.oas.annotations.media.Schema;
import lombok.Data;

import java.time.Duration;
import java.time.LocalDateTime;

/**
 * 临时权限工单视图。
 *
 * <p>{@code remainingMinutes} 只在工单已生效（ACTIVE）时有意义：审批中的工单还没开始计时，
 * 已回收/已过期的工单剩余时长恒为 0，前端据此决定是否展示「续期」按钮。</p>
 */
@Data
@Schema(description = "临时权限工单")
public class TempPermissionVO {

    private Long id;
    private Long tenantId;
    private String ticketNo;

    private Long applicantId;
    private String applicantName;
    private String applicantType;

    private String subjectType;
    private Long subjectId;
    private String subjectName;

    @Schema(description = "ROLE/PERMISSION/RESOURCE")
    private String grantType;

    private Long roleId;
    private String roleName;

    private Long permissionId;
    private String permissionName;

    private String resource;
    private String action;

    @Schema(description = "本次授权真正落地的位置描述，便于运维核对：角色编码 / JIT 载体角色编码 / 策略编码")
    private String grantRef;

    private String reason;
    private Integer durationMinutes;
    private LocalDateTime effectiveAt;
    private LocalDateTime expireAt;

    @Schema(description = "PENDING/APPROVED/REJECTED/ACTIVE/EXPIRED/REVOKED/CANCELLED")
    private String status;

    private Long approvalFlowId;
    private String approvalFlowName;

    @Schema(description = "LOW/MEDIUM/HIGH/CRITICAL")
    private String riskLevel;

    private boolean autoApproved;
    private boolean notifiedBefore;

    @Schema(description = "距到期还剩多少分钟；未生效或已终结为 null")
    private Long remainingMinutes;

    @Schema(description = "是否已过期（expire_at 早于当前时刻）")
    private boolean expired;

    @Schema(description = "当前登录人是否就是被授权主体，用于前端决定是否展示自助续期/撤回")
    private boolean ownGrant;

    private LocalDateTime revokedAt;
    private String revokeReason;
    private LocalDateTime createdAt;
    private LocalDateTime updatedAt;

    public static TempPermissionVO from(TempPermissionEntity e) {
        if (e == null) {
            return null;
        }
        LocalDateTime now = LocalDateTime.now();
        TempPermissionVO vo = new TempPermissionVO();
        vo.setId(e.getId());
        vo.setTenantId(e.getTenantId());
        vo.setTicketNo(e.getTicketNo());
        vo.setApplicantId(e.getApplicantId());
        vo.setApplicantType(e.getApplicantType());
        vo.setSubjectType(e.getSubjectType());
        vo.setSubjectId(e.getSubjectId());
        vo.setGrantType(e.getGrantType());
        vo.setRoleId(e.getRoleId());
        vo.setPermissionId(e.getPermissionId());
        vo.setResource(e.getResource());
        vo.setAction(e.getAction());
        vo.setReason(e.getReason());
        vo.setDurationMinutes(e.getDurationMinutes());
        vo.setEffectiveAt(e.getEffectiveAt());
        vo.setExpireAt(e.getExpireAt());
        vo.setStatus(e.getStatus());
        vo.setApprovalFlowId(e.getApprovalFlowId());
        vo.setRiskLevel(e.getRiskLevel());
        vo.setAutoApproved(e.getAutoApproved() != null && e.getAutoApproved() == 1);
        vo.setNotifiedBefore(e.getNotifiedBefore() != null && e.getNotifiedBefore() == 1);
        vo.setExpired(e.getExpireAt() != null && !e.getExpireAt().isAfter(now));
        vo.setRemainingMinutes("ACTIVE".equals(e.getStatus()) && e.getExpireAt() != null
                ? Math.max(0L, Duration.between(now, e.getExpireAt()).toMinutes())
                : null);
        vo.setRevokedAt(e.getRevokedAt());
        vo.setRevokeReason(e.getRevokeReason());
        vo.setCreatedAt(e.getCreatedAt());
        vo.setUpdatedAt(e.getUpdatedAt());
        return vo;
    }
}
