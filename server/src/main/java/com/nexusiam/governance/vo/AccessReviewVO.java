package com.nexusiam.governance.vo;

import com.nexusiam.governance.entity.GovAccessReviewEntity;
import io.swagger.v3.oas.annotations.media.Schema;
import lombok.Data;

import java.time.LocalDateTime;
import java.util.List;

/**
 * 访问审查活动视图。
 *
 * <p>{@code completionPercent} 由冗余计数直接算出（reviewed_items / total_items），
 * 列表页因此不需要为每一行再去 count 明细表。</p>
 */
@Data
@Schema(description = "访问审查活动")
public class AccessReviewVO {

    private Long id;
    private Long tenantId;
    private String code;
    private String name;

    @Schema(description = "ORG/ROLE/APP/TENANT")
    private String scopeType;

    private String scopeIds;

    @Schema(description = "范围对象的展示名，与 scopeIds 顺序一致")
    private List<String> scopeNames;

    @Schema(description = "ORG_LEADER/ROLE_OWNER/FIXED_USER/APP_OWNER")
    private String reviewerStrategy;

    private String reviewerIds;

    @Schema(description = "审查人展示名")
    private List<String> reviewerNames;

    private Integer durationDays;
    private boolean autoRevokeOnTimeout;

    @Schema(description = "DRAFT/IN_PROGRESS/COMPLETED/CANCELLED")
    private String status;

    private LocalDateTime startedAt;
    private LocalDateTime finishedAt;

    @Schema(description = "审查截止时刻 = started_at + duration_days；未开始时为 null")
    private LocalDateTime deadline;

    @Schema(description = "是否已超出审查窗口仍未收尾")
    private boolean overdue;

    private Integer totalItems;
    private Integer reviewedItems;
    private Integer revokedItems;

    @Schema(description = "完成度百分比，0-100，保留一位小数")
    private Double completionPercent;

    @Schema(description = "回收率百分比，0-100，保留一位小数；已决策为 0 时为 null")
    private Double revokePercent;

    @Schema(description = "当前登录人在本活动下待处置的明细数")
    private Long myPendingItems;

    private String createdBy;
    private LocalDateTime createdAt;
    private LocalDateTime updatedAt;

    public static AccessReviewVO from(GovAccessReviewEntity e) {
        if (e == null) {
            return null;
        }
        LocalDateTime now = LocalDateTime.now();
        int total = e.getTotalItems() == null ? 0 : e.getTotalItems();
        int reviewed = e.getReviewedItems() == null ? 0 : e.getReviewedItems();
        int revoked = e.getRevokedItems() == null ? 0 : e.getRevokedItems();
        AccessReviewVO vo = new AccessReviewVO();
        vo.setId(e.getId());
        vo.setTenantId(e.getTenantId());
        vo.setCode(e.getCode());
        vo.setName(e.getName());
        vo.setScopeType(e.getScopeType());
        vo.setScopeIds(e.getScopeIds());
        vo.setReviewerStrategy(e.getReviewerStrategy());
        vo.setReviewerIds(e.getReviewerIds());
        vo.setDurationDays(e.getDurationDays());
        vo.setAutoRevokeOnTimeout(e.getAutoRevokeOnTimeout() != null && e.getAutoRevokeOnTimeout() == 1);
        vo.setStatus(e.getStatus());
        vo.setStartedAt(e.getStartedAt());
        vo.setFinishedAt(e.getFinishedAt());
        int days = e.getDurationDays() == null ? 0 : e.getDurationDays();
        vo.setDeadline(e.getStartedAt() == null ? null : e.getStartedAt().plusDays(days));
        vo.setOverdue("IN_PROGRESS".equals(e.getStatus()) && vo.getDeadline() != null
                && !vo.getDeadline().isAfter(now));
        vo.setTotalItems(total);
        vo.setReviewedItems(reviewed);
        vo.setRevokedItems(revoked);
        vo.setCompletionPercent(total <= 0 ? 100.0d : round(reviewed * 100.0d / total));
        vo.setRevokePercent(reviewed <= 0 ? null : round(revoked * 100.0d / reviewed));
        vo.setCreatedBy(e.getCreatedBy());
        vo.setCreatedAt(e.getCreatedAt());
        vo.setUpdatedAt(e.getUpdatedAt());
        return vo;
    }

    private static double round(double value) {
        return Math.round(value * 10.0d) / 10.0d;
    }
}
