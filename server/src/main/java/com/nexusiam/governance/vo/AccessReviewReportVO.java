package com.nexusiam.governance.vo;

import io.swagger.v3.oas.annotations.media.Schema;
import lombok.Data;

import java.time.LocalDateTime;
import java.util.List;

/**
 * 访问审查报告。
 *
 * <p>报告是合规交付物，因此除了汇总数字还带三段分组明细（按结论 / 按审查人 / 按授权类型）
 * 与回收清单：审计方最常问的三个问题分别是「审完了吗」「谁没审」「收掉了什么」。</p>
 */
@Data
@Schema(description = "访问审查报告")
public class AccessReviewReportVO {

    private Long reviewId;
    private String code;
    private String name;
    private String scopeType;
    private List<String> scopeNames;
    private String reviewerStrategy;
    private String status;

    private LocalDateTime startedAt;
    private LocalDateTime finishedAt;
    private LocalDateTime deadline;
    private boolean overdue;

    private Integer durationDays;
    private boolean autoRevokeOnTimeout;

    private int totalItems;
    private int reviewedItems;
    private int pendingItems;
    private int keepItems;
    private int revokeItems;
    private int modifyItems;
    private int appliedItems;

    @Schema(description = "完成度百分比，0-100")
    private double completionPercent;

    @Schema(description = "回收率百分比（回收数 / 已决策数），无已决策明细时为 null")
    private Double revokePercent;

    @Schema(description = "按审查人分组的进度：谁审了多少、还剩多少、收掉了多少")
    private List<ReviewerProgress> reviewerProgress;

    @Schema(description = "按授权类型分组的处置情况")
    private List<GrantTypeStat> grantTypeStats;

    @Schema(description = "被回收/收窄的明细清单")
    private List<AccessReviewItemVO> revokedItemsDetail;

    @Schema(description = "仍未处置的明细清单，最多返回 200 条")
    private List<AccessReviewItemVO> pendingItemsDetail;

    @Schema(description = "报告生成时刻")
    private LocalDateTime generatedAt;

    @Data
    @Schema(description = "审查人进度")
    public static class ReviewerProgress {

        private Long reviewerId;
        private String reviewerName;
        private int total;
        private int decided;
        private int revoked;
        private int pending;

        @Schema(description = "该审查人的完成度百分比，0-100")
        private double completionPercent;
    }

    @Data
    @Schema(description = "按授权类型统计")
    public static class GrantTypeStat {

        @Schema(description = "ROLE/APP")
        private String grantType;

        private int total;
        private int revoked;
    }
}
