package com.nexusiam.governance.vo;

import com.nexusiam.governance.entity.GovAccessReviewItemEntity;
import io.swagger.v3.oas.annotations.media.Schema;
import lombok.Data;

import java.time.LocalDateTime;

/**
 * 审查明细视图。{@code subjectName} / {@code grantName} 是快照时刻的展示名，
 * 即使对象后来被删除，报告仍能还原当时的事实。
 */
@Data
@Schema(description = "审查明细")
public class AccessReviewItemVO {

    private Long id;
    private Long tenantId;
    private Long reviewId;

    @Schema(description = "USER/GROUP/ORG/SERVICE_ACCOUNT/AGENT")
    private String subjectType;

    private Long subjectId;
    private String subjectName;

    @Schema(description = "ROLE=角色绑定（nxi_subject_role），APP=应用授权（nxi_app_grant）")
    private String grantType;

    @Schema(description = "对应授权行的主键")
    private Long grantId;

    private String grantName;

    @Schema(description = "角色绑定的组织生效范围，为空表示全租户")
    private Long orgId;

    @Schema(description = "应用授权映射的应用内角色")
    private String appRole;

    @Schema(description = "授权行当前的到期时间；快照时点的事实")
    private LocalDateTime grantExpireAt;

    @Schema(description = "授权行此刻是否仍然存在且生效，回收前用它判断是否已被别的流程处理掉")
    private Boolean grantStillActive;

    private Long reviewerId;
    private String reviewerName;

    @Schema(description = "PENDING/KEEP/REVOKE/MODIFY")
    private String decision;

    @Schema(description = "处置结论中文标签")
    private String decisionLabel;

    private String comment;
    private LocalDateTime decidedAt;
    private boolean applied;
    private LocalDateTime createdAt;
    private LocalDateTime updatedAt;

    public static AccessReviewItemVO from(GovAccessReviewItemEntity e) {
        if (e == null) {
            return null;
        }
        AccessReviewItemVO vo = new AccessReviewItemVO();
        vo.setId(e.getId());
        vo.setTenantId(e.getTenantId());
        vo.setReviewId(e.getReviewId());
        vo.setSubjectType(e.getSubjectType());
        vo.setSubjectId(e.getSubjectId());
        vo.setSubjectName(e.getSubjectName());
        vo.setGrantType(e.getGrantType());
        vo.setGrantId(e.getGrantId());
        vo.setGrantName(e.getGrantName());
        vo.setReviewerId(e.getReviewerId());
        vo.setDecision(e.getDecision());
        vo.setDecisionLabel(labelOf(e.getDecision()));
        vo.setComment(e.getComment());
        vo.setDecidedAt(e.getDecidedAt());
        vo.setApplied(e.getApplied() != null && e.getApplied() == 1);
        vo.setCreatedAt(e.getCreatedAt());
        vo.setUpdatedAt(e.getUpdatedAt());
        return vo;
    }

    private static String labelOf(String decision) {
        if (decision == null) {
            return null;
        }
        return switch (decision) {
            case "PENDING" -> "待处置";
            case "KEEP" -> "保留";
            case "REVOKE" -> "回收";
            case "MODIFY" -> "收窄保留";
            default -> decision;
        };
    }
}
