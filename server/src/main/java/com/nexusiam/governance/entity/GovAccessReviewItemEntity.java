package com.nexusiam.governance.entity;

import com.baomidou.mybatisplus.annotation.FieldFill;
import com.baomidou.mybatisplus.annotation.IdType;
import com.baomidou.mybatisplus.annotation.TableField;
import com.baomidou.mybatisplus.annotation.TableId;
import com.baomidou.mybatisplus.annotation.TableName;
import lombok.AllArgsConstructor;
import lombok.Builder;
import lombok.Data;
import lombok.NoArgsConstructor;

import java.time.LocalDateTime;

/**
 * 访问审查明细：活动创建时对现有授权拍下的快照。
 *
 * <p>刻意冗余 {@code subject_name / grant_name}：审查是合规留痕，活动结束后即使角色或用户被删，
 * 报告仍要能还原"当时谁持有什么"。表无 {@code deleted} 列，明细不做逻辑删除。</p>
 */
@Data
@Builder
@NoArgsConstructor
@AllArgsConstructor
@TableName("nxi_access_review_item")
public class GovAccessReviewItemEntity {

    @TableId(value = "id", type = IdType.AUTO)
    private Long id;

    private Long tenantId;

    private Long reviewId;

    /** USER/GROUP/ORG/SERVICE_ACCOUNT/AGENT */
    private String subjectType;

    private Long subjectId;

    private String subjectName;

    /** ROLE/PERMISSION/APP */
    private String grantType;

    /** 对应 nxi_subject_role / nxi_app_grant 主键 */
    private Long grantId;

    private String grantName;

    private Long reviewerId;

    /** PENDING/KEEP/REVOKE/MODIFY */
    private String decision;

    private String comment;

    private LocalDateTime decidedAt;

    /** 1 表示回收/变更已经真正落到授权表 */
    private Integer applied;

    @TableField(fill = FieldFill.INSERT)
    private LocalDateTime createdAt;

    @TableField(fill = FieldFill.INSERT_UPDATE)
    private LocalDateTime updatedAt;
}
