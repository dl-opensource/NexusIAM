package com.nexusiam.governance.entity;

import com.baomidou.mybatisplus.annotation.FieldFill;
import com.baomidou.mybatisplus.annotation.IdType;
import com.baomidou.mybatisplus.annotation.TableField;
import com.baomidou.mybatisplus.annotation.TableId;
import com.baomidou.mybatisplus.annotation.TableLogic;
import com.baomidou.mybatisplus.annotation.TableName;
import lombok.AllArgsConstructor;
import lombok.Builder;
import lombok.Data;
import lombok.NoArgsConstructor;

import java.time.LocalDateTime;

/**
 * 访问审查（权限复审）活动。
 *
 * <p>{@code total_items / reviewed_items / revoked_items} 是冗余计数，用于列表页直接展示完成度，
 * 每次明细决策后由服务层重算，避免前端为算百分比把全部明细拉回去。</p>
 *
 * <p>DDL 里的 {@code schedule_cron} 列刻意不映射：定期审查的节奏由角色的「审查间隔（天）」表达
 * （见 {@code RoleReviewScheduler}），单场活动没有自己的 cron，映射它等于对外承诺一个不起作用的旋钮。</p>
 */
@Data
@Builder
@NoArgsConstructor
@AllArgsConstructor
@TableName("nxi_access_review")
public class GovAccessReviewEntity {

    @TableId(value = "id", type = IdType.AUTO)
    private Long id;

    private Long tenantId;

    private String code;
    private String name;

    /** ORG/ROLE/APP/TENANT */
    private String scopeType;

    /** 逗号分隔的范围 ID；TENANT 时可为空 */
    private String scopeIds;

    /** ORG_LEADER/ROLE_OWNER/FIXED_USER/APP_OWNER */
    private String reviewerStrategy;

    /** 逗号分隔的固定审查人，reviewer_strategy=FIXED_USER 时必填 */
    private String reviewerIds;

    /** 审查窗口（天），决定到期时刻 */
    private Integer durationDays;

    /** 1 表示窗口结束仍未决策的明细按"回收"处理 */
    private Integer autoRevokeOnTimeout;

    /** DRAFT/IN_PROGRESS/COMPLETED/CANCELLED */
    private String status;

    private LocalDateTime startedAt;

    private LocalDateTime finishedAt;

    private Integer totalItems;

    private Integer reviewedItems;

    private Integer revokedItems;

    @TableField(fill = FieldFill.INSERT)
    private LocalDateTime createdAt;

    @TableField(fill = FieldFill.INSERT_UPDATE)
    private LocalDateTime updatedAt;

    @TableField(fill = FieldFill.INSERT)
    private String createdBy;

    @TableLogic
    private Integer deleted;
}
