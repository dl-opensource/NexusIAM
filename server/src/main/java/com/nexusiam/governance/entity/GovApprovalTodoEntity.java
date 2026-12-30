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
 * 审批待办：审批人视角的索引表，驱动"我的待办"列表与或签/会签判定。
 *
 * <p>唯一键 {@code (task_id, step, approver_id)} 决定了同一个人同一节点只会有一条待办，
 * 加签给已在节点中的人时应当跳过插入而不是报错。</p>
 */
@Data
@Builder
@NoArgsConstructor
@AllArgsConstructor
@TableName("nxi_approval_todo")
public class GovApprovalTodoEntity {

    @TableId(value = "id", type = IdType.AUTO)
    private Long id;

    private Long tenantId;

    private Long taskId;

    private Integer step;

    private Long approverId;

    /** ANY=或签（任一人通过即过），ALL=会签（全部通过才过） */
    private String approveMode;

    /** PENDING/DONE/EXPIRED */
    private String status;

    private LocalDateTime dueAt;

    @TableField(fill = FieldFill.INSERT)
    private LocalDateTime createdAt;

    private LocalDateTime actedAt;
}
