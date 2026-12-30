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
 * 审批实例。表无 {@code deleted} 列，审批轨迹必须长期留存，因此不做逻辑删除。
 */
@Data
@Builder
@NoArgsConstructor
@AllArgsConstructor
@TableName("nxi_approval_task")
public class GovApprovalTaskEntity {

    @TableId(value = "id", type = IdType.AUTO)
    private Long id;

    private Long tenantId;

    /** 命中的审批流定义，直通场景为 null */
    private Long flowId;

    /** TEMP_PERMISSION/ACCESS_REVIEW/ROLE_CHANGE */
    private String businessType;

    /** 业务主键，如 nxi_temp_permission.id */
    private Long businessId;

    /** 业务单号，如工单号，便于人工检索 */
    private String businessNo;

    private Long applicantId;

    /** 当前节点序号，从 1 开始 */
    private Integer currentStep;

    private Integer totalSteps;

    /** 各节点审批人快照 JSON，加签/转办后与实际待办可能不同，保留发起时的事实 */
    private String approverSnapshot;

    /** PENDING/APPROVED/REJECTED/TIMEOUT/CANCELLED */
    private String status;

    /** 当前节点的超时时刻 */
    private LocalDateTime dueAt;

    private LocalDateTime finishedAt;

    @TableField(fill = FieldFill.INSERT)
    private LocalDateTime createdAt;

    @TableField(fill = FieldFill.INSERT_UPDATE)
    private LocalDateTime updatedAt;
}
