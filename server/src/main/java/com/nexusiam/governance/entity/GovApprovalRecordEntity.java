package com.nexusiam.governance.entity;

import com.baomidou.mybatisplus.annotation.IdType;
import com.baomidou.mybatisplus.annotation.TableId;
import com.baomidou.mybatisplus.annotation.TableName;
import lombok.AllArgsConstructor;
import lombok.Builder;
import lombok.Data;
import lombok.NoArgsConstructor;

import java.time.LocalDateTime;

/**
 * 审批记录：每个节点一条不可变决定，构成完整审计轨迹。
 *
 * <p>表只有 {@code acted_at} 一个时间列（无 created_at/updated_at/deleted），
 * 记录一旦写入只增不改，服务层不提供任何更新入口。</p>
 */
@Data
@Builder
@NoArgsConstructor
@AllArgsConstructor
@TableName("nxi_approval_record")
public class GovApprovalRecordEntity {

    @TableId(value = "id", type = IdType.AUTO)
    private Long id;

    private Long tenantId;

    private Long taskId;

    /** 节点序号，从 1 开始 */
    private Integer step;

    /** 系统动作（超时、自动通过）时为 null */
    private Long approverId;

    private String approverName;

    /** APPROVE/REJECT/TRANSFER/COMMENT/TIMEOUT/AUTO */
    private String action;

    private String comment;

    private LocalDateTime actedAt;
}
