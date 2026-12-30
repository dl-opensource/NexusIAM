package com.nexusiam.governance.vo;

import io.swagger.v3.oas.annotations.media.Schema;
import lombok.AllArgsConstructor;
import lombok.Data;
import lombok.NoArgsConstructor;

import java.io.Serializable;
import java.util.List;

/**
 * 审批实例发起时某个节点的审批人快照，序列化后落在 {@code nxi_approval_task.approver_snapshot}。
 *
 * <p>为什么要快照：审批人的解析结果依赖组织负责人、角色成员、委派关系这些会随时间变化的事实。
 * 事后复盘「这单当时该谁审」必须看发起时刻的值，而不是重新解析一遍现在的组织架构。</p>
 */
@Data
@NoArgsConstructor
@AllArgsConstructor
@Schema(description = "审批节点快照")
public class ApprovalNodeSnapshot implements Serializable {

    @Schema(description = "节点序号，从 1 开始")
    private Integer step;

    @Schema(description = "节点名称")
    private String name;

    @Schema(description = "ANY=或签，ALL=会签")
    private String approveMode;

    @Schema(description = "节点解析出的审批人 ID；为空表示该节点被跳过")
    private List<Long> approverIds;

    @Schema(description = "审批人展示名，与 approverIds 一一对应")
    private List<String> approverNames;

    @Schema(description = "本节点的截止时刻")
    private String dueAt;

    @Schema(description = "本节点实际处置结果：PENDING/APPROVED/REJECTED/SKIPPED/TIMEOUT/AUTO_APPROVED")
    private String outcome;
}
