package com.nexusiam.governance.dto;

import io.swagger.v3.oas.annotations.media.Schema;
import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.Pattern;
import lombok.Data;

import java.io.Serializable;
import java.util.List;

/**
 * 审批流的一个节点，序列化后落在 {@code nxi_approval_flow.steps} 的 JSON 数组里。
 *
 * <p>审批人解析规则按 {@code approverType} 分派，解析不到人时该节点自动跳过，
 * 全部节点都解析不到人则整单按"无人可审"直通，避免工单永久挂死。</p>
 */
@Data
@Schema(description = "审批节点定义")
public class ApprovalStep implements Serializable {

    @Schema(description = "节点序号，从 1 开始且必须连续", requiredMode = Schema.RequiredMode.REQUIRED)
    private Integer step;

    @Schema(description = "节点名称，如「直属主管审批」")
    private String name;

    @NotBlank(message = "审批人类型不能为空")
    @Pattern(regexp = "USER|ROLE|ORG_LEADER|DELEGATE", message = "审批人类型仅支持 USER/ROLE/ORG_LEADER/DELEGATE")
    @Schema(description = "USER=指定人；ROLE=角色的全部生效成员；ORG_LEADER=组织负责人；"
            + "DELEGATE=把 approverIds 中的名义审批人替换为其在 nxi_delegation 中生效的受托人",
            requiredMode = Schema.RequiredMode.REQUIRED)
    private String approverType;

    @Schema(description = "approverType=USER 时的审批人；=DELEGATE 时为名义审批人（无生效委派则保留本人）")
    private List<Long> approverIds;

    @Schema(description = "approverType=ROLE 时的角色 ID")
    private Long roleId;

    @Schema(description = "approverType=ROLE 时的角色编码，跨环境导入时优先用编码")
    private String roleCode;

    @Schema(description = "approverType=ORG_LEADER 时指定的组织；为空则沿申请人组织链向上找第一个负责人")
    private Long orgId;

    @Pattern(regexp = "ANY|ALL", message = "approveMode 仅支持 ANY/ALL")
    @Schema(description = "ANY=或签（任一人通过即过节点），ALL=会签（全部通过才过节点）", defaultValue = "ANY")
    private String approveMode = "ANY";

    @Schema(description = "本节点超时分钟数，为空则回落到审批流的 timeout_minutes")
    private Integer timeoutMinutes;

    @Pattern(regexp = "REJECT|ESCALATE|AUTO_APPROVE", message = "timeoutAction 仅支持 REJECT/ESCALATE/AUTO_APPROVE")
    @Schema(description = "本节点超时动作，为空则回落到审批流的 timeout_action")
    private String timeoutAction;
}
