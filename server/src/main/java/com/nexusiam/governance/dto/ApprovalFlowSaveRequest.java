package com.nexusiam.governance.dto;

import io.swagger.v3.oas.annotations.media.Schema;
import jakarta.validation.Valid;
import jakarta.validation.constraints.Max;
import jakarta.validation.constraints.Min;
import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.NotEmpty;
import jakarta.validation.constraints.Pattern;
import jakarta.validation.constraints.Size;
import lombok.Data;

import java.io.Serializable;
import java.util.List;

/**
 * 审批流定义保存入参。steps / matchConditions / autoApproveRules 由服务层序列化成 JSON 落库。
 */
@Data
@Schema(description = "审批流定义")
public class ApprovalFlowSaveRequest implements Serializable {

    @NotBlank(message = "审批流编码不能为空")
    @Size(max = 64, message = "审批流编码长度不能超过 64")
    @Schema(description = "租户内唯一编码", requiredMode = Schema.RequiredMode.REQUIRED)
    private String code;

    @NotBlank(message = "审批流名称不能为空")
    @Size(max = 128, message = "审批流名称长度不能超过 128")
    @Schema(description = "审批流名称", requiredMode = Schema.RequiredMode.REQUIRED)
    private String name;

    @Pattern(regexp = "TEMP_PERMISSION|ACCESS_REVIEW|ROLE_CHANGE", message = "业务类型非法")
    @Schema(description = "TEMP_PERMISSION/ACCESS_REVIEW/ROLE_CHANGE", defaultValue = "TEMP_PERMISSION")
    private String businessType = "TEMP_PERMISSION";

    @Valid
    @Schema(description = "命中条件，为空表示该业务类型的兜底流程")
    private ApprovalMatchConditions matchConditions;

    @Valid
    @NotEmpty(message = "至少配置一个审批节点")
    @Schema(description = "有序审批节点，step 必须从 1 开始连续", requiredMode = Schema.RequiredMode.REQUIRED)
    private List<ApprovalStep> steps;

    @Valid
    @Schema(description = "低风险自动通过规则，命中任意一条则整单自动通过")
    private List<AutoApproveRule> autoApproveRules;

    @Min(value = 1, message = "超时分钟数至少 1")
    @Max(value = 525600, message = "超时分钟数最长一年")
    @Schema(description = "单节点默认超时分钟数", defaultValue = "1440")
    private Integer timeoutMinutes = 1440;

    @Pattern(regexp = "REJECT|ESCALATE|AUTO_APPROVE", message = "超时动作非法")
    @Schema(description = "REJECT=超时驳回；ESCALATE=超时升级到下一节点（末节点则驳回）；"
            + "AUTO_APPROVE=超时自动通过", defaultValue = "REJECT")
    private String timeoutAction = "REJECT";

    @Size(max = 128, message = "通知渠道长度不能超过 128")
    @Schema(description = "逗号分隔的通知渠道", defaultValue = "INBOX,EMAIL")
    private String notifyChannels = "INBOX,EMAIL";

    @Min(value = 1, message = "优先级至少 1")
    @Schema(description = "数字越小优先级越高", defaultValue = "100")
    private Integer priority = 100;

    @Pattern(regexp = "ACTIVE|DISABLED", message = "状态仅支持 ACTIVE/DISABLED")
    @Schema(description = "ACTIVE/DISABLED", defaultValue = "ACTIVE")
    private String status = "ACTIVE";
}
