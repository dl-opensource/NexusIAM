package com.nexusiam.policy.dto;

import io.swagger.v3.oas.annotations.media.Schema;
import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.Pattern;
import jakarta.validation.constraints.Size;
import lombok.Data;

import java.io.Serializable;
import java.util.List;

@Data
@Schema(description = "策略创建/更新入参")
public class PolicyUpsertRequest implements Serializable {

    @Schema(description = "策略编码，租户内唯一", example = "POLICY_PROD_DB_DENY", requiredMode = Schema.RequiredMode.REQUIRED)
    @NotBlank(message = "策略编码不能为空")
    @Size(max = 64, message = "策略编码长度不能超过 64")
    private String code;

    @Schema(description = "策略名称", example = "生产数据库访问", requiredMode = Schema.RequiredMode.REQUIRED)
    @NotBlank(message = "策略名称不能为空")
    @Size(max = 128, message = "策略名称长度不能超过 128")
    private String name;

    @Schema(description = "策略说明")
    @Size(max = 512, message = "说明长度不能超过 512")
    private String description;

    @Schema(description = "授权模型", allowableValues = {"ACL", "RBAC", "ABAC", "PBAC"}, example = "PBAC")
    @Pattern(regexp = "ACL|RBAC|ABAC|PBAC", message = "model 仅支持 ACL/RBAC/ABAC/PBAC")
    private String model = "PBAC";

    @Schema(description = "定义类型；JSON 时以 definitionJson 为准", allowableValues = {"DSL", "JSON"})
    @Pattern(regexp = "DSL|JSON", message = "definitionType 仅支持 DSL/JSON")
    private String definitionType = "DSL";

    @Schema(description = "DSL 策略正文")
    private String definition;

    @Schema(description = "结构化策略定义（可视化编辑器产出）")
    private PolicyDefinitionJson definitionJson;

    @Schema(description = "适用资源前缀，逗号分隔，支持通配符；留空则从策略正文提取")
    @Size(max = 255)
    private String resourceScope;

    @Schema(description = "适用动作，逗号分隔；留空则从策略正文提取")
    @Size(max = 255)
    private String actionScope;

    @Schema(description = "优先级，数字越小越先求值；留空则从策略正文提取", example = "10")
    private Integer priority;

    @Schema(description = "命中效果；留空则从策略正文提取", allowableValues = {"ALLOW", "DENY", "STEP_UP"})
    private String effectOnMatch;

    @Schema(description = "STEP_UP 时要求的认证因子", example = "[\"MFA\",\"PASSKEY\"]")
    private List<String> stepUpFactors;

    @Schema(description = "是否启用", defaultValue = "true")
    private Boolean enabled = true;

    @Schema(description = "影子模式：只记录不生效", defaultValue = "false")
    private Boolean dryRun = false;

    @Schema(description = "本次变更说明，写入版本快照的 change_summary")
    @Size(max = 512)
    private String changeSummary;

    @Schema(description = "变更前后是否自动做一次语法校验，默认开启", defaultValue = "true")
    private Boolean validate = true;
}
