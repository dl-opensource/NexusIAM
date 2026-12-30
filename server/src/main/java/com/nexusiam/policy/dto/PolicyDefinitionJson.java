package com.nexusiam.policy.dto;

import com.fasterxml.jackson.annotation.JsonInclude;
import io.swagger.v3.oas.annotations.media.Schema;
import lombok.Data;

import java.io.Serializable;
import java.util.ArrayList;
import java.util.List;

/**
 * 可视化编辑器产出的结构化策略（nxi_policy.definition_json）。
 *
 * <p>与 DSL 文本严格双向等价：{@code PolicyJsonConverter} 负责
 * JSON → PolicyDocument → DSL 文本，以及 DSL 文本 → PolicyDocument → JSON。</p>
 */
@Data
@JsonInclude(JsonInclude.Include.NON_NULL)
@Schema(description = "结构化策略定义（可视化编辑器产出，与 DSL 双向等价）")
public class PolicyDefinitionJson implements Serializable {

    @Schema(description = "结构版本", example = "1.0")
    private String schemaVersion = "1.0";

    @Schema(description = "策略名称", example = "生产数据库访问")
    private String name;

    @Schema(description = "策略说明")
    private String description;

    @Schema(description = "授权模型", allowableValues = {"ACL", "RBAC", "ABAC", "PBAC"}, example = "PBAC")
    private String model = "PBAC";

    @Schema(description = "命中后的效果", allowableValues = {"ALLOW", "DENY", "STEP_UP"}, example = "DENY")
    private String effect = PolicyEffects.ALLOW;

    @Schema(description = "优先级，数字越小越先求值", example = "10")
    private Integer priority = 100;

    @Schema(description = "是否启用")
    private Boolean enabled;

    @Schema(description = "影子模式：只记录不生效")
    private Boolean dryRun;

    @Schema(description = "适用范围（资源/动作/主体类型/资源类型的通配粗筛）")
    private PolicyTarget target;

    @Schema(description = "STEP_UP 时要求补充的认证因子", example = "[\"MFA\",\"PASSKEY\"]")
    private List<String> stepUpFactors = new ArrayList<>();

    @Schema(description = "命中后附加的义务标识，如 REQUIRE_MFA")
    private String obligation;

    @Schema(description = "风险自适应阈值：riskScore 超过该值触发降级", example = "70")
    private Integer riskThreshold;

    @Schema(description = "超过 riskThreshold 时的降级动作", allowableValues = {"DENY", "STEP_UP"})
    private String riskAction;

    @Schema(description = "根条件节点。分组节点用 logic + conditions，叶子节点用 left/op/right")
    private ConditionNode condition;

    public static final class PolicyEffects {
        public static final String ALLOW = "ALLOW";
        public static final String DENY = "DENY";
        public static final String STEP_UP = "STEP_UP";

        private PolicyEffects() {
        }
    }
}
