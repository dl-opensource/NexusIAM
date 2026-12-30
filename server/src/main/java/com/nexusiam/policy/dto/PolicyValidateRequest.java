package com.nexusiam.policy.dto;

import io.swagger.v3.oas.annotations.media.Schema;
import jakarta.validation.constraints.NotBlank;
import lombok.Data;

import java.io.Serializable;

@Data
@Schema(description = "策略语法校验入参")
public class PolicyValidateRequest implements Serializable {

    @Schema(description = "待校验内容：definitionType=DSL 时为策略正文，为 JSON 时可以是结构化 JSON 字符串",
            requiredMode = Schema.RequiredMode.REQUIRED)
    @NotBlank(message = "待校验的策略内容不能为空")
    private String definition;

    @Schema(description = "定义类型", allowableValues = {"DSL", "JSON"}, defaultValue = "DSL")
    private String definitionType = "DSL";

    @Schema(description = "仅校验单个条件表达式（用于可视化编辑器的单条件即时校验）", defaultValue = "false")
    private boolean expressionOnly = false;
}
