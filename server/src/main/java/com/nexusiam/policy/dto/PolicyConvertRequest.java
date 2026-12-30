package com.nexusiam.policy.dto;

import io.swagger.v3.oas.annotations.media.Schema;
import jakarta.validation.constraints.NotBlank;
import lombok.Data;

import java.io.Serializable;

@Data
@Schema(description = "DSL ⇄ 结构化 JSON 转换入参")
public class PolicyConvertRequest implements Serializable {

    @Schema(description = "待转换内容", requiredMode = Schema.RequiredMode.REQUIRED)
    @NotBlank(message = "definition 不能为空")
    private String definition;

    @Schema(description = "输入内容的类型", allowableValues = {"DSL", "JSON"},
            requiredMode = Schema.RequiredMode.REQUIRED)
    @NotBlank(message = "definitionType 不能为空")
    private String definitionType;
}
