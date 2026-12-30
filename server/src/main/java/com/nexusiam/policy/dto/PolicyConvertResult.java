package com.nexusiam.policy.dto;

import io.swagger.v3.oas.annotations.media.Schema;
import lombok.Data;

import java.io.Serializable;
import java.util.ArrayList;
import java.util.List;

@Data
@Schema(description = "DSL 与结构化 JSON 的互转结果")
public class PolicyConvertResult implements Serializable {

    @Schema(description = "转换是否成功")
    private boolean success;

    @Schema(description = "等价的 DSL 文本")
    private String dsl;

    @Schema(description = "等价的结构化策略")
    private PolicyDefinitionJson json;

    @Schema(description = "转换过程中的错误，含行列号")
    private List<PolicyValidateResult.ErrorItem> errors = new ArrayList<>();

    @Schema(description = "转换方向", allowableValues = {"DSL_TO_JSON", "JSON_TO_DSL"})
    private String direction;
}
