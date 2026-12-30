package com.nexusiam.policy.dto;

import com.nexusiam.policy.dsl.DslError;
import io.swagger.v3.oas.annotations.media.Schema;
import lombok.Data;

import java.io.Serializable;
import java.util.ArrayList;
import java.util.List;

@Data
@Schema(description = "策略语法校验结果")
public class PolicyValidateResult implements Serializable {

    @Schema(description = "是否通过校验")
    private boolean valid;

    @Schema(description = "错误列表，含行列号")
    private List<ErrorItem> errors = new ArrayList<>();

    @Schema(description = "警告列表")
    private List<ErrorItem> warnings = new ArrayList<>();

    @Schema(description = "规范化后的 DSL 文本，可直接回填编辑器")
    private String normalizedDsl;

    @Schema(description = "等价的结构化策略，可直接回填可视化编辑器")
    private PolicyDefinitionJson structured;

    @Schema(description = "解析出的 when 条件数量")
    private int conditionCount;

    public static PolicyValidateResult success(String normalizedDsl, PolicyDefinitionJson structured, int conditionCount) {
        PolicyValidateResult result = new PolicyValidateResult();
        result.setValid(true);
        result.setNormalizedDsl(normalizedDsl);
        result.setStructured(structured);
        result.setConditionCount(conditionCount);
        return result;
    }

    public static PolicyValidateResult failure(List<DslError> errors) {
        PolicyValidateResult result = new PolicyValidateResult();
        result.setValid(false);
        for (DslError error : errors) {
            ErrorItem item = new ErrorItem();
            item.setLine(error.line());
            item.setColumn(error.column());
            item.setMessage(error.message());
            item.setSeverity(error.severity());
            if (DslError.SEVERITY_WARNING.equals(error.severity())) {
                result.getWarnings().add(item);
            } else {
                result.getErrors().add(item);
            }
        }
        result.setValid(result.getErrors().isEmpty());
        return result;
    }

    @Data
    @Schema(description = "带行列号的校验错误项")
    public static class ErrorItem implements Serializable {
        @Schema(description = "行号，从 1 开始")
        private int line;
        @Schema(description = "列号，从 1 开始")
        private int column;
        @Schema(description = "错误描述")
        private String message;
        @Schema(description = "级别", allowableValues = {"ERROR", "WARNING"})
        private String severity;
    }
}
