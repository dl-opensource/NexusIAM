package com.nexusiam.auth.dto;

import io.swagger.v3.oas.annotations.media.Schema;
import lombok.Builder;
import lombok.Data;

import java.util.List;

@Data
@Builder
@Schema(description = "注册表单里的一个字段定义，前端据此动态渲染")
public class RegisterFieldVO {

    @Schema(description = "字段名，对应 RegisterRequest 的一级字段或 extras 的键",
            requiredMode = Schema.RequiredMode.REQUIRED)
    private String name;

    @Schema(description = "展示用标签")
    private String label;

    @Schema(description = "text / email / mobile / password / select / date",
            requiredMode = Schema.RequiredMode.REQUIRED)
    private String type;

    @Schema(description = "是否必填")
    private boolean required;

    @Schema(description = "占位提示")
    private String placeholder;

    @Schema(description = "select 类型的候选项")
    private List<Option> options;

    @Data
    @Builder
    @Schema(description = "下拉候选项")
    public static class Option {

        @Schema(description = "展示文案")
        private String label;

        @Schema(description = "提交值")
        private String value;
    }
}
