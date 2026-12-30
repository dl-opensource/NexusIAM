package com.nexusiam.policy.dto;

import com.fasterxml.jackson.annotation.JsonInclude;
import io.swagger.v3.oas.annotations.media.Schema;
import lombok.Data;

import java.io.Serializable;
import java.util.List;

/**
 * 条件节点。既表达分组（logic + conditions），也表达叶子判断（left/op/right）。
 *
 * <p>判别方式：{@code conditions != null} 即为分组节点，否则为叶子节点。</p>
 */
@Data
@JsonInclude(JsonInclude.Include.NON_NULL)
@Schema(description = "条件节点：分组节点(logic+conditions) 或 叶子节点(left/op/right)")
public class ConditionNode implements Serializable {

    @Schema(description = "分组逻辑，仅分组节点使用", allowableValues = {"AND", "OR"}, example = "AND")
    private String logic;

    @Schema(description = "对本节点整体取反，等价于 DSL 的 not (...)")
    private Boolean negate;

    @Schema(description = "子条件列表，仅分组节点使用")
    private List<ConditionNode> conditions;

    @Schema(description = "前端展示用的中文说明，不参与求值", example = "主体需具备 DBA 角色")
    private String label;

    @Schema(description = "左值：变量路径或表达式片段", example = "subject.roles")
    private String left;

    @Schema(description = "运算符", example = "CONTAINS")
    private ConditionOp op;

    @Schema(description = "右值标量。IN_CIDR 时为网段字符串，如 10.0.0.0/8", example = "dba")
    private Object right;

    @Schema(description = "右值数组，用于 in / containsAny / containsAll / matches 多值场景")
    private List<Object> rightList;

    @Schema(description = "BETWEEN 的上界（下界放在 right）", example = "21")
    private Object rightHigh;

    @Schema(description = "右值类型提示，供编辑器渲染对应控件",
            allowableValues = {"STRING", "NUMBER", "BOOLEAN", "DATETIME", "AUTO"})
    private String valueType;

    public boolean isGroup() {
        return conditions != null;
    }

    public boolean negated() {
        return Boolean.TRUE.equals(negate);
    }

    public String logicOrDefault() {
        return "OR".equalsIgnoreCase(logic) ? "OR" : "AND";
    }
}
