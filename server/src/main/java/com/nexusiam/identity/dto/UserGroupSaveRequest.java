package com.nexusiam.identity.dto;

import io.swagger.v3.oas.annotations.media.Schema;
import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.Pattern;
import jakarta.validation.constraints.Size;
import lombok.Data;

@Data
@Schema(description = "用户组保存请求")
public class UserGroupSaveRequest {

    @NotBlank(message = "组编码不能为空")
    @Pattern(regexp = "^[A-Za-z0-9_-]{1,64}$", message = "组编码只允许字母、数字、下划线与中划线")
    private String code;

    @NotBlank(message = "组名称不能为空")
    @Size(max = 128)
    private String name;

    @Size(max = 512)
    private String description;

    @Schema(description = "STATIC/DYNAMIC")
    @Pattern(regexp = "STATIC|DYNAMIC", message = "组类型非法")
    private String type;

    @Schema(description = "动态组规则表达式，如 status == \"ACTIVE\" && department contains \"研发\"")
    private String ruleExpression;

    @Schema(description = "动态组结构化规则，与 ruleExpression 二选一")
    private GroupRuleNode ruleJson;

    @Schema(description = "动态组刷新间隔（分钟）")
    private Integer refreshIntervalMinutes;

    @Schema(description = "ACTIVE/DISABLED")
    private String status;

    @Data
    @Schema(description = "结构化规则节点，支持 AND/OR 嵌套")
    public static class GroupRuleNode {

        @Schema(description = "AND/OR，与 conditions 搭配使用")
        private String logic;

        @Schema(description = "子规则节点")
        private java.util.List<GroupRuleNode> nodes;

        @Schema(description = "叶子条件：字段名，如 status、department、attributes.city")
        private String field;

        @Schema(description = "叶子条件运算符：EQ/NE/GT/GE/LT/LE/IN/NOT_IN/CONTAINS/STARTS_WITH/ENDS_WITH/MATCHES/EXISTS")
        private String operator;

        @Schema(description = "叶子条件比较值，可为标量或数组")
        private Object value;
    }
}
