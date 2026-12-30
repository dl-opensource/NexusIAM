package com.nexusiam.sdk.model;

import java.util.List;

/**
 * 创建或更新用户组。
 *
 * <p>{@code type=STATIC} 时成员由人工维护；{@code type=DYNAMIC} 时成员由
 * {@code ruleJson} 自动收敛，更新规则会立即触发一次重算。</p>
 */
public class UserGroupSaveRequest {

    private String code;
    private String name;
    private String description;
    /** STATIC 或 DYNAMIC。 */
    private String type;
    private String ruleExpression;
    private GroupRuleNode ruleJson;
    private Integer refreshIntervalMinutes;
    private String status;

    public String getCode() {
        return code;
    }

    public UserGroupSaveRequest setCode(String code) {
        this.code = code;
        return this;
    }

    public String getName() {
        return name;
    }

    public UserGroupSaveRequest setName(String name) {
        this.name = name;
        return this;
    }

    public String getDescription() {
        return description;
    }

    public UserGroupSaveRequest setDescription(String description) {
        this.description = description;
        return this;
    }

    public String getType() {
        return type;
    }

    public UserGroupSaveRequest setType(String type) {
        this.type = type;
        return this;
    }

    public String getRuleExpression() {
        return ruleExpression;
    }

    public UserGroupSaveRequest setRuleExpression(String ruleExpression) {
        this.ruleExpression = ruleExpression;
        return this;
    }

    public GroupRuleNode getRuleJson() {
        return ruleJson;
    }

    public UserGroupSaveRequest setRuleJson(GroupRuleNode ruleJson) {
        this.ruleJson = ruleJson;
        return this;
    }

    public Integer getRefreshIntervalMinutes() {
        return refreshIntervalMinutes;
    }

    public UserGroupSaveRequest setRefreshIntervalMinutes(Integer refreshIntervalMinutes) {
        this.refreshIntervalMinutes = refreshIntervalMinutes;
        return this;
    }

    public String getStatus() {
        return status;
    }

    public UserGroupSaveRequest setStatus(String status) {
        this.status = status;
        return this;
    }

    /**
     * 动态组的规则树节点。
     *
     * <p>同一个类既表示分组节点（{@code logic} + {@code nodes}）又表示条件节点
     * （{@code field} + {@code operator} + {@code value}），这是服务端模型自身的结构，
     * SDK 不做拆分。</p>
     */
    public static class GroupRuleNode {

        private String logic;
        private List<GroupRuleNode> nodes;
        private String field;
        private String operator;
        private Object value;

        public String getLogic() {
            return logic;
        }

        public GroupRuleNode setLogic(String logic) {
            this.logic = logic;
            return this;
        }

        public List<GroupRuleNode> getNodes() {
            return nodes;
        }

        public GroupRuleNode setNodes(List<GroupRuleNode> nodes) {
            this.nodes = nodes;
            return this;
        }

        public String getField() {
            return field;
        }

        public GroupRuleNode setField(String field) {
            this.field = field;
            return this;
        }

        public String getOperator() {
            return operator;
        }

        public GroupRuleNode setOperator(String operator) {
            this.operator = operator;
            return this;
        }

        public Object getValue() {
            return value;
        }

        public GroupRuleNode setValue(Object value) {
            this.value = value;
            return this;
        }
    }
}
