package com.nexusiam.policy.dto;

import java.util.ArrayList;
import java.util.Arrays;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/**
 * 结构化策略的 JSON Schema（draft-07），由 {@code GET /api/v1/policies/json-schema} 暴露，
 * 前端可视化编辑器据此生成表单、校验与下拉候选。
 */
public final class PolicyJsonSchema {

    private PolicyJsonSchema() {
    }

    public static Map<String, Object> document() {
        Map<String, Object> schema = new LinkedHashMap<>();
        schema.put("$schema", "http://json-schema.org/draft-07/schema#");
        schema.put("$id", "https://nexusiam.com/schemas/policy-definition.json");
        schema.put("title", "NexusIAM Policy Definition");
        schema.put("description", "可视化编辑器产出的结构化策略，与 Policy DSL 文本双向等价");
        schema.put("type", "object");
        schema.put("additionalProperties", false);
        schema.put("required", List.of("effect"));

        Map<String, Object> properties = new LinkedHashMap<>();
        properties.put("schemaVersion", string("结构版本", "1.0"));
        properties.put("name", string("策略名称", "生产数据库访问"));
        properties.put("description", string("策略说明", null));
        properties.put("model", enumerated("授权模型", List.of("ACL", "RBAC", "ABAC", "PBAC"), "PBAC"));
        properties.put("effect", enumerated("命中后的效果", List.of("ALLOW", "DENY", "STEP_UP"), "DENY"));
        properties.put("priority", number("优先级，数字越小越先求值", 100));
        properties.put("enabled", bool("是否启用", true));
        properties.put("dryRun", bool("影子模式：只记录不生效", false));
        properties.put("stepUpFactors", stringArray("STEP_UP 时要求补充的认证因子",
                List.of("MFA", "TOTP", "SMS", "EMAIL", "PASSKEY", "FACE", "FIDO2")));
        properties.put("obligation", string("附加义务标识", "REQUIRE_MFA"));
        properties.put("riskThreshold", number("风险自适应阈值，riskScore 超过该值触发降级", 70));
        properties.put("riskAction", enumerated("超过 riskThreshold 时的降级动作",
                List.of("DENY", "STEP_UP"), "STEP_UP"));
        properties.put("target", targetSchema());
        properties.put("condition", conditionSchema());
        schema.put("properties", properties);

        Map<String, Object> definitions = new LinkedHashMap<>();
        definitions.put("conditionNode", conditionSchema());
        schema.put("definitions", definitions);
        return schema;
    }

    private static Map<String, Object> targetSchema() {
        Map<String, Object> target = new LinkedHashMap<>();
        target.put("type", "object");
        target.put("description", "适用范围，在 DSL 求值前做通配符粗筛");
        target.put("additionalProperties", false);
        Map<String, Object> props = new LinkedHashMap<>();
        props.put("resources", stringArray("资源匹配模式，支持 * 与 ?", List.of("db:prod:*", "app:*")));
        props.put("actions", stringArray("动作匹配模式", List.of("read", "write", "delete", "approve", "*")));
        props.put("subjectTypes", stringArray("主体类型限定",
                List.of("USER", "SERVICE_ACCOUNT", "AGENT", "GROUP")));
        props.put("resourceTypes", stringArray("资源类型限定",
                List.of("DATABASE", "APP", "API", "FILE", "GENERIC")));
        target.put("properties", props);
        return target;
    }

    private static Map<String, Object> conditionSchema() {
        Map<String, Object> node = new LinkedHashMap<>();
        node.put("type", "object");
        node.put("description", "条件节点。含 conditions 字段时为分组节点，否则为叶子节点");
        node.put("additionalProperties", false);

        Map<String, Object> props = new LinkedHashMap<>();
        props.put("logic", enumerated("分组逻辑", List.of("AND", "OR"), "AND"));
        props.put("negate", bool("对本节点整体取反，等价于 DSL 的 not (...)", false));
        props.put("label", string("前端展示用的中文说明，不参与求值", null));

        Map<String, Object> conditions = new LinkedHashMap<>();
        conditions.put("type", "array");
        conditions.put("description", "子条件列表");
        conditions.put("items", Map.of("$ref", "#/definitions/conditionNode"));
        props.put("conditions", conditions);

        Map<String, Object> left = string("左值：变量路径或表达式片段", "subject.roles");
        left.put("x-namespaces", namespaces());
        left.put("x-functions", List.of("cidr(pattern)", "count(x)", "len(x)", "lower(x)", "upper(x)",
                "daysBetween(a,b)", "now()", "inTimeRange(from,to)", "onBehalfOf()"));
        props.put("left", left);

        props.put("op", enumerated("运算符", Arrays.stream(ConditionOp.values()).map(Enum::name).toList(), "CONTAINS"));
        props.put("right", scalar("右值标量；IN_CIDR 时为网段字符串；BETWEEN 时为下界", "dba"));

        Map<String, Object> rightList = new LinkedHashMap<>();
        rightList.put("type", "array");
        rightList.put("description", "右值数组，用于 in / containsAny / containsAll / matches 多值场景");
        rightList.put("items", scalar("数组元素", null));
        props.put("rightList", rightList);

        props.put("rightHigh", scalar("BETWEEN 的上界", "21"));
        props.put("valueType", enumerated("右值类型提示，供编辑器渲染控件",
                List.of("STRING", "NUMBER", "BOOLEAN", "DATETIME", "AUTO"), "AUTO"));

        node.put("properties", props);

        List<Map<String, Object>> allOf = new ArrayList<>();
        allOf.add(Map.of(
                "if", Map.of("required", List.of("conditions")),
                "then", Map.of("required", List.of("logic")),
                "else", Map.of("required", List.of("left", "op"))));
        node.put("allOf", allOf);
        return node;
    }

    private static Map<String, List<String>> namespaces() {
        Map<String, List<String>> namespaces = new LinkedHashMap<>();
        namespaces.put("subject", List.of("id", "username", "name", "type", "status", "userType",
                "tenantId", "roles", "groups", "orgIds", "permissions", "depart", "department",
                "onBehalfOf", "delegationId", "attributes.*"));
        namespaces.put("resource", List.of("id", "name", "type", "owner", "tags", "sensitivity",
                "appId", "attributes.*"));
        namespaces.put("environment", List.of("ip", "geo", "country", "city", "hour", "minute",
                "weekday", "date", "deviceCompliant", "trustedDevice", "riskScore", "riskLevel",
                "authMethod", "sessionAge", "mfaUsed", "userAgent", "network"));
        namespaces.put("time", List.of("now", "year", "month", "dayOfMonth", "hour", "minute",
                "weekday", "date"));
        namespaces.put("request", List.of("pepSource", "traceId", "dryRun"));
        namespaces.put("action", List.of());
        return namespaces;
    }

    private static Map<String, Object> string(String description, String example) {
        Map<String, Object> node = new LinkedHashMap<>();
        node.put("type", "string");
        node.put("description", description);
        if (example != null) {
            node.put("examples", List.of(example));
        }
        return node;
    }

    private static Map<String, Object> stringArray(String description, List<String> suggestions) {
        Map<String, Object> node = new LinkedHashMap<>();
        node.put("type", "array");
        node.put("description", description);
        node.put("items", Map.of("type", "string"));
        if (suggestions != null && !suggestions.isEmpty()) {
            node.put("x-suggestions", suggestions);
        }
        return node;
    }

    private static Map<String, Object> number(String description, Object example) {
        Map<String, Object> node = new LinkedHashMap<>();
        node.put("type", "number");
        node.put("description", description);
        if (example != null) {
            node.put("examples", List.of(example));
        }
        return node;
    }

    private static Map<String, Object> bool(String description, Object example) {
        Map<String, Object> node = new LinkedHashMap<>();
        node.put("type", "boolean");
        node.put("description", description);
        if (example != null) {
            node.put("default", example);
        }
        return node;
    }

    private static Map<String, Object> enumerated(String description, List<String> values, String example) {
        Map<String, Object> node = new LinkedHashMap<>();
        node.put("type", "string");
        node.put("description", description);
        node.put("enum", values);
        if (example != null) {
            node.put("examples", List.of(example));
        }
        return node;
    }

    private static Map<String, Object> scalar(String description, String example) {
        Map<String, Object> node = new LinkedHashMap<>();
        node.put("description", description);
        node.put("type", List.of("string", "number", "boolean", "null"));
        if (example != null) {
            node.put("examples", List.of(example));
        }
        return node;
    }
}
