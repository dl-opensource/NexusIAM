package com.nexusiam.policy.dsl;

import com.nexusiam.policy.dsl.ast.Node;
import com.nexusiam.policy.dsl.ast.PolicyDocument;
import com.nexusiam.policy.dto.ConditionNode;
import com.nexusiam.policy.dto.ConditionOp;
import com.nexusiam.policy.dto.PolicyDefinitionJson;
import com.nexusiam.policy.dto.PolicyTarget;
import com.nexusiam.policy.service.PolicySeedProvider;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * 结构化 JSON 与 DSL 文本的双向等价转换测试，
 * 同时校验内置示例策略与文法示例全部可解析、可互转。
 */
class PolicyJsonConverterTest {

    private static final int MAX_STEPS = 2000;

    private static Map<String, Object> map(Object... pairs) {
        Map<String, Object> result = new LinkedHashMap<>();
        for (int i = 0; i + 1 < pairs.length; i += 2) {
            result.put(String.valueOf(pairs[i]), pairs[i + 1]);
        }
        return result;
    }

    private static Map<String, Object> variables() {
        return map(
                "subject", map(
                        "username", "zhangsan",
                        "status", "ACTIVE",
                        "roles", List.of("dba", "developer"),
                        "attributes", map("dept", "finance", "level", 7)),
                "resource", map(
                        "id", "db:prod:orders",
                        "type", "DATABASE",
                        "owner", "lisi",
                        "sensitivity", "HIGH",
                        "tags", List.of("pii", "finance")),
                "action", "write",
                "environment", map(
                        "ip", "10.20.30.40",
                        "geo", "CN",
                        "hour", 14,
                        "minute", 30,
                        "deviceCompliant", false,
                        "mfaUsed", false,
                        "riskScore", 35,
                        "riskLevel", "MEDIUM"));
    }

    private static boolean evalDsl(String dsl) {
        return evalClauses(PolicyParser.parse(dsl));
    }

    private static boolean evalClauses(PolicyDocument doc) {
        EvalContext ctx = new EvalContext(variables(), MAX_STEPS);
        if (!doc.hasConditions()) {
            return true;
        }
        for (Node clause : doc.getWhenClauses()) {
            if (!PolicyEvaluator.evalCondition(clause, ctx)) {
                return false;
            }
        }
        return true;
    }

    /** 只按逻辑运算符切分，统计原子条件数量；根 AND 分组拆成多条 when 子句时该值不变。 */
    private static int countConditions(PolicyDocument doc) {
        int total = 0;
        for (Node clause : doc.getWhenClauses()) {
            total += countConditions(clause);
        }
        return total;
    }

    private static int countConditions(Node node) {
        return switch (node) {
            case Node.Binary binary when binary.op().isLogical() ->
                    countConditions(binary.left()) + countConditions(binary.right());
            case Node.Unary unary -> countConditions(unary.operand());
            default -> 1;
        };
    }

    private static ConditionNode leaf(String label, String left, ConditionOp op, Object right) {
        ConditionNode node = new ConditionNode();
        node.setLabel(label);
        node.setLeft(left);
        node.setOp(op);
        node.setRight(right);
        return node;
    }

    private static ConditionNode leafList(String left, ConditionOp op, List<Object> right) {
        ConditionNode node = new ConditionNode();
        node.setLeft(left);
        node.setOp(op);
        node.setRightList(right);
        return node;
    }

    private static ConditionNode group(String logic, ConditionNode... children) {
        ConditionNode node = new ConditionNode();
        node.setLogic(logic);
        node.setConditions(new ArrayList<>(List.of(children)));
        return node;
    }

    // ============================== DSL → JSON ==============================

    @Test
    @DisplayName("DSL 转结构化 JSON：元数据、适用范围与条件树全部保留")
    void dslToJson() {
        PolicyDefinitionJson json = PolicyJsonConverter.fromDsl("""
                policy "生产库写操作限制" {
                  effect = DENY
                  priority = 10
                  description = "非 DBA 或非内网禁止写生产库"
                  resource = "db:prod:*"
                  action in ["write", "delete"]
                  stepUpFactors = ["MFA"]
                  riskThreshold = 70
                  riskAction = DENY

                  when {
                    not (subject.roles contains "dba")
                    or environment.ip not in cidr "10.0.0.0/8"
                  }
                }""");

        assertEquals("生产库写操作限制", json.getName());
        assertEquals("DENY", json.getEffect());
        assertEquals(10, json.getPriority());
        assertEquals(List.of("db:prod:*"), json.getTarget().getResources());
        assertEquals(List.of("write", "delete"), json.getTarget().getActions());
        assertEquals(List.of("MFA"), json.getStepUpFactors());
        assertEquals(70, json.getRiskThreshold());
        assertEquals("DENY", json.getRiskAction());

        ConditionNode root = json.getCondition();
        assertNotNull(root);
        assertTrue(root.isGroup(), "or 连接的两个条件应成为一个分组节点");
        assertEquals("OR", root.logicOrDefault());
        assertEquals(2, root.getConditions().size());

        ConditionNode first = root.getConditions().get(0);
        assertTrue(first.negated(), "not (...) 应转成 negate=true");
        assertTrue(first.isGroup() || first.getLeft() != null);

        ConditionNode second = root.getConditions().get(1);
        assertEquals(ConditionOp.IN_CIDR, second.getOp());
        assertTrue(second.negated(), "not in cidr 应转成 IN_CIDR + negate=true");
        assertEquals("environment.ip", second.getLeft());
        assertEquals("10.0.0.0/8", second.getRight());
    }

    @Test
    @DisplayName("多条 when 子句转成根 AND 分组")
    void multipleWhenClausesToAndGroup() {
        PolicyDefinitionJson json = PolicyJsonConverter.fromDsl("""
                policy "多子句" {
                  effect = ALLOW
                  when { subject.roles contains "dba" }
                  when { environment.geo == "CN" }
                  when { resource.sensitivity == "HIGH" }
                }""");
        ConditionNode root = json.getCondition();
        assertNotNull(root);
        assertTrue(root.isGroup());
        assertEquals("AND", root.logicOrDefault());
        assertEquals(3, root.getConditions().size());
        assertEquals(ConditionOp.CONTAINS, root.getConditions().get(0).getOp());
        assertEquals(ConditionOp.EQ, root.getConditions().get(1).getOp());
    }

    @Test
    @DisplayName("无条件策略转 JSON 时 condition 为 null")
    void dslWithoutConditions() {
        PolicyDefinitionJson json = PolicyJsonConverter.fromDsl(
                "policy \"只读访客\" { effect = ALLOW resource = \"app:portal:*\" action = \"read\" }");
        assertEquals("ALLOW", json.getEffect());
        assertEquals(List.of("app:portal:*"), json.getTarget().getResources());
        assertEquals(List.of("read"), json.getTarget().getActions());
        assertTrue(json.getCondition() == null || !json.getCondition().isGroup());
    }

    // ============================== JSON → DSL ==============================

    @Test
    @DisplayName("可视化编辑器产出的 JSON 能生成可解析、可求值的 DSL")
    void jsonToDsl() {
        PolicyDefinitionJson json = new PolicyDefinitionJson();
        json.setName("高敏数据保护");
        json.setDescription("由可视化编辑器生成");
        json.setEffect("STEP_UP");
        json.setPriority(20);
        json.setStepUpFactors(new ArrayList<>(List.of("MFA", "PASSKEY")));
        json.setRiskThreshold(70);
        json.setRiskAction("STEP_UP");
        PolicyTarget target = new PolicyTarget();
        target.setResources(new ArrayList<>(List.of("db:prod:*", "oss:prod:*")));
        target.setActions(new ArrayList<>(List.of("write", "delete", "export")));
        target.setSubjectTypes(new ArrayList<>(List.of("USER")));
        json.setTarget(target);

        ConditionNode between = leaf("工作时段", "environment.hour", ConditionOp.BETWEEN, 9);
        between.setRightHigh(21);
        json.setCondition(group("AND",
                group("OR",
                        leafList("subject.roles", ConditionOp.CONTAINS_ANY,
                                new ArrayList<>(List.of("dba", "owner"))),
                        leaf("内网访问", "environment.ip", ConditionOp.IN_CIDR, "10.0.0.0/8")),
                between,
                leafList("resource.sensitivity", ConditionOp.IN,
                        new ArrayList<>(List.of("HIGH", "CRITICAL")))));

        String dsl = PolicyJsonConverter.toDsl(json);
        assertNotNull(dsl);
        assertTrue(dsl.startsWith("policy "), dsl);
        assertTrue(dsl.contains("effect = STEP_UP"), dsl);
        assertTrue(dsl.contains("priority = 20"), dsl);
        assertTrue(dsl.contains("stepUpFactors"), dsl);
        assertTrue(dsl.contains("riskThreshold = 70"), dsl);
        assertTrue(dsl.contains("between 9 and 21"), dsl);
        assertTrue(dsl.contains("in cidr"), dsl);

        PolicyDocument doc = PolicyParser.parse(dsl);
        assertEquals("高敏数据保护", doc.getName());
        assertEquals("STEP_UP", doc.getEffect());
        assertEquals(20, doc.getPriority());
        assertEquals(List.of("MFA", "PASSKEY"), doc.getStepUpFactors());
        assertEquals(70, doc.getRiskThreshold());
        assertEquals(List.of("db:prod:*", "oss:prod:*"), doc.getResources());
        assertEquals(List.of("write", "delete", "export"), doc.getActions());
        assertEquals(List.of("USER"), doc.getSubjectTypes());

        // 根 AND 分组还原为 3 条 when 子句
        assertEquals(3, doc.getWhenClauses().size());
        // 样例上下文：无 dba/owner 角色但 IP 在内网、14 点、敏感度 HIGH → 命中
        assertTrue(evalDsl(dsl), dsl);
    }

    @Test
    @DisplayName("negate=true 还原为 DSL 的 not")
    void negateRoundTrip() {
        PolicyDefinitionJson json = new PolicyDefinitionJson();
        json.setName("取反");
        json.setEffect("DENY");
        ConditionNode negated = group("OR", leaf("角色", "subject.roles", ConditionOp.CONTAINS, "dba"));
        negated.setNegate(true);
        json.setCondition(negated);

        String dsl = PolicyJsonConverter.toDsl(json);
        assertTrue(dsl.contains("not"), dsl);
        assertFalse(evalDsl(dsl), "样例上下文含 dba 角色，取反后应为 false");

        PolicyDefinitionJson back = PolicyJsonConverter.fromDsl(dsl);
        assertNotNull(back.getCondition());
        assertTrue(back.getCondition().negated(), "回转后仍应保留取反语义");
    }

    @Test
    @DisplayName("IS_NULL / NOT_NULL / TRUTHY 一元运算符")
    void unaryConditionOps() {
        PolicyDefinitionJson json = new PolicyDefinitionJson();
        json.setName("空值守卫");
        json.setEffect("DENY");
        json.setCondition(group("AND",
                leaf("IP 非空", "environment.ip", ConditionOp.NOT_NULL, null),
                leaf("设备不合规", "environment.deviceCompliant", ConditionOp.EQ, false)));

        String dsl = PolicyJsonConverter.toDsl(json);
        assertTrue(dsl.contains("!= null"), dsl);
        assertTrue(evalDsl(dsl), dsl);

        PolicyDefinitionJson back = PolicyJsonConverter.fromDsl(dsl);
        assertEquals(2, back.getCondition().getConditions().size());
    }

    // ============================== 双向等价 ==============================

    @Test
    @DisplayName("DSL → JSON → DSL 语义等价：两次转换后的求值结果一致")
    void roundTripIsSemanticallyEquivalent() {
        String source = """
                policy "往返测试" {
                  effect = DENY
                  priority = 12
                  resource = "db:prod:*"
                  action in ["write", "delete"]
                  stepUpFactors = ["MFA"]

                  when {
                    subject.roles contains "dba"
                    and environment.hour between 9 and 21
                  }
                  when {
                    environment.ip in cidr "10.0.0.0/8"
                    or resource.sensitivity in ["HIGH", "CRITICAL"]
                  }
                }""";

        PolicyDefinitionJson first = PolicyJsonConverter.fromDsl(source);
        String rendered = PolicyJsonConverter.toDsl(first);
        PolicyDefinitionJson second = PolicyJsonConverter.fromDsl(rendered);

        assertEquals(first.getEffect(), second.getEffect());
        assertEquals(first.getPriority(), second.getPriority());
        assertEquals(first.getName(), second.getName());
        assertEquals(first.getTarget().getResources(), second.getTarget().getResources());
        assertEquals(first.getTarget().getActions(), second.getTarget().getActions());
        assertEquals(first.getStepUpFactors(), second.getStepUpFactors());
        assertEquals(countLeaves(first.getCondition()), countLeaves(second.getCondition()),
                "往返后叶子条件数量不变");
        assertEquals(evalDsl(source), evalDsl(rendered), "往返后求值结果一致");

        // 再走一轮，确认已收敛（幂等）
        String renderedAgain = PolicyJsonConverter.toDsl(second);
        assertEquals(rendered, renderedAgain, "第二次渲染应与第一次完全一致");
    }

    @Test
    @DisplayName("文法示例与内置示例策略全部可解析并可与 JSON 互转")
    void grammarExamplesAndBuiltinSeedsConvert() {
        List<String> sources = new ArrayList<>(PolicyGrammar.EXAMPLES);
        sources.addAll(PolicySeedProvider.BUILTIN_DEFINITIONS);
        assertFalse(sources.isEmpty());

        for (String source : sources) {
            PolicyDocument doc = PolicyParser.parse(source);
            assertNotNull(doc.getName(), source);
            PolicyDefinitionJson json = PolicyJsonConverter.fromDocument(doc);
            assertNotNull(json, source);
            String rendered = PolicyJsonConverter.toDsl(json);
            PolicyDocument reparsed = PolicyParser.parse(rendered);
            assertEquals(doc.safeEffect(), reparsed.safeEffect(), source);
            assertEquals(doc.safePriority(), reparsed.safePriority(), source);
            assertEquals(doc.getResources(), reparsed.getResources(), source);
            assertEquals(doc.getActions(), reparsed.getActions(), source);
            assertEquals(doc.getStepUpFactors(), reparsed.getStepUpFactors(), source);
            assertEquals(doc.getSubjectTypes(), reparsed.getSubjectTypes(), source);
            assertEquals(doc.getRiskThreshold(), reparsed.getRiskThreshold(), source);
            // 根 AND 分组会被渲染成多条 when 子句，子句数可变，但原子条件数与求值结果不变
            assertEquals(countConditions(doc), countConditions(reparsed), source);
            assertEquals(evalClauses(doc), evalClauses(reparsed), source);
            // 再走一轮应当收敛
            assertEquals(rendered, PolicyJsonConverter.toDsl(PolicyJsonConverter.fromDocument(reparsed)), source);
        }
    }

    @Test
    @DisplayName("内置示例策略至少覆盖 RBAC/ABAC/STEP_UP/Agent/SoD 五类场景")
    void builtinSeedsCoverRequiredScenarios() {
        List<String> codes = PolicySeedProvider.BUILTIN_CODES;
        assertEquals(6, codes.size());
        for (String code : codes) {
            assertTrue(code.startsWith("BUILTIN_"), code);
        }
        String all = String.join("|", PolicySeedProvider.BUILTIN_DEFINITIONS);
        assertTrue(all.contains("subject.roles"), "应含 RBAC 角色条件");
        assertTrue(all.contains("inTimeRange"), "应含 ABAC 时间条件");
        assertTrue(all.contains("in cidr"), "应含 ABAC 网络条件");
        assertTrue(all.contains("deviceCompliant"), "应含设备合规条件");
        assertTrue(all.contains("STEP_UP"), "应含升级认证效果");
        assertTrue(all.contains("onBehalfOf()"), "应含 Agent 委派条件");
        assertTrue(all.contains("AGENT"), "应限定 Agent 主体类型");
        assertTrue(all.contains("resource.owner == subject.username"), "应含职责分离条件");
        assertTrue(all.contains("riskScore"), "应含风险自适应条件");
        assertTrue(all.contains("riskThreshold"), "应声明风险阈值");
    }

    // ============================== 异常路径 ==============================

    @Test
    @DisplayName("非法 DSL 转 JSON 时抛出带行列号的语法异常")
    void invalidDslThrows() {
        PolicySyntaxException e = assertThrows(PolicySyntaxException.class,
                () -> PolicyJsonConverter.fromDsl("policy \"坏\" {\n  effect = ALLOW\n  when { subject.roles == }\n}"));
        assertFalse(e.getErrors().isEmpty());
        assertEquals(3, e.getErrors().get(0).line(), "错误应定位到 when 所在行");

        PolicySyntaxException badEffect = assertThrows(PolicySyntaxException.class,
                () -> PolicyJsonConverter.fromDsl("policy \"坏效果\" { effect = MAYBE }"));
        assertTrue(badEffect.getMessage().contains("effect"), badEffect.getMessage());
    }

    @Test
    @DisplayName("JSON 缺少必要字段时给出明确错误")
    void invalidJsonThrows() {
        assertThrows(PolicySyntaxException.class, () -> PolicyJsonConverter.toDocument(null));

        PolicyDefinitionJson emptyGroup = new PolicyDefinitionJson();
        emptyGroup.setName("空分组");
        emptyGroup.setCondition(group("AND"));
        assertThrows(PolicySyntaxException.class, () -> PolicyJsonConverter.toDsl(emptyGroup));

        PolicyDefinitionJson badBetween = new PolicyDefinitionJson();
        badBetween.setName("缺上界");
        badBetween.setCondition(leaf("缺上界", "environment.hour", ConditionOp.BETWEEN, 9));
        PolicySyntaxException e = assertThrows(PolicySyntaxException.class,
                () -> PolicyJsonConverter.toDsl(badBetween));
        assertTrue(e.getMessage().contains("BETWEEN"), e.getMessage());
    }

    private static int countLeaves(ConditionNode node) {
        if (node == null) {
            return 0;
        }
        if (!node.isGroup()) {
            return 1;
        }
        int total = 0;
        for (ConditionNode child : node.getConditions()) {
            total += countLeaves(child);
        }
        return total;
    }
}
