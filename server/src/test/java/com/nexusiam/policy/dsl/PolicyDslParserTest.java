package com.nexusiam.policy.dsl;

import com.nexusiam.policy.dsl.ast.Node;
import com.nexusiam.policy.dsl.ast.PolicyDocument;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * 策略 DSL 词法/语法/求值单元测试。
 * 覆盖：基本比较、and/or/not 分组、in/contains 系列、cidr 网段、
 * 属性缺失的 null 语义、非法语法的行列号定位、求值步数预算。
 */
class PolicyDslParserTest {

    private static final int MAX_STEPS = 2000;

    // ============================== 工具 ==============================

    private static Map<String, Object> map(Object... pairs) {
        Map<String, Object> result = new LinkedHashMap<>();
        for (int i = 0; i + 1 < pairs.length; i += 2) {
            result.put(String.valueOf(pairs[i]), pairs[i + 1]);
        }
        return result;
    }

    /** 一份典型的求值上下文：主体/资源/动作/环境四个命名空间都有值。 */
    private static Map<String, Object> variables() {
        return map(
                "subject", map(
                        "id", "1001",
                        "username", "zhangsan",
                        "type", "USER",
                        "status", "ACTIVE",
                        "userType", "EMPLOYEE",
                        "depart", "研发中心",
                        "roles", List.of("dba", "developer"),
                        "groups", List.of("platform"),
                        "orgIds", List.of(10, 20),
                        "attributes", map("dept", "finance", "level", 7, "remote", true)),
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
                        "country", "CN",
                        "hour", 14,
                        "minute", 30,
                        "weekday", 3,
                        "deviceCompliant", true,
                        "trustedDevice", false,
                        "mfaUsed", false,
                        "riskScore", 35,
                        "riskLevel", "MEDIUM",
                        "authMethod", "PASSWORD",
                        "sessionAge", 1200),
                "time", map("hour", 14, "minute", 30));
    }

    private static boolean eval(String expression) {
        return eval(expression, variables());
    }

    private static boolean eval(String expression, Map<String, Object> vars) {
        Node node = PolicyParser.parseExpression(expression);
        return PolicyEvaluator.evalCondition(node, new EvalContext(vars, MAX_STEPS));
    }

    // ============================== 1. 基本比较 ==============================

    @Test
    @DisplayName("比较运算符 == != > >= < <= 全部可用，字符串按大小写敏感比较")
    void comparisonOperators() {
        assertTrue(eval("subject.username == \"zhangsan\""));
        assertFalse(eval("subject.username == \"ZhangSan\""), "== 对字符串大小写敏感");
        assertTrue(eval("subject.username != \"lisi\""));
        assertTrue(eval("subject.attributes.level > 5"));
        assertTrue(eval("subject.attributes.level >= 7"));
        assertFalse(eval("subject.attributes.level < 7"));
        assertTrue(eval("subject.attributes.level <= 7"));
        assertTrue(eval("resource.sensitivity != \"LOW\""));
        assertTrue(eval("environment.sessionAge > 600"));
    }

    @Test
    @DisplayName("数字与数字字符串自动按数值比较")
    void numericCoercion() {
        assertTrue(eval("subject.attributes.level == \"7\""));
        assertTrue(eval("\"9\" > 8"));
        assertTrue(eval("environment.riskScore >= 35"));
        assertFalse(eval("environment.riskScore > 35"));
    }

    @Test
    @DisplayName("布尔字面量与布尔属性直接比较")
    void booleanComparison() {
        assertTrue(eval("environment.deviceCompliant == true"));
        assertTrue(eval("environment.mfaUsed == false"));
        assertTrue(eval("subject.attributes.remote"));
        assertTrue(eval("not environment.trustedDevice"));
    }

    // ============================== 2. and / or / not 与分组 ==============================

    @Test
    @DisplayName("and / or / not 与括号分组")
    void logicalGrouping() {
        assertTrue(eval("subject.roles contains \"dba\" and resource.sensitivity == \"HIGH\""));
        assertFalse(eval("subject.roles contains \"dba\" and resource.sensitivity == \"LOW\""));
        assertFalse(eval("not (subject.roles contains \"dba\")"));
        assertTrue(eval("not (subject.roles contains \"ceo\")"));
        assertTrue(eval("subject.roles contains \"ceo\" or resource.type == \"DATABASE\""));
        assertTrue(eval("not (subject.roles contains \"ceo\" or resource.type == \"BUCKET\")"));
        assertTrue(eval("!(subject.username == \"lisi\")"), "支持 ! 作为 not 的别名");
        assertTrue(eval("subject.username == \"zhangsan\" && resource.type == \"DATABASE\""),
                "支持 && 作为 and 的别名");
        assertTrue(eval("subject.username == \"lisi\" || resource.type == \"DATABASE\""),
                "支持 || 作为 or 的别名");
    }

    @Test
    @DisplayName("and 优先级高于 or")
    void andBindsTighterThanOr() {
        // resource.type == "X" or (username == zhangsan and sensitivity == LOW) => false
        assertFalse(eval("resource.type == \"X\" or subject.username == \"zhangsan\" "
                + "and resource.sensitivity == \"LOW\""));
        // 加括号后语义翻转
        assertTrue(eval("(resource.type == \"X\" or subject.username == \"zhangsan\") "
                + "and resource.sensitivity == \"HIGH\""));
    }

    @Test
    @DisplayName("and / or 短路：左侧已决定结果时不再求值右侧")
    void shortCircuit() {
        // 右侧引用不存在的函数名，若未短路会抛求值异常
        assertTrue(eval("subject.username == \"zhangsan\" or unknownFunction(1) == 1"));
        assertFalse(eval("subject.username == \"lisi\" and unknownFunction(1) == 1"));
    }

    @Test
    @DisplayName("多条 when 子句默认 AND，代码块内每行都是一条独立子句")
    void multipleWhenClausesAreAnded() {
        PolicyDocument doc = PolicyParser.parse("""
                policy "多子句" {
                  effect = DENY
                  resource = "db:*"
                  when {
                    subject.roles contains "dba"
                    environment.geo == "CN"
                  }
                  when { resource.sensitivity == "HIGH" }
                }""");
        assertEquals(3, doc.getWhenClauses().size(), "两个 when 块共 3 条 clause，彼此隐式 AND");
        EvalContext ctx = new EvalContext(variables(), MAX_STEPS);
        for (Node clause : doc.getWhenClauses()) {
            assertTrue(PolicyEvaluator.evalCondition(clause, ctx));
        }
    }

    // ============================== 3. in / contains 系列 / matches ==============================

    @Test
    @DisplayName("in 支持数组与逗号分隔字符串，且大小写不敏感")
    void inOperator() {
        assertTrue(eval("action in [\"read\", \"write\"]"));
        assertTrue(eval("action in \"read,write,delete\""));
        assertFalse(eval("action in [\"read\", \"delete\"]"));
        assertTrue(eval("action not in [\"delete\"]"));
        assertTrue(eval("resource.sensitivity in [\"high\", \"critical\"]"), "in 对字符串大小写不敏感");
        assertTrue(eval("subject.orgIds in [20, 30]"));
    }

    @Test
    @DisplayName("contains / containsAny / containsAll")
    void containsFamily() {
        assertTrue(eval("subject.roles contains \"dba\""));
        assertTrue(eval("subject.roles contains \"DBA\""), "contains 大小写不敏感");
        assertFalse(eval("subject.roles contains \"ceo\""));
        assertTrue(eval("resource.tags containsAny [\"pii\", \"health\"]"));
        assertFalse(eval("resource.tags containsAny [\"health\", \"secret\"]"));
        assertTrue(eval("subject.roles containsAll [\"dba\", \"developer\"]"));
        assertFalse(eval("subject.roles containsAll [\"dba\", \"ceo\"]"));
        assertTrue(eval("resource.owner contains \"si\""), "标量字符串按子串匹配");
        assertTrue(eval("count(subject.roles) == 2"));
        assertTrue(eval("len(resource.tags) == 2"));
        assertTrue(eval("subject.roles.size == 2"), "集合支持 size 伪属性");
        assertTrue(eval("subject.roles not contains \"ceo\""));
        assertFalse(eval("subject.roles not contains \"dba\""));
        assertTrue(eval("subject.roles not containsAny [\"ceo\", \"cfo\"]"));
        assertFalse(eval("subject.roles not containsAny [\"ceo\", \"developer\"]"));
        assertTrue(eval("subject.roles not containsAll [\"dba\", \"ceo\"]"));
        assertFalse(eval("subject.roles not containsAll [\"dba\", \"developer\"]"));
    }

    @Test
    @DisplayName("matches 使用通配符 * 与 ?，而非正则")
    void matchesGlob() {
        assertTrue(eval("resource.id matches \"db:prod:*\""));
        assertTrue(eval("resource.id matches \"db:*:orders\""));
        assertTrue(eval("resource.id matches \"*:prod:*\""));
        assertFalse(eval("resource.id matches \"db:dev:*\""));
        assertTrue(eval("subject.username matches \"zhang?an\""), "? 匹配单个字符");
        assertFalse(eval("subject.username matches \"zhang??an\""));
        assertTrue(eval("resource.id not matches \"oss:*\""));
        assertTrue(eval("resource.tags matches \"p*\""), "集合中任一元素命中即为真");
    }

    @Test
    @DisplayName("between 闭区间")
    void betweenOperator() {
        assertTrue(eval("environment.hour between 9 and 21"));
        assertTrue(eval("environment.hour between 14 and 14"));
        assertFalse(eval("environment.hour between 15 and 21"));
        assertFalse(eval("environment.hour not between 9 and 21"));
    }

    // ============================== 4. cidr 网段匹配 ==============================

    @Test
    @DisplayName("in cidr 单网段与多网段匹配")
    void cidrMatching() {
        assertTrue(eval("environment.ip in cidr \"10.0.0.0/8\""));
        assertTrue(eval("environment.ip in cidr [\"192.168.0.0/16\", \"10.0.0.0/8\"]"));
        assertFalse(eval("environment.ip in cidr \"172.16.0.0/12\""));
        assertTrue(eval("environment.ip not in cidr \"172.16.0.0/12\""));
        assertTrue(eval("environment.ip in cidr \"10.20.30.40/32\""), "/32 精确匹配单个地址");

        Map<String, Object> external = variables();
        @SuppressWarnings("unchecked")
        Map<String, Object> env = (Map<String, Object>) external.get("environment");
        env.put("ip", "8.8.8.8");
        assertFalse(eval("environment.ip in cidr \"10.0.0.0/8\"", external));
        assertTrue(eval("environment.ip not in cidr \"10.0.0.0/8\"", external));
    }

    // ============================== 5. 属性缺失的 null 语义 ==============================

    @Test
    @DisplayName("访问不存在的属性返回 null，不抛异常")
    void missingAttributeReturnsNull() {
        assertFalse(eval("subject.attributes.nonexistent == \"x\""));
        assertFalse(eval("subject.deeply.nested.missing == \"x\""));
        assertTrue(eval("subject.attributes.nonexistent != \"x\""), "恰好一侧为 null 时 != 为真");
        assertTrue(eval("subject.attributes.nonexistent == null"));
        assertFalse(eval("subject.attributes.nonexistent != null"));
    }

    @Test
    @DisplayName("null 参与大小比较与集合运算一律为 false，策略不会整体失败")
    void nullNeverMatchesOrderingOrSetOps() {
        assertFalse(eval("subject.attributes.nonexistent > 1"));
        assertFalse(eval("subject.attributes.nonexistent >= 1"));
        assertFalse(eval("subject.attributes.nonexistent < 1"));
        assertFalse(eval("subject.attributes.nonexistent <= 1"));
        assertFalse(eval("subject.attributes.nonexistent between 1 and 9"));
        assertFalse(eval("subject.attributes.nonexistent in [\"a\", \"b\"]"));
        assertFalse(eval("subject.attributes.nonexistent contains \"a\""));
        assertFalse(eval("subject.attributes.nonexistent containsAny [\"a\"]"));
        assertFalse(eval("subject.attributes.nonexistent containsAll [\"a\"]"));
        assertFalse(eval("subject.attributes.nonexistent matches \"*\""));
        assertFalse(eval("subject.attributes.nonexistent in cidr \"10.0.0.0/8\""));
        assertFalse(eval("environment.ip == null"), "上下文里 ip 存在，因此不应为 null");
    }

    @Test
    @DisplayName("!= null 可作为守卫条件，属性缺失时策略不生效")
    void nullGuardPattern() {
        assertTrue(eval("environment.ip != null and environment.ip in cidr \"10.0.0.0/8\""));

        Map<String, Object> noIp = variables();
        @SuppressWarnings("unchecked")
        Map<String, Object> env = (Map<String, Object>) noIp.get("environment");
        env.remove("ip");
        assertFalse(eval("environment.ip != null and environment.ip in cidr \"10.0.0.0/8\"", noIp),
                "IP 缺失时守卫条件为假，避免误拒");
        assertFalse(eval("environment.ip in cidr \"10.0.0.0/8\"", noIp));
    }

    @Test
    @DisplayName("onBehalfOf() 在无委派关系时返回 null")
    void onBehalfOfWithoutDelegation() {
        assertTrue(eval("onBehalfOf() == null"));
        Map<String, Object> delegated = variables();
        @SuppressWarnings("unchecked")
        Map<String, Object> subject = (Map<String, Object>) delegated.get("subject");
        subject.put("onBehalfOf", "user-2002");
        assertFalse(eval("onBehalfOf() == null", delegated));
        assertTrue(eval("onBehalfOf() == \"user-2002\"", delegated));
    }

    // ============================== 6. 内置函数 ==============================

    @Test
    @DisplayName("内置函数 lower / upper / count / len / now / daysBetween")
    void builtinFunctions() {
        assertTrue(eval("lower(\"ABC\") == \"abc\""));
        assertTrue(eval("upper(subject.username) == \"ZHANGSAN\""));
        assertTrue(eval("count(subject.groups) == 1"));
        assertTrue(eval("len(\"abcd\") == 4"));
        assertTrue(eval("count(null) == 0"), "count(null) 记 0");
        assertTrue(eval("now() != null"));
        assertTrue(eval("daysBetween(\"2024-01-01T00:00:00\", \"2024-01-11T00:00:00\") == 10"));
    }

    @Test
    @DisplayName("inTimeRange 支持跨零点，并以 environment.hour/minute 为准")
    void inTimeRangeFunction() {
        assertTrue(eval("inTimeRange(\"09:00\", \"18:00\")"), "environment.hour=14 落在时段内");
        assertFalse(eval("inTimeRange(\"15:00\", \"18:00\")"));
        assertFalse(eval("inTimeRange(\"22:00\", \"06:00\")"), "跨零点时段，14:30 不在其中");

        Map<String, Object> lateNight = variables();
        @SuppressWarnings("unchecked")
        Map<String, Object> env = (Map<String, Object>) lateNight.get("environment");
        env.put("hour", 23);
        env.put("minute", 10);
        assertTrue(eval("inTimeRange(\"22:00\", \"06:00\")", lateNight), "跨零点时段命中");
        assertTrue(eval("not inTimeRange(\"09:00\", \"18:00\")", lateNight));
    }

    @Test
    @DisplayName("未知函数与参数个数错误在求值期报错并带行列号")
    void functionArityErrors() {
        Node node = PolicyParser.parseExpression("cidr()");
        PolicyEvalException e = assertThrows(PolicyEvalException.class,
                () -> PolicyEvaluator.evalCondition(node, new EvalContext(variables(), MAX_STEPS)));
        assertTrue(e.getMessage().contains("cidr"));
        assertTrue(e.getLine() >= 1 && e.getColumn() >= 1);
    }

    // ============================== 7. 非法语法与行列号定位 ==============================

    @Test
    @DisplayName("单行表达式语法错误定位到具体列")
    void syntaxErrorLocalizationSingleLine() {
        PolicySyntaxException e = assertThrows(PolicySyntaxException.class,
                () -> PolicyParser.parseExpression("subject.roles contains"));
        assertFalse(e.getErrors().isEmpty());
        DslError error = e.getErrors().get(0);
        assertEquals(1, error.line());
        assertTrue(error.column() > 1, "列号应指向出错位置而非行首");
        assertEquals(DslError.SEVERITY_ERROR, error.severity());
        assertTrue(error.format().startsWith("第 1 行第 "), error.format());
    }

    @Test
    @DisplayName("多行策略的语法错误定位到出错行")
    void syntaxErrorLocalizationMultiLine() {
        String source = """
                policy "坏策略" {
                  effect = ALLOW
                  when { subject.roles @@@ "dba" }
                }""";
        PolicySyntaxException e = assertThrows(PolicySyntaxException.class,
                () -> PolicyParser.parse(source));
        DslError error = e.getErrors().get(0);
        assertEquals(3, error.line(), "错误应定位到第 3 行");
        assertTrue(error.column() >= 1);
        assertTrue(e.getMessage().contains("第 3 行"), e.getMessage());
    }

    @Test
    @DisplayName("括号/花括号不闭合、缺少 policy 关键字都报错")
    void structuralSyntaxErrors() {
        assertThrows(PolicySyntaxException.class,
                () -> PolicyParser.parseExpression("(subject.roles contains \"dba\""));
        assertThrows(PolicySyntaxException.class,
                () -> PolicyParser.parse("policy \"未闭合\" {\n  effect = ALLOW\n"));
        assertThrows(PolicySyntaxException.class,
                () -> PolicyParser.parse("rule \"关键字写错\" {\n  effect = ALLOW\n}"));
        assertThrows(PolicySyntaxException.class,
                () -> PolicyParser.parseExpression("subject.roles contains [\"a\""));
    }

    @Test
    @DisplayName("词法错误：非法字符与未闭合字符串")
    void lexerErrors() {
        PolicySyntaxException illegalChar = assertThrows(PolicySyntaxException.class,
                () -> PolicyParser.parseExpression("subject.roles ~ \"dba\""));
        assertEquals(1, illegalChar.getErrors().get(0).line());

        PolicySyntaxException unterminated = assertThrows(PolicySyntaxException.class,
                () -> PolicyParser.parseExpression("resource.id == \"未闭合"));
        assertNotNull(unterminated.getMessage());
    }

    // ============================== 8. 求值步数预算 ==============================

    @Test
    @DisplayName("超出步数预算时中断求值，避免恶意策略耗尽引擎资源")
    void stepBudgetExceeded() {
        Node node = PolicyParser.parseExpression(
                "subject.roles containsAll [\"dba\", \"developer\"] "
                        + "and resource.tags containsAny [\"pii\", \"finance\"] "
                        + "and subject.orgIds in [10, 20, 30, 40]");
        // 预算充足时可以正常求值
        assertTrue(PolicyEvaluator.evalCondition(node, new EvalContext(variables(), MAX_STEPS)));

        EvalContext tight = new EvalContext(variables(), 3);
        PolicyEvalException e = assertThrows(PolicyEvalException.class,
                () -> PolicyEvaluator.evalCondition(node, tight));
        assertTrue(e.getMessage().contains("步数"), e.getMessage());
        assertTrue(e.toError().line() >= 1);
    }

    // ============================== 9. 完整策略解析 ==============================

    @Test
    @DisplayName("解析完整策略：元数据、effect、priority、适用范围、STEP_UP 因子与风险阈值")
    void parseFullPolicy() {
        PolicyDocument doc = PolicyParser.parse("""
                policy "生产数据库访问" {
                  effect = DENY
                  priority = 10
                  description = "DBA 在非工作时间或非内网操作生产库时直接拒绝"
                  resource = "db:prod:*"
                  action in ["write", "delete"]
                  stepUpFactors = ["MFA", "PASSKEY"]
                  riskThreshold = 70
                  riskAction = DENY
                  dryRun = true

                  when {
                    subject.roles contains "dba"
                    and (environment.ip in cidr "10.0.0.0/8" or environment.geo == "CN")
                    and environment.hour between 9 and 21
                  }
                }""");

        assertEquals("生产数据库访问", doc.getName());
        assertEquals("DENY", doc.getEffect());
        assertEquals(10, doc.getPriority());
        assertEquals(List.of("db:prod:*"), doc.getResources());
        assertEquals(List.of("write", "delete"), doc.getActions());
        assertEquals(List.of("MFA", "PASSKEY"), doc.getStepUpFactors());
        assertEquals(70, doc.getRiskThreshold());
        assertEquals("DENY", doc.getRiskAction());
        assertEquals(Boolean.TRUE, doc.getDryRun());
        assertTrue(doc.hasConditions());
        assertEquals(1, doc.getWhenClauses().size());

        EvalContext ctx = new EvalContext(variables(), MAX_STEPS);
        assertTrue(PolicyEvaluator.evalCondition(doc.getWhenClauses().get(0), ctx),
                "dba + 内网 IP + 14 点，条件应命中");
    }

    @Test
    @DisplayName("一个文件可声明多条策略，注释三种写法都被忽略")
    void parseProgramWithMultiplePoliciesAndComments() {
        List<PolicyDocument> docs = PolicyParser.parseProgram("""
                # 井号注释
                policy "策略一" {
                  effect = ALLOW
                  resource = "app:*"
                  // 行注释
                  when { subject.roles contains "dba" }
                }
                /* 块注释 */
                policy "策略二" {
                  effect = STEP_UP
                  priority = 50
                  subjectType = "AGENT"
                  resourceType = "DATABASE"
                  stepUpFactors = ["MFA"]
                }""");

        assertEquals(2, docs.size());
        assertEquals("策略一", docs.get(0).getName());
        assertEquals("ALLOW", docs.get(0).getEffect());
        assertEquals(1, docs.get(0).getWhenClauses().size());
        assertEquals("策略二", docs.get(1).getName());
        assertEquals("STEP_UP", docs.get(1).getEffect());
        assertEquals(50, docs.get(1).getPriority());
        assertEquals(List.of("AGENT"), docs.get(1).getSubjectTypes());
        assertEquals(List.of("DATABASE"), docs.get(1).getResourceTypes());
        assertFalse(docs.get(1).hasConditions());
    }

    @Test
    @DisplayName("缺省 effect 为 ALLOW、缺省 priority 为 100")
    void defaults() {
        PolicyDocument doc = PolicyParser.parse("policy \"最简策略\" { resource = \"app:*\" }");
        assertEquals(PolicyDocument.EFFECT_ALLOW, doc.safeEffect());
        assertEquals(100, doc.safePriority());
    }

    @Test
    @DisplayName("关键字作为属性名时不被误判（subject.in / resource.matches）")
    void keywordsAsPropertyNames() {
        Map<String, Object> vars = variables();
        @SuppressWarnings("unchecked")
        Map<String, Object> subject = (Map<String, Object>) vars.get("subject");
        subject.put("in", "value");
        assertTrue(eval("subject.in == \"value\"", vars));
    }

    // ============================== 10. AST 结构与渲染 ==============================

    @Test
    @DisplayName("AST 节点类型与运算符映射正确，可无损渲染回 DSL 文本")
    void astShapeAndRendering() {
        Node node = PolicyParser.parseExpression(
                "not (subject.roles contains \"dba\" or environment.ip in cidr \"10.0.0.0/8\")");
        Node unary = assertInstanceOf(Node.Unary.class, node);
        assertEquals(Node.Op.NOT, ((Node.Unary) unary).op());

        Node group = ((Node.Unary) unary).operand();
        Node.Binary or = assertInstanceOf(Node.Binary.class, group);
        assertEquals(Node.Op.OR, or.op());
        Node.Binary contains = assertInstanceOf(Node.Binary.class, or.left());
        assertEquals(Node.Op.CONTAINS, contains.op());
        Node.Binary inCidr = assertInstanceOf(Node.Binary.class, or.right());
        assertEquals(Node.Op.IN_CIDR, inCidr.op());

        String rendered = DslRenderer.render(node);
        assertTrue(rendered.contains("not"), rendered);
        assertTrue(rendered.contains("contains"), rendered);
        assertTrue(rendered.contains("cidr"), rendered);
        // 渲染结果仍可被解析，且语义一致
        assertTrue(eval(rendered) == eval("not (subject.roles contains \"dba\" "
                + "or environment.ip in cidr \"10.0.0.0/8\")"));
    }
}
