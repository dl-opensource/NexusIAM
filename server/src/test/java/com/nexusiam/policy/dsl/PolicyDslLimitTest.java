package com.nexusiam.policy.dsl;

import com.nexusiam.policy.dsl.ast.Node;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.util.LinkedHashMap;
import java.util.Map;

import static org.junit.jupiter.api.Assertions.assertDoesNotThrow;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * 策略 DSL 的两道资源闸门：解析嵌套深度、求值墙钟时限。
 *
 * <p><b>深度必须在语法层拦截。</b>解析是递归下降的，而 DSL 正文没有长度上限。
 * 数万个左括号会导致栈溢出，抛出 {@link StackOverflowError}——它是 {@code Error}，
 * {@code PolicyEngine} 和登录链路上的 {@code catch (Exception)} 都无法捕获，
 * 一次策略保存或试算即可终止请求线程。拦截后它只是一个带行列号的语法错误。</p>
 *
 * <p><b>步数预算之外还需墙钟。</b>步数只统计操作次数：一次超大集合展开可能只增加一步
 * 却耗时数百毫秒。PDP 位于登录链路上，只有步数上限时延迟没有上界。</p>
 */
class PolicyDslLimitTest {

    private static final int MAX_STEPS = 2000;
    /** 远超上限，但远小于「不拦截即栈溢出」的量级，避免测试本身先耗尽栈。 */
    private static final int ABUSIVE_DEPTH = 5000;

    @Test
    @DisplayName("深嵌套括号：按语法错误拒绝，而不是 StackOverflowError 穿透上层 catch")
    void deepParenNestingIsASyntaxError() {
        String expression = "(".repeat(ABUSIVE_DEPTH) + "1 == 1" + ")".repeat(ABUSIVE_DEPTH);

        PolicySyntaxException e = assertThrows(PolicySyntaxException.class,
                () -> PolicyParser.parseExpression(expression));

        assertTrue(e.getMessage().contains("嵌套深度"), e.getMessage());
        assertTrue(e.getErrors().get(0).line() >= 1, "要能定位到出错位置供编辑器高亮");
    }

    @Test
    @DisplayName("深嵌套 not：unaryExpr 的自递归同样被拦（这条路径不经过括号）")
    void deepNotNestingIsASyntaxError() {
        String expression = "not ".repeat(ABUSIVE_DEPTH) + "true";

        PolicySyntaxException e = assertThrows(PolicySyntaxException.class,
                () -> PolicyParser.parseExpression(expression));

        assertTrue(e.getMessage().contains("嵌套深度"), e.getMessage());
    }

    @Test
    @DisplayName("深嵌套负号：primary 的自递归同样被拦")
    void deepUnaryMinusIsASyntaxError() {
        String expression = "-".repeat(ABUSIVE_DEPTH) + "1";

        PolicySyntaxException e = assertThrows(PolicySyntaxException.class,
                () -> PolicyParser.parseExpression(expression));

        assertTrue(e.getMessage().contains("嵌套深度"), e.getMessage());
    }

    @Test
    @DisplayName("正常深度的嵌套照常解析：上限不能紧到影响手写策略")
    void moderateNestingStillParses() {
        String expression = "(".repeat(20) + "subject.status == \"ACTIVE\"" + ")".repeat(20);

        Node node = assertDoesNotThrow(() -> PolicyParser.parseExpression(expression));

        assertTrue(PolicyEvaluator.evalCondition(node, new EvalContext(variables(), MAX_STEPS)));
    }

    @Test
    @DisplayName("超过墙钟时限：中断求值，报错说的是时限而不是步数")
    void wallClockDeadlineAbortsEvaluation() throws InterruptedException {
        Node node = PolicyParser.parseExpression("subject.status == \"ACTIVE\"");
        EvalContext ctx = new EvalContext(variables(), MAX_STEPS, 1L);
        Thread.sleep(5L);

        PolicyEvalException e = assertThrows(PolicyEvalException.class,
                () -> PolicyEvaluator.evalCondition(node, ctx));

        assertTrue(e.getMessage().contains("时限"), e.getMessage());
        assertTrue(e.toError().line() >= 1);
    }

    @Test
    @DisplayName("时限为 0 表示不限：两参构造与显式传 0 都不该因为耗时而中断")
    void zeroTimeoutMeansUnlimited() throws InterruptedException {
        Node node = PolicyParser.parseExpression("subject.status == \"ACTIVE\"");

        EvalContext legacy = new EvalContext(variables(), MAX_STEPS);
        EvalContext explicit = new EvalContext(variables(), MAX_STEPS, 0L);
        Thread.sleep(5L);

        assertTrue(PolicyEvaluator.evalCondition(node, legacy));
        assertTrue(PolicyEvaluator.evalCondition(node, explicit));
    }

    private static Map<String, Object> variables() {
        Map<String, Object> subject = new LinkedHashMap<>();
        subject.put("status", "ACTIVE");
        Map<String, Object> variables = new LinkedHashMap<>();
        variables.put("subject", subject);
        return variables;
    }
}