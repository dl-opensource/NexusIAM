package com.nexusiam.policy.engine;

import com.nexusiam.policy.dsl.PolicyValues;
import com.nexusiam.policy.dsl.ast.PolicyDocument;

import java.util.ArrayList;
import java.util.List;

/**
 * 编译后的可执行策略：数据库列（权威的范围/优先级/效果）+ 解析好的 AST。
 *
 * <p>约定：priority、effect_on_match、resource_scope、action_scope、step_up_factors、
 * dry_run、enabled 以 nxi_policy 的列为准；写入时由 Service 从 DSL/JSON 正文回填这些列，
 * 因此二者始终一致。DSL 独有的 riskThreshold / riskAction / subjectType 只存在于 document 中。</p>
 */
public record CompiledPolicy(
        Long id,
        Long tenantId,
        String code,
        String name,
        String model,
        String definitionType,
        int priority,
        String effect,
        List<String> resourcePatterns,
        List<String> actionPatterns,
        List<String> subjectTypes,
        List<String> resourceTypes,
        List<String> stepUpFactors,
        Integer riskThreshold,
        String riskAction,
        boolean dryRun,
        boolean builtin,
        Integer version,
        PolicyDocument document,
        String compileError) {

    public boolean valid() {
        return compileError == null && document != null;
    }

    public boolean isDeny() {
        return PolicyDocument.EFFECT_DENY.equalsIgnoreCase(effect);
    }

    public boolean isStepUp() {
        return PolicyDocument.EFFECT_STEP_UP.equalsIgnoreCase(effect);
    }

    /** 粗筛：资源 / 动作 / 主体类型 / 资源类型是否落在策略声明的范围内。 */
    public boolean matchesTarget(String resource, String action, String subjectType, String resourceType) {
        return matchesAnyPattern(resourcePatterns, resource)
                && matchesAnyPattern(actionPatterns, action)
                && matchesAnyPattern(subjectTypes, subjectType)
                && matchesAnyPattern(resourceTypes, resourceType);
    }

    private static boolean matchesAnyPattern(List<String> patterns, String value) {
        if (patterns == null || patterns.isEmpty() || isWildcardOnly(patterns)) {
            return true;
        }
        if (value == null || value.isBlank()) {
            return false;
        }
        for (String pattern : patterns) {
            if (pattern == null || pattern.isBlank() || "*".equals(pattern.trim())) {
                return true;
            }
            if (PolicyValues.glob(pattern.trim().toLowerCase(java.util.Locale.ROOT),
                    value.trim().toLowerCase(java.util.Locale.ROOT))) {
                return true;
            }
        }
        return false;
    }

    private static boolean isWildcardOnly(List<String> patterns) {
        for (String pattern : patterns) {
            if (pattern != null && !pattern.isBlank() && !"*".equals(pattern.trim())) {
                return false;
            }
        }
        return true;
    }

    /** 求值全部 when 子句（隐式 AND）。无条件即视为命中。 */
    public boolean matchesConditions(com.nexusiam.policy.dsl.EvalContext ctx) {
        if (document == null || !document.hasConditions()) {
            return true;
        }
        for (var clause : document.getWhenClauses()) {
            if (!com.nexusiam.policy.dsl.PolicyEvaluator.evalCondition(clause, ctx)) {
                return false;
            }
        }
        return true;
    }

    public static List<String> mergePatterns(String column, List<String> fromDocument) {
        List<String> patterns = new ArrayList<>();
        if (column != null && !column.isBlank()) {
            for (String part : column.split(",")) {
                if (!part.isBlank()) {
                    patterns.add(part.trim());
                }
            }
        }
        if (patterns.isEmpty() && fromDocument != null) {
            for (String part : fromDocument) {
                if (part != null && !part.isBlank()) {
                    patterns.add(part.trim());
                }
            }
        }
        return patterns;
    }

    public static List<String> splitColumn(String column) {
        List<String> values = new ArrayList<>();
        if (column == null || column.isBlank()) {
            return values;
        }
        for (String part : column.split(",")) {
            if (!part.isBlank()) {
                values.add(part.trim());
            }
        }
        return values;
    }
}
