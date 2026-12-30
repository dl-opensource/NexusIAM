package com.nexusiam.policy.engine;

import com.nexusiam.common.util.JsonUtils;
import com.nexusiam.policy.dsl.PolicyJsonConverter;
import com.nexusiam.policy.dsl.PolicyParser;
import com.nexusiam.policy.dsl.PolicySyntaxException;
import com.nexusiam.policy.dsl.ast.PolicyDocument;
import com.nexusiam.policy.dto.PolicyDefinitionJson;
import com.nexusiam.policy.entity.PolicyEntity;
import lombok.extern.slf4j.Slf4j;

import java.util.List;

/**
 * PolicyEntity → CompiledPolicy 的编译器。
 *
 * <p>编译失败不抛异常，而是把错误信息放进 {@link CompiledPolicy#compileError()}，
 * 使引擎在 evaluationPath 中如实呈现该策略编译失败，而不是让整个决策失败。</p>
 */
@Slf4j
public final class PolicyCompiler {

    public static final String TYPE_DSL = "DSL";
    public static final String TYPE_JSON = "JSON";

    private PolicyCompiler() {
    }

    public static CompiledPolicy compile(PolicyEntity entity) {
        PolicyDocument document = null;
        String error = null;
        try {
            document = parseDocument(entity);
        } catch (PolicySyntaxException e) {
            error = "策略语法错误：" + e.getMessage();
            log.warn("compile policy {}#{} failed: {}", entity.getTenantId(), entity.getCode(), e.getMessage());
        } catch (Exception e) {
            error = "策略解析失败：" + e.getMessage();
            log.warn("compile policy {}#{} error", entity.getCode(), e);
        }

        String effect = firstNonBlank(entity.getEffectOnMatch(),
                document == null ? null : document.getEffect(), PolicyDocument.EFFECT_ALLOW);
        int priority = entity.getPriority() != null ? entity.getPriority()
                : (document == null ? 100 : document.safePriority());

        List<String> stepUpFactors = CompiledPolicy.splitColumn(entity.getStepUpFactors());
        if (stepUpFactors.isEmpty() && document != null) {
            stepUpFactors = document.getStepUpFactors();
        }

        return new CompiledPolicy(
                entity.getId(),
                entity.getTenantId(),
                entity.getCode(),
                entity.getName(),
                entity.getModel(),
                resolveType(entity),
                priority,
                effect.toUpperCase(java.util.Locale.ROOT),
                CompiledPolicy.mergePatterns(entity.getResourceScope(),
                        document == null ? List.of() : document.getResources()),
                CompiledPolicy.mergePatterns(entity.getActionScope(),
                        document == null ? List.of() : document.getActions()),
                document == null ? List.of() : document.getSubjectTypes(),
                document == null ? List.of() : document.getResourceTypes(),
                stepUpFactors,
                document == null ? null : document.getRiskThreshold(),
                document == null ? PolicyDocument.EFFECT_STEP_UP
                        : firstNonBlank(document.getRiskAction(), PolicyDocument.EFFECT_STEP_UP),
                entity.getDryRun() != null && entity.getDryRun() == 1,
                entity.getSystemBuiltin() != null && entity.getSystemBuiltin() == 1,
                entity.getCurrentVersion(),
                document,
                error);
    }

    public static String resolveType(PolicyEntity entity) {
        String declared = entity.getDefinitionType();
        if (TYPE_JSON.equalsIgnoreCase(declared)) {
            return TYPE_JSON;
        }
        if (TYPE_DSL.equalsIgnoreCase(declared)) {
            return TYPE_DSL;
        }
        String definition = entity.getDefinition();
        if (definition != null && definition.trim().startsWith("{")) {
            return TYPE_JSON;
        }
        return TYPE_DSL;
    }

    /** 按 definition_type 解析出 PolicyDocument。JSON 定义优先读 definition_json 列。 */
    public static PolicyDocument parseDocument(PolicyEntity entity) {
        String type = resolveType(entity);
        if (TYPE_JSON.equals(type)) {
            PolicyDefinitionJson json = JsonUtils.parse(entity.getDefinitionJson(), PolicyDefinitionJson.class);
            if (json == null) {
                json = JsonUtils.parse(entity.getDefinition(), PolicyDefinitionJson.class);
            }
            if (json == null) {
                throw new PolicySyntaxException(com.nexusiam.policy.dsl.DslError.error(1, 1,
                        "definition_json 不是合法的结构化策略 JSON"));
            }
            return PolicyJsonConverter.toDocument(json);
        }
        String definition = entity.getDefinition();
        if (definition == null || definition.isBlank()) {
            throw new PolicySyntaxException(com.nexusiam.policy.dsl.DslError.error(1, 1, "策略正文为空"));
        }
        return PolicyParser.parse(definition);
    }

    private static String firstNonBlank(String... values) {
        for (String value : values) {
            if (value != null && !value.isBlank()) {
                return value;
            }
        }
        return null;
    }
}
