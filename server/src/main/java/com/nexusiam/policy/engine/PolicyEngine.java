package com.nexusiam.policy.engine;

import com.nexusiam.authz.spi.AuthzDecision;
import com.nexusiam.authz.spi.AuthzRequest;
import com.nexusiam.authz.spi.AuthorizationQueryPort;
import com.nexusiam.authz.spi.PolicyDecisionPoint;
import com.nexusiam.common.api.BizException;
import com.nexusiam.common.api.ErrorCode;
import com.nexusiam.common.tenant.TenantContext;
import com.nexusiam.common.util.JsonUtils;
import com.nexusiam.policy.dsl.EvalContext;
import com.nexusiam.policy.dsl.PolicyEvaluator;
import com.nexusiam.policy.dsl.PolicyEvalException;
import com.nexusiam.policy.dsl.PolicyJsonConverter;
import com.nexusiam.policy.dsl.PolicyParser;
import com.nexusiam.policy.dsl.PolicySyntaxException;
import com.nexusiam.policy.dsl.PolicyValues;
import com.nexusiam.policy.dsl.ast.Node;
import com.nexusiam.policy.dsl.ast.PolicyDocument;
import com.nexusiam.policy.dto.PolicyDefinitionJson;
import com.nexusiam.policy.entity.PolicyEntity;
import jakarta.annotation.PostConstruct;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.stereotype.Service;

import java.util.ArrayList;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;

/**
 * 策略决策点（PDP）实现 —— NexusIAM 策略即代码引擎的核心。
 *
 * <p>求值语义：</p>
 * <ol>
 *   <li>加载「租户策略 + 平台级(tenant_id=0)策略」中 enabled=1 的部分，按 priority 升序；</li>
 *   <li>先用 resource_scope / action_scope / subjectType / resourceType 做通配符粗筛；</li>
 *   <li>再求值 DSL when 条件（多条子句隐式 AND），带步数上限；</li>
 *   <li><b>DENY 优先</b>：任一命中的 DENY 立即短路返回拒绝；ALLOW 命中后仍继续扫描，
 *       保证低优先级的 DENY 也能生效；</li>
 *   <li>命中 STEP_UP 或 ALLOW 但风险超阈值 → 降级为 STEP_UP 并返回 step_up_factors；</li>
 *   <li>dry_run=1 的策略只在 evaluationPath 中留痕，不影响结论（影子灰度）；</li>
 *   <li>没有任何策略命中 → 返回 default-effect（默认 DENY，符合默认安全）。</li>
 * </ol>
 */
@Slf4j
@Service
@RequiredArgsConstructor
public class PolicyEngine implements PolicyDecisionPoint {

    private final PolicyCache policyCache;
    private final PolicyEngineProperties properties;
    private final AuthzDecisionLogService decisionLogService;
    private final Optional<AuthorizationQueryPort> authorizationQueryPort;

    private VariableResolver variableResolver;

    @PostConstruct
    void init() {
        this.variableResolver = new VariableResolver(authorizationQueryPort);
        log.info("policy engine initialized: defaultEffect={}, maxSteps={}, cacheSeconds={}, rbacPort={}",
                properties.safeDefaultEffect(), properties.safeMaxSteps(), properties.safeCacheSeconds(),
                authorizationQueryPort.isPresent() ? "present" : "absent");
    }

    // ============================== SPI ==============================

    @Override
    public AuthzDecision evaluate(AuthzRequest request) {
        return decide(request, true).decision();
    }

    @Override
    public List<AuthzDecision> evaluateBatch(List<AuthzRequest> requests) {
        if (requests == null || requests.isEmpty()) {
            return Collections.emptyList();
        }
        List<AuthzDecision> decisions = new ArrayList<>(requests.size());
        for (AuthzRequest request : requests) {
            decisions.add(evaluate(request));
        }
        return decisions;
    }

    @Override
    public List<String> validatePolicy(String definition, String definitionType) {
        if (definition == null || definition.isBlank()) {
            return List.of("策略正文为空");
        }
        try {
            if (PolicyCompiler.TYPE_JSON.equalsIgnoreCase(definitionType)) {
                PolicyDefinitionJson json = JsonUtils.parse(definition, PolicyDefinitionJson.class);
                if (json == null) {
                    return List.of("definition 不是合法的结构化策略 JSON");
                }
                PolicyDocument doc = PolicyJsonConverter.toDocument(json);
                PolicyParser.parse(com.nexusiam.policy.dsl.DslRenderer.renderDocument(doc));
            } else {
                PolicyParser.parseProgram(definition);
            }
            return List.of();
        } catch (PolicySyntaxException e) {
            return e.getErrors().stream().map(com.nexusiam.policy.dsl.DslError::format).toList();
        } catch (BizException e) {
            return List.of(e.getMessage());
        } catch (Exception e) {
            return List.of("策略校验失败：" + e.getMessage());
        }
    }

    // ============================== 决策主链路 ==============================

    public PolicyDecisionResult decide(AuthzRequest request, boolean persist) {
        long startNanos = System.nanoTime();
        if (request == null) {
            return indeterminate(startNanos, "授权请求为空");
        }
        if (request.getTenantId() == null) {
            request.setTenantId(TenantContext.effectiveTenantId());
        }
        try {
            Map<String, Object> variables = variableResolver.resolve(request);
            List<CompiledPolicy> policies = policyCache.policiesFor(request.getTenantId());
            PolicyDecisionResult result = evaluateAll(request, variables, policies, startNanos, false, false);
            if (persist) {
                decisionLogService.recordAsync(request, result);
            }
            return result;
        } catch (Exception e) {
            log.error("policy decision failed: resource={}, action={}, err={}",
                    request.getResource(), request.getAction(), e.getMessage(), e);
            return indeterminate(startNanos, "策略引擎内部错误：" + e.getMessage());
        }
    }

    /**
     * 短路判定：本租户是否存在任何可能产出 STEP_UP 的策略。
     *
     * <p>认证链路对延迟敏感，而多数租户未配置升级认证策略；此处只读命中缓存的
     * 编译产物、不额外查库，避免无谓的变量解析与 DSL 求值。判定刻意保守——
     * 只要存在一条能走到 STEP_UP 的分支就返回 true：重复求值可接受，漏判升级要求不可接受。</p>
     */
    public boolean mayProduceStepUp(Long tenantId) {
        if (PolicyEngineProperties.EFFECT_STEP_UP.equals(properties.safeDefaultEffect())) {
            return true;
        }
        boolean allowPresent = false;
        for (CompiledPolicy policy : policyCache.policiesFor(tenantId)) {
            if (!policy.valid() || policy.dryRun()) {
                continue;
            }
            if (policy.isStepUp()) {
                return true;
            }
            // riskAction 非 DENY 时，风险超阈值会把命中策略降级为 STEP_UP
            if (policy.riskThreshold() != null
                    && !PolicyDocument.EFFECT_DENY.equalsIgnoreCase(policy.riskAction())) {
                return true;
            }
            if (PolicyDocument.EFFECT_ALLOW.equalsIgnoreCase(policy.effect())) {
                allowPresent = true;
            }
        }
        // 引擎风险兜底只在 ALLOW 分支上生效，没有 ALLOW 策略就产不出兜底 STEP_UP
        return allowPresent && properties.isRiskFallbackEnabled();
    }

    /**
     * 策略试跑：不落决策日志，可指定候选策略集合，可把影子策略当作生效策略，
     * 并返回完整变量快照。
     */
    public PolicyDecisionResult simulate(AuthzRequest request, List<CompiledPolicy> candidates,
                                         boolean treatDryRunAsActive, boolean includeVariables) {
        long startNanos = System.nanoTime();
        if (request == null) {
            return indeterminate(startNanos, "授权请求为空");
        }
        if (request.getTenantId() == null) {
            request.setTenantId(TenantContext.effectiveTenantId());
        }
        Map<String, Object> variables = variableResolver.resolve(request);
        List<CompiledPolicy> policies = candidates != null ? candidates
                : policyCache.policiesFor(request.getTenantId());
        PolicyDecisionResult result = evaluateAll(request, variables, policies, startNanos,
                treatDryRunAsActive, includeVariables);
        return result;
    }

    private PolicyDecisionResult evaluateAll(AuthzRequest request, Map<String, Object> variables,
                                             List<CompiledPolicy> policies, long startNanos,
                                             boolean treatDryRunAsActive, boolean includeVariables) {
        String resource = request.getResource();
        String action = request.getAction() == null || request.getAction().isBlank() ? "*" : request.getAction();
        String subjectType = request.getSubjectType();
        String resourceType = PolicyValues.asString(nested(variables, "resource", "type"));
        int riskScore = intValue(nested(variables, "environment", "riskScore"));
        Boolean deviceCompliant = PolicyValues.asBoolean(nested(variables, "environment", "deviceCompliant"));

        List<EvaluationTrace> traces = new ArrayList<>();
        CompiledPolicy allowPolicy = null;
        CompiledPolicy stepUpPolicy = null;
        List<String> stepUpFactors = new ArrayList<>();
        String stepUpDetail = null;
        int matchedCount = 0;

        for (CompiledPolicy policy : policies) {
            long policyStart = System.nanoTime();
            if (!policy.valid()) {
                traces.add(trace(policy, EvaluationTrace.COMPILE_ERROR, policy.compileError(), 0, policyStart));
                continue;
            }
            if (!policy.matchesTarget(resource, action, subjectType, resourceType)) {
                traces.add(trace(policy, EvaluationTrace.SCOPE_MISMATCH,
                        "范围粗筛未通过（resource=" + resource + ", action=" + action + "）", 0, policyStart));
                continue;
            }
            EvalContext ctx = new EvalContext(variables, properties.safeMaxSteps(),
                    properties.safeEvaluationTimeoutMillis());
            boolean conditionMatched;
            try {
                conditionMatched = policy.matchesConditions(ctx);
            } catch (PolicyEvalException e) {
                boolean stepLimit = e.getMessage() != null && e.getMessage().contains("步数");
                traces.add(new EvaluationTrace(policy.id(), policy.code(), policy.name(), policy.version(),
                        policy.priority(), policy.effect(), policy.model(), policy.dryRun(),
                        stepLimit ? EvaluationTrace.STEP_LIMIT : EvaluationTrace.EVAL_ERROR,
                        e.getMessage(), ctx.steps(), microsSince(policyStart)));
                /*
                 * 条件求值失败不能一律跳过：引擎的默认效果是 DENY，跳过一条策略等于把它从候选中删除。
                 * 删除一条 DENY 或 STEP_UP 策略后，剩下的 ALLOW 策略就会放行——「默认拒绝」在此
                 * 退化成「默认放行」，且 trace 里只留一行 EVAL_ERROR，事后无法看出结论是由一条
                 * 求值失败的策略让出的。因此非影子策略里只有 ALLOW 可以安全跳过（它本就不产生放行），
                 * DENY 与 STEP_UP 一律按「条件成立」继续走下面的效果分支。
                 */
                if (policy.dryRun() || PolicyDocument.EFFECT_ALLOW.equalsIgnoreCase(policy.effect())) {
                    continue;
                }
                conditionMatched = true;
            }
            if (!conditionMatched) {
                traces.add(trace(policy, EvaluationTrace.CONDITION_MISMATCH,
                        "when 条件不成立", ctx.steps(), policyStart));
                continue;
            }
            matchedCount++;

            String effect = policy.effect();
            List<String> factors = policy.stepUpFactors() == null
                    ? new ArrayList<>() : new ArrayList<>(policy.stepUpFactors());
            String detail = policy.document().hasConditions() ? "when 条件全部成立" : "无条件策略，范围命中即生效";

            if (policy.riskThreshold() != null && riskScore > policy.riskThreshold()) {
                if (PolicyDocument.EFFECT_DENY.equalsIgnoreCase(policy.riskAction())) {
                    effect = PolicyDocument.EFFECT_DENY;
                    detail = "风险分 " + riskScore + " 超过策略阈值 " + policy.riskThreshold() + "，按 riskAction 降级为 DENY";
                } else {
                    effect = PolicyDocument.EFFECT_STEP_UP;
                    if (factors.isEmpty()) {
                        factors = properties.stepUpFactors();
                    }
                    detail = "风险分 " + riskScore + " 超过策略阈值 " + policy.riskThreshold() + "，降级为 STEP_UP";
                }
            }

            if (policy.dryRun() && !treatDryRunAsActive) {
                traces.add(trace(policy, EvaluationTrace.SHADOW_ONLY,
                        "影子模式：假设效果为 " + effect + "（" + detail + "），不影响本次结论",
                        ctx.steps(), policyStart));
                continue;
            }

            if (PolicyDocument.EFFECT_DENY.equalsIgnoreCase(effect)) {
                traces.add(trace(policy, EvaluationTrace.APPLIED, detail, ctx.steps(), policyStart));
                AuthzDecision decision = build(request, AuthzDecision.Effect.DENY, List.of(), policy,
                        "策略[" + policy.code() + "] 命中 DENY：" + detail, riskScore, startNanos);
                return finish(decision, traces, request, policies.size(), matchedCount,
                        includeVariables, variables);
            }

            if (PolicyDocument.EFFECT_STEP_UP.equalsIgnoreCase(effect)) {
                if (stepUpPolicy == null) {
                    stepUpPolicy = policy;
                    stepUpFactors = factors;
                    stepUpDetail = detail;
                }
                traces.add(trace(policy, EvaluationTrace.APPLIED, detail, ctx.steps(), policyStart));
                continue;
            }

            if (allowPolicy == null) {
                allowPolicy = policy;
            }
            traces.add(trace(policy, EvaluationTrace.APPLIED, detail, ctx.steps(), policyStart));
        }

        AuthzDecision decision;
        if (stepUpPolicy != null) {
            decision = build(request, AuthzDecision.Effect.STEP_UP, stepUpFactors, stepUpPolicy,
                    "策略[" + stepUpPolicy.code() + "] 要求升级认证：" + stepUpDetail, riskScore, startNanos);
        } else if (allowPolicy != null) {
            decision = build(request, AuthzDecision.Effect.ALLOW, List.of(), allowPolicy,
                    "策略[" + allowPolicy.code() + "] 命中 ALLOW", riskScore, startNanos);
            decision = applyRiskFallback(decision, request, riskScore, deviceCompliant, traces, startNanos);
        } else {
            String defaultEffect = properties.safeDefaultEffect();
            AuthzDecision.Effect effect = PolicyEngineProperties.EFFECT_STEP_UP.equals(defaultEffect)
                    ? AuthzDecision.Effect.STEP_UP
                    : (PolicyEngineProperties.EFFECT_ALLOW.equals(defaultEffect)
                    ? AuthzDecision.Effect.ALLOW : AuthzDecision.Effect.DENY);
            List<String> factors = effect == AuthzDecision.Effect.STEP_UP ? properties.stepUpFactors() : List.of();
            decision = build(request, effect, factors, null,
                    "没有任何策略命中，按引擎默认效果 " + effect + " 处理（默认安全）", riskScore, startNanos);
        }
        return finish(decision, traces, request, policies.size(), matchedCount, includeVariables, variables);
    }

    /** 把结构化命中链渲染进 SPI 出参，并组装引擎内部完整结果。 */
    private PolicyDecisionResult finish(AuthzDecision decision, List<EvaluationTrace> traces, AuthzRequest request,
                                        int candidateCount, int matchedCount, boolean includeVariables,
                                        Map<String, Object> variables) {
        traces.add(summaryTrace(request, decision, candidateCount, matchedCount));
        List<String> path = new ArrayList<>(traces.size());
        for (EvaluationTrace trace : traces) {
            path.add(trace.toPathText());
        }
        decision.setEvaluationPath(path);
        return new PolicyDecisionResult(decision, List.copyOf(traces), request,
                includeVariables ? variables : null, candidateCount, matchedCount);
    }

    /**
     * 引擎层风险兜底：即便策略放行，风险分过高或设备不合规也要降级。
     * 阈值由 nexusiam.policy.engine.risk-* 配置，可整体关闭以完全交由 DSL 表达。
     */
    private AuthzDecision applyRiskFallback(AuthzDecision decision, AuthzRequest request, int riskScore,
                                            Boolean deviceCompliant, List<EvaluationTrace> traces, long startNanos) {
        if (!properties.isRiskFallbackEnabled()) {
            return decision;
        }
        String downgrade = null;
        if (riskScore >= properties.getRiskDenyThreshold()) {
            downgrade = PolicyDocument.EFFECT_DENY;
        } else if (riskScore >= properties.getRiskStepUpThreshold()) {
            downgrade = PolicyDocument.EFFECT_STEP_UP;
        } else if (Boolean.FALSE.equals(deviceCompliant) && properties.isStepUpOnNonCompliantDevice()) {
            downgrade = PolicyDocument.EFFECT_STEP_UP;
        }
        if (downgrade == null) {
            return decision;
        }
        String detail = PolicyDocument.EFFECT_DENY.equals(downgrade)
                ? "引擎风险兜底：riskScore=" + riskScore + " ≥ " + properties.getRiskDenyThreshold() + "，ALLOW 降级为 DENY"
                : (riskScore >= properties.getRiskStepUpThreshold()
                ? "引擎风险兜底：riskScore=" + riskScore + " ≥ " + properties.getRiskStepUpThreshold() + "，ALLOW 降级为 STEP_UP"
                : "引擎风险兜底：设备不合规(deviceCompliant=false)，ALLOW 降级为 STEP_UP");
        traces.add(new EvaluationTrace(decision.getMatchedPolicyId(), decision.getMatchedPolicyCode(),
                null, decision.getMatchedPolicyVersion(), null, downgrade, "ENGINE", false,
                EvaluationTrace.OVERRIDDEN, detail, 0, 0L));
        AuthzDecision.Effect effect = PolicyDocument.EFFECT_DENY.equals(downgrade)
                ? AuthzDecision.Effect.DENY : AuthzDecision.Effect.STEP_UP;
        List<String> factors = effect == AuthzDecision.Effect.STEP_UP ? properties.stepUpFactors() : List.of();
        return build(request, effect, factors, null,
                decision.getReason() + "；" + detail, riskScore, startNanos);
    }

    private AuthzDecision build(AuthzRequest request, AuthzDecision.Effect effect, List<String> factors,
                                CompiledPolicy matched, String reason, int riskScore, long startNanos) {
        return AuthzDecision.builder()
                .effect(effect)
                .stepUpFactors(factors == null ? new ArrayList<>() : new ArrayList<>(factors))
                .matchedPolicyId(matched == null ? null : matched.id())
                .matchedPolicyCode(matched == null ? null : matched.code())
                .matchedPolicyVersion(matched == null ? null : matched.version())
                .reason(reason)
                .evaluationPath(new ArrayList<>())
                .riskScore(riskScore)
                .durationMs(Math.max(0, (System.nanoTime() - startNanos) / 1_000_000L))
                .build();
    }

    private EvaluationTrace trace(CompiledPolicy policy, String outcome, String detail, int steps, long startNanos) {
        return new EvaluationTrace(policy.id(), policy.code(), policy.name(), policy.version(),
                policy.priority(), policy.effect(), policy.model(), policy.dryRun(),
                outcome, detail, steps, microsSince(startNanos));
    }

    /** 命中链首行摘要，前端直接展示拒绝原因。 */
    private EvaluationTrace summaryTrace(AuthzRequest request, AuthzDecision decision,
                                         int candidates, int matched) {
        String detail = "subject=" + request.getSubjectId()
                + " action=" + request.getAction()
                + " resource=" + request.getResource()
                + " riskScore=" + decision.getRiskScore()
                + " 候选策略=" + candidates
                + " 命中=" + matched
                + " 结论=" + decision.getEffect();
        return new EvaluationTrace(decision.getMatchedPolicyId(), decision.getMatchedPolicyCode(),
                "SUMMARY", decision.getMatchedPolicyVersion(), null,
                decision.getEffect().name(), "ENGINE", false, EvaluationTrace.APPLIED, detail, 0, 0L);
    }

    private PolicyDecisionResult indeterminate(long startNanos, String reason) {
        AuthzDecision decision = AuthzDecision.builder()
                .effect(AuthzDecision.Effect.INDETERMINATE)
                .reason(reason)
                .evaluationPath(List.of("INDETERMINATE : " + reason))
                .riskScore(0)
                .durationMs(Math.max(0, (System.nanoTime() - startNanos) / 1_000_000L))
                .build();
        return new PolicyDecisionResult(decision, List.of(), null, null, 0, 0);
    }

    private long microsSince(long startNanos) {
        return Math.max(0, (System.nanoTime() - startNanos) / 1_000L);
    }

    private Object nested(Map<String, Object> root, String namespace, String key) {
        Object scope = root == null ? null : root.get(namespace);
        if (scope instanceof Map<?, ?> map) {
            return map.get(key);
        }
        return null;
    }

    private int intValue(Object value) {
        Double number = PolicyValues.asNumber(value);
        return number == null ? 0 : number.intValue();
    }

    // ============================== 编译辅助 ==============================

    /** 编译一段策略正文（DSL 或 JSON），供试跑未保存的草稿策略使用。 */
    public CompiledPolicy compileDraft(String definition, String definitionType, String code) {
        boolean json = PolicyCompiler.TYPE_JSON.equalsIgnoreCase(definitionType);
        PolicyEntity entity = new PolicyEntity();
        entity.setCode(code == null || code.isBlank() ? "DRAFT" : code);
        entity.setName("试跑草稿策略");
        entity.setTenantId(TenantContext.effectiveTenantId());
        entity.setDefinitionType(json ? PolicyCompiler.TYPE_JSON : PolicyCompiler.TYPE_DSL);
        entity.setDefinition(definition);
        if (json) {
            entity.setDefinitionJson(definition);
        }
        entity.setPriority(0);
        entity.setEnabled(1);
        entity.setDryRun(0);
        entity.setCurrentVersion(0);
        return PolicyCompiler.compile(entity);
    }

    /** 引擎自检：确认默认效果与阈值配置自洽。 */
    public Map<String, Object> describe() {
        Map<String, Object> description = new LinkedHashMap<>();
        description.put("defaultEffect", properties.safeDefaultEffect());
        description.put("maxEvaluationSteps", properties.safeMaxSteps());
        description.put("evaluationTimeoutMillis", properties.safeEvaluationTimeoutMillis());
        description.put("cacheSeconds", properties.safeCacheSeconds());
        description.put("decisionLogEnabled", properties.isDecisionLogEnabled());
        description.put("riskFallbackEnabled", properties.isRiskFallbackEnabled());
        description.put("riskStepUpThreshold", properties.getRiskStepUpThreshold());
        description.put("riskDenyThreshold", properties.getRiskDenyThreshold());
        description.put("stepUpOnNonCompliantDevice", properties.isStepUpOnNonCompliantDevice());
        description.put("defaultStepUpFactors", properties.stepUpFactors());
        description.put("rbacPortPresent", authorizationQueryPort.isPresent());
        description.put("cache", policyCache.stats());
        return description;
    }

    /** 直接求值单个条件表达式，供可视化编辑器做条件预览。 */
    public boolean evaluateExpression(String expression, AuthzRequest request) {
        Node node;
        try {
            node = PolicyParser.parseExpression(expression);
        } catch (PolicySyntaxException e) {
            throw new BizException(ErrorCode.POLICY_PARSE_ERROR, e.getMessage());
        }
        Map<String, Object> variables = variableResolver.resolve(request);
        EvalContext ctx = new EvalContext(variables, properties.safeMaxSteps(),
                properties.safeEvaluationTimeoutMillis());
        try {
            return PolicyEvaluator.evalCondition(node, ctx);
        } catch (PolicyEvalException e) {
            throw new BizException(ErrorCode.POLICY_EVAL_ERROR, e.getMessage());
        }
    }
}
