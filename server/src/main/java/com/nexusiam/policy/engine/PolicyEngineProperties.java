package com.nexusiam.policy.engine;

import lombok.Getter;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Component;

/**
 * 策略引擎运行参数。全部来自 application.yml 的 nexusiam.policy.engine.* 与 nexusiam.risk.*，
 * 均带默认值，缺省配置也能启动。
 */
@Getter
@Component
public class PolicyEngineProperties {

    public static final String EFFECT_ALLOW = "ALLOW";
    public static final String EFFECT_DENY = "DENY";
    public static final String EFFECT_STEP_UP = "STEP_UP";

    /** 本地策略缓存 TTL（秒） */
    @Value("${nexusiam.policy.engine.cache-seconds:60}")
    private int cacheSeconds;

    /** 单条策略 AST 求值步数上限，避免异常策略耗尽 PDP 资源 */
    @Value("${nexusiam.policy.engine.max-evaluation-steps:2000}")
    private int maxEvaluationSteps;

    /**
     * 单条策略求值的墙钟时限（毫秒），0 表示不限。
     *
     * <p>步数上限只统计<b>操作次数</b>：一次超大集合展开可能只增加一步却耗时数百毫秒。
     * 缺少该时限，PDP 的延迟没有上界，而它位于登录链路上。正常求值为亚毫秒级，
     * 1000ms 是安全余量，不影响任何正常策略。</p>
     */
    @Value("${nexusiam.policy.engine.evaluation-timeout-millis:1000}")
    private int evaluationTimeoutMillis;

    /** 是否落决策日志 */
    @Value("${nexusiam.policy.engine.decision-log-enabled:true}")
    private boolean decisionLogEnabled;

    /** 无策略命中时的默认效果，默认 DENY（默认安全） */
    @Value("${nexusiam.policy.engine.default-effect:DENY}")
    private String defaultEffect;

    /** 引擎兜底：风险分达到该值时把 ALLOW 降级为 STEP_UP */
    @Value("${nexusiam.policy.engine.risk-step-up-threshold:70}")
    private int riskStepUpThreshold;

    /** 引擎兜底：风险分达到该值时把 ALLOW 直接降级为 DENY */
    @Value("${nexusiam.policy.engine.risk-deny-threshold:90}")
    private int riskDenyThreshold;

    /** 引擎兜底开关：关闭后风险自适应完全交给 DSL 策略表达 */
    @Value("${nexusiam.policy.engine.risk-fallback-enabled:true}")
    private boolean riskFallbackEnabled;

    /** 引擎兜底：设备不合规时是否把 ALLOW 降级为 STEP_UP */
    @Value("${nexusiam.policy.engine.step-up-on-non-compliant-device:false}")
    private boolean stepUpOnNonCompliantDevice;

    /** 兜底降级为 STEP_UP 时要求的因子 */
    @Value("${nexusiam.policy.engine.default-step-up-factors:MFA}")
    private String defaultStepUpFactors;

    /** 登录链路总开关：关闭后认证流程完全不咨询 PDP，用于紧急摘除升级认证判定 */
    @Value("${nexusiam.policy.engine.login-step-up-enabled:true}")
    private boolean loginStepUpEnabled;

    /**
     * 登录链路策略求值失败（异常 / INDETERMINATE）时的取向。
     * 默认 true = 拒绝本次登录（安全优先：管理员配置了升级认证策略，引擎无法判定时放行
     * 等于策略静默失效，而登录是最不应「未判定即放行」的路径）；
     * 置 false 则放行并按普通登录继续（可用性优先，供不接受引擎故障阻断登录的部署使用）。
     *
     * <p><b>影响范围有限。</b>{@code LoginStepUpAdvisor.advise} 在求值之前先短路两次：
     * 总开关关闭、或租户没有能产出 STEP_UP 的策略，都直接返回「无需升级」。
     * 因此本开关只作用于「确实配置了升级策略、且引擎本次无法判定」的租户，
     * 未配策略的租户不受影响，不存在引擎短暂故障导致全站锁定的情形。</p>
     */
    @Value("${nexusiam.policy.engine.login-step-up-fail-closed:true}")
    private boolean loginStepUpFailClosed;

    public int safeCacheSeconds() {
        return cacheSeconds <= 0 ? 60 : cacheSeconds;
    }

    public int safeMaxSteps() {
        return maxEvaluationSteps <= 0 ? 2000 : maxEvaluationSteps;
    }

    /** 0 表示显式关闭时限，负数一律归零，避免配置错误变成立即超时。 */
    public int safeEvaluationTimeoutMillis() {
        return Math.max(0, evaluationTimeoutMillis);
    }

    public String safeDefaultEffect() {
        if (defaultEffect == null) {
            return EFFECT_DENY;
        }
        return switch (defaultEffect.trim().toUpperCase(java.util.Locale.ROOT)) {
            case EFFECT_ALLOW -> EFFECT_ALLOW;
            case EFFECT_STEP_UP -> EFFECT_STEP_UP;
            default -> EFFECT_DENY;
        };
    }

    public java.util.List<String> stepUpFactors() {
        java.util.List<String> factors = new java.util.ArrayList<>();
        if (defaultStepUpFactors != null) {
            for (String part : defaultStepUpFactors.split(",")) {
                if (!part.isBlank()) {
                    factors.add(part.trim());
                }
            }
        }
        return factors.isEmpty() ? java.util.List.of("MFA") : factors;
    }
}
