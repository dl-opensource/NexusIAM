package com.nexusiam.policy.dsl.ast;

import lombok.Data;

import java.util.ArrayList;
import java.util.List;

/**
 * 一条解析完成的策略。与 nxi_policy 表的列一一映射，
 * 同时也是 JSON 结构化策略与 DSL 文本互转的中间表示。
 */
@Data
public class PolicyDocument {

    public static final String EFFECT_ALLOW = "ALLOW";
    public static final String EFFECT_DENY = "DENY";
    public static final String EFFECT_STEP_UP = "STEP_UP";

    private String name;
    private String description;
    private String effect = EFFECT_ALLOW;
    private Integer priority = 100;

    private List<String> resources = new ArrayList<>();
    private List<String> actions = new ArrayList<>();
    private List<String> subjectTypes = new ArrayList<>();
    private List<String> resourceTypes = new ArrayList<>();

    private List<String> stepUpFactors = new ArrayList<>();
    private String obligation;

    /** 风险自适应：riskScore 超过该阈值即触发 riskAction 降级 */
    private Integer riskThreshold;
    /** DENY / STEP_UP */
    private String riskAction = EFFECT_STEP_UP;

    private Boolean dryRun;
    private Boolean enabled;

    /** 多条 when 子句之间默认 AND */
    private List<Node> whenClauses = new ArrayList<>();

    private int line = 1;
    private int column = 1;

    public boolean hasConditions() {
        return whenClauses != null && !whenClauses.isEmpty();
    }

    public String safeEffect() {
        return effect == null ? EFFECT_ALLOW : effect;
    }

    public int safePriority() {
        return priority == null ? 100 : priority;
    }
}
