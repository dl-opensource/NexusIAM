package com.nexusiam.ueba.support;

import com.nexusiam.ueba.entity.AlertRuleEntity;
import lombok.Builder;
import lombok.Data;

import java.time.LocalDateTime;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/**
 * 一次异常判定结果。
 *
 * <p>检测器只产出这个中间对象，不直接写告警表——因为「判定为异常」和「值得告警」是两件事：
 * 中间还要过冷却期抑制、规则启停、单次扫描限额这几道闸。把两者分开，
 * 检测逻辑就可以脱离数据库单测，也避免了检测器各自为政地重复实现抑制策略。</p>
 *
 * <p>{@link #evidence} 与 {@link #explainText} 是本模块的核心交付物：
 * 前者是机器可读的判定依据（观测值、基线值、阈值、偏离倍数、命中的审计记录），
 * 后者是同一件事的人类可读版本。安全管理员必须能在不看代码的情况下判断这是不是误报。</p>
 */
@Data
@Builder
public class AnomalyFinding {

    /**
     * 观测所属租户。
     *
     * <p>必须由检测器显式给出，不能从命中规则推断：平台内置规则（{@code RULE_*}）的
     * {@code tenant_id = 0}，一旦按规则取租户，所有由内置规则产生的告警都会被记到平台租户名下，
     * 租户管理员在自己的告警列表里一条都看不到——这是跨租户串数据，比漏报严重得多。</p>
     */
    private Long tenantId;

    /** 命中的规则，可能为 null（租户与平台都没有该检测类型的规则时不会产出 finding）。 */
    private AlertRuleEntity rule;

    /** 检测类型，取值见 {@link UebaConstants#DETECTION_TYPES}。 */
    private String detectionType;

    /** 严重度；未指定时继承规则上的 severity。 */
    private String severity;

    /** 告警标题，含主体与关键观测值。 */
    private String title;

    private String subjectType;
    private Long subjectId;
    private String subjectName;

    /** 关联的审计日志主键，落库到 {@code nxi_alert.related_audit_ids}（逗号分隔，超长截断）。 */
    @Builder.Default
    private List<Long> relatedAuditIds = new ArrayList<>();

    /** 机器可读的判定依据。 */
    @Builder.Default
    private Map<String, Object> evidence = new LinkedHashMap<>();

    /** 人类可读的异常解释。 */
    private String explainText;

    /** 观测发生时间，用于冷却期计算与告警排序。 */
    private LocalDateTime observedAt;

    /** 触发本次判定的来源 IP，落库到证据里，也是 BLOCK_IP 自动处置的对象。 */
    private String ip;

    /** 触发本次判定的地理位置展示名。 */
    private String geo;

    /**
     * 冷却期去重键。同一键在规则的 {@code cooldown_minutes} 内只会产生一条告警。
     * 默认按「规则 + 主体」去重；暴力破解按 IP 聚合时由检测器显式覆盖为「规则 + IP」。
     */
    private String dedupeKey;

    /** 证据写入的语法糖，保持链式调用可读。 */
    public AnomalyFinding put(String key, Object value) {
        if (key != null && value != null) {
            if (this.evidence == null) {
                this.evidence = new LinkedHashMap<>();
            }
            this.evidence.put(key, value);
        }
        return this;
    }

    /** 生效的严重度：finding 未显式指定时回落到规则配置。 */
    public String effectiveSeverity() {
        if (severity != null && !severity.isBlank()) {
            return severity.trim().toUpperCase();
        }
        if (rule != null && rule.getSeverity() != null && !rule.getSeverity().isBlank()) {
            return rule.getSeverity().trim().toUpperCase();
        }
        return UebaConstants.SEVERITY_MEDIUM;
    }

    /** 缺省去重键：规则编码 + 主体类型 + 主体标识。 */
    public String effectiveDedupeKey() {
        if (dedupeKey != null && !dedupeKey.isBlank()) {
            return dedupeKey;
        }
        String ruleCode = rule == null || rule.getCode() == null ? detectionType : rule.getCode();
        return ruleCode + "|" + (subjectType == null ? UebaConstants.SUBJECT_USER : subjectType)
                + "|" + (subjectId == null ? "-" : subjectId);
    }
}
