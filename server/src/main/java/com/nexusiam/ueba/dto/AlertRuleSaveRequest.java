package com.nexusiam.ueba.dto;

import io.swagger.v3.oas.annotations.media.Schema;
import jakarta.validation.constraints.Max;
import jakarta.validation.constraints.Min;
import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.Pattern;
import jakarta.validation.constraints.Size;
import lombok.Data;

import java.util.List;
import java.util.Map;

/**
 * 告警规则保存请求（创建与更新共用）。
 *
 * <p>{@code threshold} 用 {@code Map} 而不是拆成多个扁平字段：不同检测类型的阈值参数完全不同，
 * 扁平化会使请求体出现大量对多数规则无意义的可空字段，也无法在不改 DTO 的前提下新增检测类型。
 * 键名与语义在服务层按 {@code detectionType} 校验，非法键会被明确拒绝而不是静默忽略：
 * 阈值键名写错是这类规则最常见的失效原因，静默忽略会使规则完全不生效。</p>
 */
@Data
@Schema(description = "告警规则保存请求")
public class AlertRuleSaveRequest {

    @NotBlank(message = "规则编码不能为空")
    @Pattern(regexp = "^[A-Za-z0-9_.-]{1,64}$", message = "规则编码只允许字母、数字、下划线、点与中划线")
    @Schema(description = "租户内唯一编码；与平台内置规则同编码时表示覆盖平台默认", example = "RULE_BRUTE_FORCE")
    private String code;

    @NotBlank(message = "规则名称不能为空")
    @Size(max = 128, message = "规则名称最长 128 字符")
    private String name;

    @Size(max = 512, message = "规则描述最长 512 字符")
    private String description;

    @Pattern(regexp = "UEBA|THRESHOLD|PATTERN|COMPLIANCE", message = "规则分类非法")
    @Schema(description = "UEBA/THRESHOLD/PATTERN/COMPLIANCE", defaultValue = "UEBA")
    private String category;

    @NotBlank(message = "检测类型不能为空")
    @Pattern(regexp = "IMPOSSIBLE_TRAVEL|NEW_GEO|NEW_DEVICE|BRUTE_FORCE|ANOMALY_HOUR|FREQ_DEVIATION"
            + "|PRIVILEGE_ESCALATION|DORMANT_ACCOUNT|AGENT_ANOMALY|BULK_EXPORT|SESSION_HIJACK",
            message = "检测类型非法")
    @Schema(description = "检测类型，决定由哪个检测器执行", example = "BRUTE_FORCE")
    private String detectionType;

    @Schema(description = "触发条件的自然语言说明，原样展示给管理员；实际判据由 detectionType + threshold 决定")
    private String conditionExpr;

    @Schema(description = "阈值参数。可用键：userFailures/ipFailures/minSamples/sigma/dormantDays/"
            + "minDistanceKm/sensitiveRoles/grantCount/exportCount/exportRows/agentSigma")
    private Map<String, Object> threshold;

    @Min(value = 1, message = "判定窗口至少 1 分钟")
    @Max(value = 525600, message = "判定窗口最长 525600 分钟（一年）")
    @Schema(description = "判定窗口（分钟）", defaultValue = "60")
    private Integer windowMinutes;

    @Pattern(regexp = "LOW|MEDIUM|HIGH|CRITICAL", message = "严重度非法")
    @Schema(description = "LOW/MEDIUM/HIGH/CRITICAL", defaultValue = "MEDIUM")
    private String severity;

    @Size(max = 20, message = "通知渠道最多 20 个")
    @Schema(description = "通知渠道：EMAIL/WEBHOOK/SMS/DINGTALK/FEISHU/WECOM/INBOX",
            example = "[\"INBOX\",\"EMAIL\"]")
    private List<String> channels;

    @Schema(description = "指定收件人用户 ID；为空时按 notifyRoleCodes 展开")
    private List<Long> notifyUserIds;

    @Schema(description = "指定收件角色编码；为空时使用全局默认的告警接收角色")
    private List<String> notifyRoleCodes;

    @Schema(description = "WEBHOOK 渠道指向的订阅 ID；为空时走事件总线由订阅方自行匹配")
    private Long webhookId;

    @Pattern(regexp = "NONE|TERMINATE_SESSION|REQUIRE_MFA|DISABLE_USER|BLOCK_IP", message = "自动处置动作非法")
    @Schema(description = "NONE/TERMINATE_SESSION/REQUIRE_MFA/DISABLE_USER/BLOCK_IP", defaultValue = "NONE")
    private String autoAction;

    @Min(value = 0, message = "冷却窗口不能为负")
    @Max(value = 43200, message = "冷却窗口最长 43200 分钟（30 天）")
    @Schema(description = "同源告警抑制窗口（分钟），0 表示不抑制", defaultValue = "60")
    private Integer cooldownMinutes;

    @Schema(description = "是否生成 AI 解释", defaultValue = "true")
    private Boolean aiExplainEnabled;

    @Schema(description = "是否启用", defaultValue = "true")
    private Boolean enabled;

    @Pattern(regexp = "ACTIVE|DISABLED", message = "规则状态非法")
    @Schema(description = "ACTIVE/DISABLED", defaultValue = "ACTIVE")
    private String status;
}
