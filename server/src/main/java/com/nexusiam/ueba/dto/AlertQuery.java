package com.nexusiam.ueba.dto;

import com.nexusiam.common.api.PageQuery;
import io.swagger.v3.oas.annotations.media.Schema;
import lombok.Data;
import lombok.EqualsAndHashCode;

/**
 * 告警检索条件。
 *
 * <p>{@code from} / {@code to} 用字符串接收而不是 {@code LocalDateTime}：GET 查询参数与 POST
 * 请求体走的是两套不同的时间格式约定，让调用方去记这个差异没有意义，
 * 统一交给 {@code UebaTime} 宽松解析。</p>
 */
@Data
@EqualsAndHashCode(callSuper = true)
@Schema(description = "安全告警分页检索条件")
public class AlertQuery extends PageQuery {

    @Schema(description = "告警状态：OPEN/ACKNOWLEDGED/INVESTIGATING/RESOLVED/FALSE_POSITIVE/CLOSED")
    private String status;

    @Schema(description = "只看未归档的告警（OPEN + ACKNOWLEDGED + INVESTIGATING），与 status 同时给出时以 status 为准")
    private Boolean openOnly;

    @Schema(description = "严重度精确匹配：LOW/MEDIUM/HIGH/CRITICAL")
    private String severity;

    @Schema(description = "最低严重度，如 HIGH 表示只看 HIGH 与 CRITICAL")
    private String minSeverity;

    @Schema(description = "检测类型，如 BRUTE_FORCE / IMPOSSIBLE_TRAVEL")
    private String detectionType;

    @Schema(description = "规则编码")
    private String ruleCode;

    @Schema(description = "主体类型：USER/SERVICE_ACCOUNT/AGENT/IP")
    private String subjectType;

    @Schema(description = "主体 ID")
    private Long subjectId;

    @Schema(description = "处置人 ID")
    private Long assigneeId;

    @Schema(description = "只看尚未指派处置人的告警")
    private Boolean unassigned;

    @Schema(description = "通知状态：PENDING/SENT/PARTIAL/FAILED/SKIPPED")
    private String notifyStatus;

    @Schema(description = "创建时间下界，含；支持 yyyy-MM-dd[ HH:mm[:ss]] 与 ISO-8601")
    private String from;

    @Schema(description = "创建时间上界，含；只给日期时补到当天 23:59:59")
    private String to;
}
