package com.nexusiam.ueba.vo;

import com.nexusiam.common.util.JsonUtils;
import com.nexusiam.ueba.entity.AlertEntity;
import com.nexusiam.ueba.support.UebaConstants;
import io.swagger.v3.oas.annotations.media.Schema;
import lombok.Data;

import java.time.LocalDateTime;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;

/**
 * 安全告警响应。
 *
 * <p>{@code evidence} 在库里是 JSON 字符串，直接返回会逼前端自己 {@code JSON.parse} 一个字符串字段，
 * 这里还原成结构化对象。同时补三个派生字段：{@code detectionTypeLabel}（中文检测名）、
 * {@code open}（是否未归档，前端列表要用它着色）、{@code nextStatuses}（当前状态还能流转到哪里，
 * 前端据此渲染可用的处置按钮，避免把状态机复制一份到前端去维护）。</p>
 */
@Data
@Schema(description = "安全告警")
public class AlertVO {

    @Schema(description = "主键")
    private Long id;

    @Schema(description = "租户 ID")
    private Long tenantId;

    @Schema(description = "告警编号，可在工单中直接引用")
    private String alertNo;

    @Schema(description = "命中的规则 ID")
    private Long ruleId;

    @Schema(description = "命中的规则编码")
    private String ruleCode;

    @Schema(description = "告警标题")
    private String title;

    @Schema(description = "检测类型")
    private String detectionType;

    @Schema(description = "检测类型中文名")
    private String detectionTypeLabel;

    @Schema(description = "严重度：LOW/MEDIUM/HIGH/CRITICAL")
    private String severity;

    @Schema(description = "主体类型")
    private String subjectType;

    @Schema(description = "主体 ID")
    private Long subjectId;

    @Schema(description = "主体名称")
    private String subjectName;

    @Schema(description = "关联的审计日志主键")
    private List<Long> relatedAuditIds = new ArrayList<>();

    @Schema(description = "触发时的综合风险分 0-100")
    private Integer riskScore;

    @Schema(description = "机器可读的判定依据：观测值、基线值、阈值、偏离倍数")
    private Map<String, Object> evidence;

    @Schema(description = "人类可读的异常解释")
    private String explainText;

    @Schema(description = "AI 生成的补充解释")
    private String aiExplanation;

    @Schema(description = "实际执行的自动处置动作")
    private String autoActionTaken;

    @Schema(description = "告警状态")
    private String status;

    @Schema(description = "是否尚未归档")
    private boolean open;

    @Schema(description = "当前状态允许流转到的状态")
    private List<String> nextStatuses = new ArrayList<>();

    @Schema(description = "处置人 ID")
    private Long assigneeId;

    @Schema(description = "确认时间")
    private LocalDateTime acknowledgedAt;

    @Schema(description = "归档时间")
    private LocalDateTime resolvedAt;

    @Schema(description = "处置备注")
    private String resolutionNote;

    @Schema(description = "实际通知成功的渠道")
    private List<String> notifiedChannels = new ArrayList<>();

    @Schema(description = "通知状态：PENDING/SENT/PARTIAL/FAILED/SKIPPED")
    private String notifyStatus;

    @Schema(description = "创建时间")
    private LocalDateTime createdAt;

    @Schema(description = "更新时间")
    private LocalDateTime updatedAt;

    public static AlertVO from(AlertEntity entity) {
        AlertVO vo = new AlertVO();
        vo.setId(entity.getId());
        vo.setTenantId(entity.getTenantId());
        vo.setAlertNo(entity.getAlertNo());
        vo.setRuleId(entity.getRuleId());
        vo.setRuleCode(entity.getRuleCode());
        vo.setTitle(entity.getTitle());
        vo.setDetectionType(entity.getDetectionType());
        vo.setDetectionTypeLabel(DetectionTypeVO.labelOf(entity.getDetectionType()));
        vo.setSeverity(entity.getSeverity());
        vo.setSubjectType(entity.getSubjectType());
        vo.setSubjectId(entity.getSubjectId());
        vo.setSubjectName(entity.getSubjectName());
        vo.setRelatedAuditIds(AlertRuleVO.splitLongs(entity.getRelatedAuditIds()));
        vo.setRiskScore(entity.getRiskScore());
        vo.setEvidence(JsonUtils.toMap(entity.getEvidence()));
        vo.setExplainText(entity.getExplainText());
        vo.setAiExplanation(entity.getAiExplanation());
        vo.setAutoActionTaken(entity.getAutoActionTaken());
        vo.setStatus(entity.getStatus());
        vo.setOpen(!UebaConstants.ALERT_TERMINAL_STATUSES.contains(
                entity.getStatus() == null ? "" : entity.getStatus().toUpperCase()));
        vo.setNextStatuses(UebaConstants.ALERT_TRANSITIONS.getOrDefault(
                entity.getStatus() == null ? UebaConstants.ALERT_OPEN : entity.getStatus().toUpperCase(),
                List.of()));
        vo.setAssigneeId(entity.getAssigneeId());
        vo.setAcknowledgedAt(entity.getAcknowledgedAt());
        vo.setResolvedAt(entity.getResolvedAt());
        vo.setResolutionNote(entity.getResolutionNote());
        vo.setNotifiedChannels(AlertRuleVO.split(entity.getNotifiedChannels()));
        vo.setNotifyStatus(entity.getNotifyStatus());
        vo.setCreatedAt(entity.getCreatedAt());
        vo.setUpdatedAt(entity.getUpdatedAt());
        return vo;
    }
}
