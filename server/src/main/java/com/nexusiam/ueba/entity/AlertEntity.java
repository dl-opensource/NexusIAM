package com.nexusiam.ueba.entity;

import com.baomidou.mybatisplus.annotation.FieldFill;
import com.baomidou.mybatisplus.annotation.IdType;
import com.baomidou.mybatisplus.annotation.TableField;
import com.baomidou.mybatisplus.annotation.TableId;
import com.baomidou.mybatisplus.annotation.TableName;
import lombok.Data;

import java.io.Serializable;
import java.time.LocalDateTime;

/**
 * 安全告警实例（{@code nxi_alert}）。
 *
 * <p>本表<b>没有</b>逻辑删除列，因此 {@code alert:delete} 执行的是物理删除。
 * 这是有意为之：告警的可追溯性由审计日志（{@code nxi_audit_log}，append-only + 哈希链）承担，
 * 处置动作本身会被记一条审计事件；告警表只保留「当前还需要人看的工单」，
 * 否则误报积累几年后这张表就没法用了。</p>
 *
 * <p>{@link #evidence} 是 JSON 列，存机器可读的判定依据（观测值、基线值、阈值、偏离倍数、
 * 命中的审计记录 ID）；{@link #explainText} 是同一件事的人类可读版本。两者都必须有值——
 * 「异常解释」是产品对 UEBA 的硬性要求，一条说不清自己为什么触发的告警等于没有告警。</p>
 */
@Data
@TableName("nxi_alert")
public class AlertEntity implements Serializable {

    @TableId(type = IdType.AUTO)
    private Long id;

    private Long tenantId;

    /** 告警编号，全局唯一，形如 {@code ALT-20260911-xxxxxxxx}，供人工在工单里引用。 */
    private String alertNo;

    private Long ruleId;

    private String ruleCode;

    private String title;

    /** 检测类型，取值见 {@code UebaConstants.DETECTION_TYPES}。 */
    private String detectionType;

    /** LOW / MEDIUM / HIGH / CRITICAL。 */
    private String severity;

    private String subjectType;

    private Long subjectId;

    private String subjectName;

    /** 关联的审计日志主键，逗号分隔。 */
    private String relatedAuditIds;

    /** 触发时从风险引擎取得的综合风险分，0-100。 */
    private Integer riskScore;

    /** 判定依据明细 JSON。 */
    private String evidence;

    /** 人类可读的异常解释。 */
    private String explainText;

    /** AI 生成的补充解释；规则关闭 ai_explain_enabled 或 AI 能力未装配时为空。 */
    private String aiExplanation;

    /** 实际执行的自动处置动作，未执行为空。 */
    private String autoActionTaken;

    /** OPEN / ACKNOWLEDGED / INVESTIGATING / RESOLVED / FALSE_POSITIVE / CLOSED。 */
    private String status;

    private Long assigneeId;

    private LocalDateTime acknowledgedAt;

    private LocalDateTime resolvedAt;

    private String resolutionNote;

    /** 实际通知成功的渠道，逗号分隔。 */
    private String notifiedChannels;

    /** PENDING / SENT / PARTIAL / FAILED / SKIPPED。 */
    private String notifyStatus;

    @TableField(fill = FieldFill.INSERT)
    private LocalDateTime createdAt;

    @TableField(fill = FieldFill.INSERT_UPDATE)
    private LocalDateTime updatedAt;
}
