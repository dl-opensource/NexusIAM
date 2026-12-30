package com.nexusiam.ueba.vo;

import io.swagger.v3.oas.annotations.media.Schema;
import lombok.Data;

import java.time.LocalDateTime;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/**
 * 告警态势统计。
 *
 * <p>安全控制台首屏要回答的是「现在有多少事要处理、都在哪一类上、我们处置得够不够快」，
 * 这三个问题各查一次库再让前端拼是不可接受的（首屏会打四次全表聚合）。
 * 这里一次算齐，并且带上 MTTR——没有处置时长指标的告警系统只能证明「检测到了」，
 * 证明不了「有人在管」。</p>
 */
@Data
@Schema(description = "告警态势统计")
public class AlertStatsVO {

    @Schema(description = "租户 ID")
    private Long tenantId;

    @Schema(description = "统计窗口起点")
    private LocalDateTime from;

    @Schema(description = "统计窗口终点")
    private LocalDateTime to;

    @Schema(description = "窗口内告警总数（精确值）")
    private long total;

    @Schema(description = "参与分布统计的告警条数；分布类指标基于最近若干条计算，总数与未归档数始终是精确值")
    private int sampleSize;

    @Schema(description = "窗口内告警数是否超过采样上限，为 true 时各分布与 MTTR 为近似值")
    private boolean sampled;

    @Schema(description = "未归档告警数（OPEN + ACKNOWLEDGED + INVESTIGATING）")
    private long openCount;

    @Schema(description = "未指派处置人的未归档告警数")
    private long unassignedCount;

    @Schema(description = "窗口内 CRITICAL 级告警数")
    private long criticalCount;

    @Schema(description = "窗口内 HIGH 级告警数")
    private long highCount;

    @Schema(description = "按状态分布")
    private Map<String, Long> byStatus = new LinkedHashMap<>();

    @Schema(description = "按严重度分布")
    private Map<String, Long> bySeverity = new LinkedHashMap<>();

    @Schema(description = "按检测类型分布，降序")
    private Map<String, Long> byDetectionType = new LinkedHashMap<>();

    @Schema(description = "告警最多的主体，降序，最多 10 个")
    private List<SubjectCount> topSubjects = new ArrayList<>();

    @Schema(description = "触发最多的规则，降序，最多 10 个")
    private List<RuleCount> topRules = new ArrayList<>();

    @Schema(description = "平均处置时长（分钟），仅统计已归档且已确认的告警")
    private Double meanMinutesToResolve;

    @Schema(description = "已归档告警中被判定为误报的占比 0-1，用于评估规则质量")
    private Double falsePositiveRate;

    @Schema(description = "通知失败的告警数")
    private long notifyFailedCount;

    /** 主体维度的告警计数。 */
    @Data
    @Schema(description = "主体告警计数")
    public static class SubjectCount {

        @Schema(description = "主体类型")
        private String subjectType;

        @Schema(description = "主体 ID")
        private Long subjectId;

        @Schema(description = "主体名称")
        private String subjectName;

        @Schema(description = "告警条数")
        private long count;
    }

    /** 规则维度的告警计数。 */
    @Data
    @Schema(description = "规则告警计数")
    public static class RuleCount {

        @Schema(description = "规则编码")
        private String ruleCode;

        @Schema(description = "检测类型中文名")
        private String detectionTypeLabel;

        @Schema(description = "告警条数")
        private long count;
    }
}
