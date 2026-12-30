package com.nexusiam.ueba.vo;

import io.swagger.v3.oas.annotations.media.Schema;
import lombok.Data;

import java.time.LocalDateTime;
import java.util.ArrayList;
import java.util.List;

/**
 * 单个主体的行为画像。
 *
 * <p>基线表是「一行一桶」的窄表，直接分页给前端会让管理员自己在多个维度之间拼图。
 * 这个 VO 把一个主体的常用时段、常用地点、常用设备、访问频率聚合成一屏能看完的画像，
 * 回答的正是需求文档里的那四个问题：登录时间、登录地点、使用设备、访问频率。</p>
 */
@Data
@Schema(description = "主体行为画像")
public class SubjectBehaviorVO {

    @Schema(description = "租户 ID")
    private Long tenantId;

    @Schema(description = "主体类型")
    private String subjectType;

    @Schema(description = "主体 ID")
    private Long subjectId;

    @Schema(description = "基线学习窗口（天）")
    private Integer windowDays;

    @Schema(description = "窗口内成功登录总次数")
    private Integer totalLogins;

    @Schema(description = "常用登录时段，按样本数降序")
    private List<BucketStat> usualHours = new ArrayList<>();

    @Schema(description = "常用登录地点，按样本数降序")
    private List<BucketStat> usualGeos = new ArrayList<>();

    @Schema(description = "常用设备，按样本数降序")
    private List<BucketStat> usualDevices = new ArrayList<>();

    @Schema(description = "常用访问资源，按样本数降序")
    private List<BucketStat> usualResources = new ArrayList<>();

    @Schema(description = "Agent 常用工具，按样本数降序；非 Agent 主体为空")
    private List<BucketStat> usualTools = new ArrayList<>();

    @Schema(description = "每日登录次数均值")
    private Double dailyLoginMean;

    @Schema(description = "每日登录次数标准差")
    private Double dailyLoginStddev;

    @Schema(description = "每日登录次数 95 分位")
    private Double dailyLoginP95;

    @Schema(description = "频率基线是否可用（样本量是否足够）")
    private boolean frequencyBaselineUsable;

    @Schema(description = "首次被观测到的时间")
    private LocalDateTime firstSeenAt;

    @Schema(description = "最近一次被观测到的时间")
    private LocalDateTime lastSeenAt;

    @Schema(description = "基线最近一次计算时间")
    private LocalDateTime computedAt;

    @Schema(description = "画像整体置信度 0-1")
    private Double confidence;

    /** 一个桶的统计摘要。 */
    @Data
    @Schema(description = "基线桶统计")
    public static class BucketStat {

        @Schema(description = "桶键原始值")
        private String bucketKey;

        @Schema(description = "桶键中文展示名")
        private String label;

        @Schema(description = "样本数")
        private Integer sampleCount;

        @Schema(description = "占比 0-1，即该桶样本数 / 该维度总样本数")
        private Double share;

        @Schema(description = "日均频次")
        private Double frequencyPerDay;

        @Schema(description = "首次出现时间")
        private LocalDateTime firstSeenAt;

        @Schema(description = "最近出现时间")
        private LocalDateTime lastSeenAt;

        @Schema(description = "该桶的基线置信度")
        private Double confidence;
    }
}
