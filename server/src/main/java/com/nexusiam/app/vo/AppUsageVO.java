package com.nexusiam.app.vo;

import io.swagger.v3.oas.annotations.media.Schema;
import lombok.Data;

import java.util.List;
import java.util.Map;

@Data
@Schema(description = "单个应用的用量快照：限流额度 + 审计事件聚合")
public class AppUsageVO {

    private Long appId;

    private String code;

    private String name;

    private String clientId;

    private String protocol;

    @Schema(description = "统计窗口天数", example = "7")
    private Integer days;

    @Schema(description = "窗口起始时刻（含），ISO-8601 本地时间")
    private String from;

    @Schema(description = "配置的每分钟请求上限，0 表示不限")
    private Integer rateLimitRpm;

    @Schema(description = "当前这一分钟已计数。上限为 0（不限）时仍然是真实计数——不限不等于没流量")
    private Long rateLimitUsed;

    @Schema(description = "窗口内归属本应用的审计事件总数")
    private Long totalEvents;

    @Schema(description = "按事件类型聚合，计数降序")
    private Map<String, Long> byEventType;

    @Schema(description = "按结果聚合（SUCCESS/FAILURE/DENIED），计数降序")
    private Map<String, Long> byResult;

    @Schema(description = "按天聚合，时间升序且补齐没有事件的日子为 0——趋势图不该把空闲日跳过")
    private List<DailyPoint> daily;

    @Data
    @Schema(description = "一天的事件数")
    public static class DailyPoint {

        @Schema(description = "日期 yyyy-MM-dd", example = "2026-12-28")
        private String date;

        private Long count;
    }
}