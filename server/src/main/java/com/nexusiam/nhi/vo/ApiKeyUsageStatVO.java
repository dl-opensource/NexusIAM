package com.nexusiam.nhi.vo;

import io.swagger.v3.oas.annotations.media.Schema;
import lombok.Data;

import java.time.LocalDateTime;

/**
 * API Key 用量统计行。同一结构复用于总览、按天趋势与热点路径三种聚合，
 * {@link #bucket} 的含义由调用场景决定（日期 / 路径 / key_id），由外层报告 VO 说明。
 */
@Data
@Schema(description = "API Key 用量统计")
public class ApiKeyUsageStatVO {

    @Schema(description = "聚合维度：日期(yyyy-MM-dd)、请求路径或 key_id")
    private String bucket;

    @Schema(description = "HTTP 方法，仅热点路径聚合返回")
    private String method;

    @Schema(description = "调用总次数")
    private Long totalCalls;

    @Schema(description = "放行次数")
    private Long allowedCalls;

    @Schema(description = "拒绝次数")
    private Long deniedCalls;

    @Schema(description = "被限流次数")
    private Long rateLimitedCalls;

    @Schema(description = "平均处理耗时（毫秒）")
    private Double avgDurationMs;

    @Schema(description = "最大处理耗时（毫秒）")
    private Long maxDurationMs;

    @Schema(description = "首次使用时间")
    private LocalDateTime firstUsedAt;

    @Schema(description = "最近使用时间")
    private LocalDateTime lastUsedAt;
}
