package com.nexusiam.nhi.vo;

import io.swagger.v3.oas.annotations.media.Schema;
import lombok.Data;

import java.time.LocalDateTime;

/**
 * Agent 调用统计行。同一结构复用于单 Agent 总览、按天趋势、工具排行与租户 Agent 排行，
 * {@link #bucket} 的含义由调用场景决定（日期 / 工具名 / Agent 名称）。
 */
@Data
@Schema(description = "Agent 调用统计")
public class AgentCallStatVO {

    @Schema(description = "聚合维度：日期(yyyy-MM-dd)、工具名或 Agent 名称")
    private String bucket;

    @Schema(description = "Agent 主键，仅租户排行返回")
    private Long agentId;

    @Schema(description = "调用总次数")
    private Long totalCalls;

    @Schema(description = "放行次数")
    private Long allowedCalls;

    @Schema(description = "拒绝次数（含 STEP_UP 与待审批之外的所有非 ALLOW 裁决）")
    private Long deniedCalls;

    @Schema(description = "要求升级认证的次数")
    private Long stepUpCalls;

    @Schema(description = "要求人工审批的次数")
    private Long approvalRequiredCalls;

    @Schema(description = "执行成功次数")
    private Long successCalls;

    @Schema(description = "执行失败次数（ERROR/TIMEOUT）")
    private Long failedCalls;

    @Schema(description = "平均耗时（毫秒）")
    private Double avgDurationMs;

    @Schema(description = "最大耗时（毫秒）")
    private Long maxDurationMs;

    @Schema(description = "涉及的不同工具数")
    private Long distinctTools;

    @Schema(description = "代表的不同用户数")
    private Long distinctUsers;

    @Schema(description = "首次调用时间")
    private LocalDateTime firstCalledAt;

    @Schema(description = "最近调用时间")
    private LocalDateTime lastCalledAt;
}
