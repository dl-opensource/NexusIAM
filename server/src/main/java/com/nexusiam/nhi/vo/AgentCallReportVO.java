package com.nexusiam.nhi.vo;

import io.swagger.v3.oas.annotations.media.Schema;
import lombok.Data;

import java.time.LocalDateTime;
import java.util.ArrayList;
import java.util.List;

/**
 * 单个 Agent 的调用画像报告。
 */
@Data
@Schema(description = "Agent 调用统计报告")
public class AgentCallReportVO {

    private Long agentId;
    private String agentRef;
    private String name;

    @Schema(description = "统计起始时间（含）")
    private LocalDateTime from;

    @Schema(description = "统计截止时间（不含）")
    private LocalDateTime to;

    @Schema(description = "统计窗口内的总览")
    private AgentCallStatVO overview;

    @Schema(description = "按天趋势，bucket 为 yyyy-MM-dd")
    private List<AgentCallStatVO> daily = new ArrayList<>();

    @Schema(description = "工具排行 Top N，bucket 为工具名")
    private List<AgentCallStatVO> topTools = new ArrayList<>();

    @Schema(description = "最近若干条调用明细，便于直接从统计下钻到证据")
    private List<AgentCallLogVO> recentCalls = new ArrayList<>();
}
