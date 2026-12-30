package com.nexusiam.auth.oidc.vo;

import io.swagger.v3.oas.annotations.media.Schema;
import lombok.Builder;
import lombok.Data;

import java.time.LocalDateTime;
import java.util.List;

/**
 * 令牌与授权页顶部的概览。
 *
 * <p>四个维度一次给全：台账按状态、台账按授权类型、台账按天、流水按跳。
 * 分开成四个端点会让页面首屏发四次请求，而它们的时间窗与租户条件完全一致。</p>
 */
@Data
@Builder
@Schema(description = "OIDC 令牌概览")
public class OidcTokenStatsVO {

    @Schema(description = "统计窗口起点（含）")
    private LocalDateTime from;

    @Schema(description = "统计窗口终点（不含）")
    private LocalDateTime to;

    @Schema(description = "窗口内的授权总数")
    private Long totalRecords;

    @Schema(description = "其中仍处于可吊销状态的")
    private Long liveRecords;

    @Schema(description = "其中已被吊销的")
    private Long revokedRecords;

    @Schema(description = "窗口内的链路跳数")
    private Long totalEvents;

    @Schema(description = "其中失败或被拒的跳数")
    private Long failedEvents;

    @Schema(description = "按台账状态分组，bucket 是状态名")
    private List<OidcTokenStatVO> byStatus;

    @Schema(description = "按授权类型分组，bucket 是 grant_type")
    private List<OidcTokenStatVO> byGrantType;

    @Schema(description = "台账按天，bucket 是日期")
    private List<OidcTokenStatVO> dailyRecords;

    @Schema(description = "流水按跳分组，bucket 是 phase；失败数在 failureTotal")
    private List<OidcTokenStatVO> byPhase;

    @Schema(description = "流水按天，bucket 是日期；失败数在 failureTotal")
    private List<OidcTokenStatVO> dailyEvents;
}
