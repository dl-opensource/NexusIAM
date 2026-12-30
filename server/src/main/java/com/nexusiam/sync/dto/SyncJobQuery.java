package com.nexusiam.sync.dto;

import com.nexusiam.common.api.PageQuery;
import io.swagger.v3.oas.annotations.media.Schema;
import lombok.Data;
import lombok.EqualsAndHashCode;
import org.springframework.format.annotation.DateTimeFormat;

import java.time.LocalDateTime;

/**
 * 同步任务分页检索条件。
 *
 * <p>时间窗按 {@code started_at} 过滤，与列表默认的时间倒序一致，
 * 便于「看最近一小时失败的同步」这类排障场景。</p>
 */
@Data
@EqualsAndHashCode(callSuper = true)
@Schema(description = "同步任务分页检索条件")
public class SyncJobQuery extends PageQuery {

    @Schema(description = "按身份源过滤", example = "12")
    private Long idSourceId;

    @Schema(description = "RUNNING/SUCCESS/PARTIAL/FAILED/CANCELLED")
    private String status;

    @Schema(description = "FULL/INCREMENTAL")
    private String mode;

    @Schema(description = "INBOUND/OUTBOUND")
    private String direction;

    @Schema(description = "MANUAL/SCHEDULE/WEBHOOK")
    private String triggerType;

    @DateTimeFormat(iso = DateTimeFormat.ISO.DATE_TIME)
    @Schema(description = "开始时间（含），ISO-8601", example = "2026-01-01T00:00:00")
    private LocalDateTime from;

    @DateTimeFormat(iso = DateTimeFormat.ISO.DATE_TIME)
    @Schema(description = "结束时间（含），ISO-8601", example = "2026-01-31T23:59:59")
    private LocalDateTime to;

    @Schema(description = "只看有失败明细的任务（failed_count > 0）")
    private Boolean hasFailure;
}
