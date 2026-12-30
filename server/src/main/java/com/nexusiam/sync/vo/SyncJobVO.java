package com.nexusiam.sync.vo;

import com.nexusiam.sync.SyncConstants;
import com.nexusiam.sync.entity.SyncJobEntity;
import io.swagger.v3.oas.annotations.media.Schema;
import lombok.Data;

import java.time.LocalDateTime;

/**
 * 同步任务视图，含全部计数器。
 *
 * <p>{@code nxi_sync_job} 是日志型表（无 updated_at / deleted），一次执行一行，
 * 因此这里不做逻辑删除过滤，只按 {@code tenant_id} 手工隔离。</p>
 */
@Data
@Schema(description = "同步任务")
public class SyncJobVO {

    private Long id;
    private Long tenantId;
    private Long idSourceId;

    @Schema(description = "身份源编码，便于列表页直接展示而不必再查一次")
    private String sourceCode;

    @Schema(description = "身份源名称")
    private String sourceName;

    @Schema(description = "身份源类型")
    private String sourceType;

    @Schema(description = "INBOUND/OUTBOUND")
    private String direction;

    @Schema(description = "FULL/INCREMENTAL")
    private String mode;

    @Schema(description = "MANUAL/SCHEDULE/WEBHOOK")
    private String triggerType;

    @Schema(description = "RUNNING/SUCCESS/PARTIAL/FAILED/CANCELLED")
    private String status;

    @Schema(description = "是否仍在运行")
    private boolean running;

    @Schema(description = "源侧读取到的对象总数")
    private Integer totalCount;

    private Integer createdCount;
    private Integer updatedCount;
    private Integer disabledCount;
    private Integer deletedCount;
    private Integer skippedCount;
    private Integer failedCount;

    @Schema(description = "写入 nxi_sync_log 的明细条数，用于判断是否需要展开日志")
    private Long logCount;

    private LocalDateTime startedAt;
    private LocalDateTime finishedAt;
    private Long durationMs;
    private String errorMessage;
    private String triggeredBy;

    public static SyncJobVO from(SyncJobEntity entity) {
        if (entity == null) {
            return null;
        }
        SyncJobVO vo = new SyncJobVO();
        vo.setId(entity.getId());
        vo.setTenantId(entity.getTenantId());
        vo.setIdSourceId(entity.getIdSourceId());
        vo.setDirection(entity.getDirection());
        vo.setMode(entity.getMode());
        vo.setTriggerType(entity.getTriggerType());
        vo.setStatus(entity.getStatus());
        vo.setRunning(SyncConstants.JOB_RUNNING.equalsIgnoreCase(entity.getStatus()));
        vo.setTotalCount(entity.getTotalCount());
        vo.setCreatedCount(entity.getCreatedCount());
        vo.setUpdatedCount(entity.getUpdatedCount());
        vo.setDisabledCount(entity.getDisabledCount());
        vo.setDeletedCount(entity.getDeletedCount());
        vo.setSkippedCount(entity.getSkippedCount());
        vo.setFailedCount(entity.getFailedCount());
        vo.setStartedAt(entity.getStartedAt());
        vo.setFinishedAt(entity.getFinishedAt());
        vo.setDurationMs(entity.getDurationMs());
        vo.setErrorMessage(entity.getErrorMessage());
        vo.setTriggeredBy(entity.getTriggeredBy());
        return vo;
    }
}
