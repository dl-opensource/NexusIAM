package com.nexusiam.sync.vo;

import com.nexusiam.common.util.JsonUtils;
import com.nexusiam.sync.entity.SyncScheduledJobEntity;
import io.swagger.v3.oas.annotations.media.Schema;
import lombok.Data;

import java.time.LocalDateTime;
import java.util.Map;

/**
 * 定时同步计划视图。
 *
 * <p>{@code armed} 表示当前进程内存里确实挂着一个活跃的 {@code CronTrigger}；
 * {@code enabled} 只是库里的标记位。两者不一致说明「进程重启后没重新武装成功」，
 * 是需要告警的运维信号，所以两个字段都返回。</p>
 */
@Data
@Schema(description = "定时同步计划")
public class ScheduledJobVO {

    private Long id;
    private Long tenantId;

    @Schema(description = "调度键，格式 ID_SOURCE_SYNC:{sourceId}")
    private String jobKey;

    private String jobName;

    @Schema(description = "任务类型，身份源同步固定为 ID_SOURCE_SYNC")
    private String jobType;

    @Schema(description = "目标身份源 ID")
    private Long targetId;

    @Schema(description = "身份源编码，便于列表页展示")
    private String sourceCode;

    @Schema(description = "身份源名称")
    private String sourceName;

    private String cronExpression;
    private Long fixedDelayMs;

    @Schema(description = "触发参数")
    private Map<String, Object> jobParams;

    @Schema(description = "是否允许并发执行；身份源同步恒为 false，由 Redis 同步锁兜底")
    private Boolean concurrentAllowed;

    private LocalDateTime lastRunAt;

    @Schema(description = "SUCCESS/FAILED/SKIPPED")
    private String lastRunStatus;

    private String lastRunMessage;
    private LocalDateTime nextRunAt;
    private Long runCount;
    private Long failCount;

    @Schema(description = "库里的启用标记")
    private boolean enabled;

    @Schema(description = "当前进程内是否真的挂着活跃的 CronTrigger")
    private boolean armed;

    private LocalDateTime createdAt;
    private LocalDateTime updatedAt;

    public static ScheduledJobVO from(SyncScheduledJobEntity entity) {
        if (entity == null) {
            return null;
        }
        ScheduledJobVO vo = new ScheduledJobVO();
        vo.setId(entity.getId());
        vo.setTenantId(entity.getTenantId());
        vo.setJobKey(entity.getJobKey());
        vo.setJobName(entity.getJobName());
        vo.setJobType(entity.getJobType());
        vo.setTargetId(entity.getTargetId());
        vo.setCronExpression(entity.getCronExpression());
        vo.setFixedDelayMs(entity.getFixedDelayMs());
        vo.setJobParams(JsonUtils.toMap(entity.getJobParams()));
        vo.setConcurrentAllowed(entity.getConcurrentAllowed() != null && entity.getConcurrentAllowed() != 0);
        vo.setLastRunAt(entity.getLastRunAt());
        vo.setLastRunStatus(entity.getLastRunStatus());
        vo.setLastRunMessage(entity.getLastRunMessage());
        vo.setNextRunAt(entity.getNextRunAt());
        vo.setRunCount(entity.getRunCount());
        vo.setFailCount(entity.getFailCount());
        vo.setEnabled(entity.getEnabled() != null && entity.getEnabled() != 0);
        vo.setCreatedAt(entity.getCreatedAt());
        vo.setUpdatedAt(entity.getUpdatedAt());
        return vo;
    }
}
