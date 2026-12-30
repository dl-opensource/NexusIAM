package com.nexusiam.sync.entity;

import com.baomidou.mybatisplus.annotation.IdType;
import com.baomidou.mybatisplus.annotation.TableId;
import com.baomidou.mybatisplus.annotation.TableName;
import lombok.AllArgsConstructor;
import lombok.Builder;
import lombok.Data;
import lombok.NoArgsConstructor;

import java.time.LocalDateTime;

/**
 * 同步任务。日志型表：无 updated_at / deleted / created_by 列，因此不加逻辑删除与更新填充。
 */
@Data
@Builder
@NoArgsConstructor
@AllArgsConstructor
@TableName("nxi_sync_job")
public class SyncJobEntity {

    @TableId(value = "id", type = IdType.AUTO)
    private Long id;

    private Long tenantId;
    private Long idSourceId;
    /** INBOUND/OUTBOUND */
    private String direction;
    /** FULL/INCREMENTAL */
    private String mode;
    /** MANUAL/SCHEDULE/WEBHOOK */
    private String triggerType;
    /** RUNNING/SUCCESS/PARTIAL/FAILED/CANCELLED */
    private String status;
    private Integer totalCount;
    private Integer createdCount;
    private Integer updatedCount;
    private Integer disabledCount;
    private Integer deletedCount;
    private Integer skippedCount;
    private Integer failedCount;
    private LocalDateTime startedAt;
    private LocalDateTime finishedAt;
    private Long durationMs;
    private String errorMessage;
    private String triggeredBy;
}
