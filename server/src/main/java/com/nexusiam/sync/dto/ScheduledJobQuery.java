package com.nexusiam.sync.dto;

import com.nexusiam.common.api.PageQuery;
import io.swagger.v3.oas.annotations.media.Schema;
import lombok.Data;
import lombok.EqualsAndHashCode;

/**
 * 定时同步计划分页检索条件。
 */
@Data
@EqualsAndHashCode(callSuper = true)
@Schema(description = "定时同步计划检索条件")
public class ScheduledJobQuery extends PageQuery {

    @Schema(description = "任务类型，身份源同步固定为 ID_SOURCE_SYNC", defaultValue = "ID_SOURCE_SYNC")
    private String jobType;

    @Schema(description = "1=已武装（进程内有活跃的 CronTrigger），0=已解除")
    private Integer enabled;

    @Schema(description = "目标身份源 ID", example = "12")
    private Long targetId;

    @Schema(description = "仅返回存在失败记录的计划（fail_count > 0）")
    private Boolean hasFailure;
}
