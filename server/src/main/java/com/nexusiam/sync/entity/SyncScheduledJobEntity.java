package com.nexusiam.sync.entity;

import com.baomidou.mybatisplus.annotation.FieldFill;
import com.baomidou.mybatisplus.annotation.IdType;
import com.baomidou.mybatisplus.annotation.TableField;
import com.baomidou.mybatisplus.annotation.TableId;
import com.baomidou.mybatisplus.annotation.TableLogic;
import com.baomidou.mybatisplus.annotation.TableName;
import lombok.AllArgsConstructor;
import lombok.Builder;
import lombok.Data;
import lombok.NoArgsConstructor;

import java.time.LocalDateTime;

/**
 * 定时任务注册表（{@code nxi_scheduled_job}）。
 *
 * <p>同步调度器（{@code SyncScheduler}）把每一个已武装的 cron 触发器落一行，
 * 让运维能直接在库里看到「当前有哪些身份源被定时同步、下次什么时候跑、上次跑成什么样」，
 * 而不是只能翻日志。运行状态（last_run_* / run_count / fail_count / next_run_at）由调度器回写。</p>
 *
 * <p>字段名一律避开 MySQL 保留字：MyBatis-Plus 在列名与字段名不一致时会生成
 * {@code column AS field}，未加引号的保留字别名是硬语法错误（参见 SigningKeyEntity.keyUsage 的说明）。
 * 这里 {@code jobKey / jobType / jobParams / concurrentAllowed} 等均非保留字，无需额外注解。</p>
 */
@Data
@Builder
@NoArgsConstructor
@AllArgsConstructor
@TableName("nxi_scheduled_job")
public class SyncScheduledJobEntity {

    @TableId(value = "id", type = IdType.AUTO)
    private Long id;

    private Long tenantId;

    /** 调度键，身份源同步固定为 {@code ID_SOURCE_SYNC:{sourceId}}，租户内唯一 */
    private String jobKey;

    private String jobName;

    /** ID_SOURCE_SYNC / DYNAMIC_GROUP_REFRESH / ... */
    private String jobType;

    /** 作用对象，身份源同步场景为 nxi_id_source.id */
    private Long targetId;

    private String cronExpression;

    private Long fixedDelayMs;

    /** 触发参数（JSON 文本），身份源同步记录 sourceType 与同步模式 */
    private String jobParams;

    /** 1 表示允许并发执行；身份源同步恒为 0，由 Redis 同步锁兜底 */
    private Integer concurrentAllowed;

    private LocalDateTime lastRunAt;

    /** SUCCESS / FAILED / SKIPPED */
    private String lastRunStatus;

    private String lastRunMessage;

    private LocalDateTime nextRunAt;

    private Long runCount;

    private Long failCount;

    private Integer enabled;

    @TableField(fill = FieldFill.INSERT)
    private LocalDateTime createdAt;

    @TableField(fill = FieldFill.INSERT_UPDATE)
    private LocalDateTime updatedAt;

    @TableLogic
    private Integer deleted;
}
