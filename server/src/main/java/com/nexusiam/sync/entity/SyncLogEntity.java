package com.nexusiam.sync.entity;

import com.baomidou.mybatisplus.annotation.FieldFill;
import com.baomidou.mybatisplus.annotation.IdType;
import com.baomidou.mybatisplus.annotation.TableField;
import com.baomidou.mybatisplus.annotation.TableId;
import com.baomidou.mybatisplus.annotation.TableName;
import lombok.AllArgsConstructor;
import lombok.Builder;
import lombok.Data;
import lombok.NoArgsConstructor;

import java.time.LocalDateTime;

/**
 * 同步明细日志，用于追溯"某个用户为什么被禁用/删除"。
 * 日志型表：仅有 created_at，无 updated_at / deleted / created_by。
 */
@Data
@Builder
@NoArgsConstructor
@AllArgsConstructor
@TableName("nxi_sync_log")
public class SyncLogEntity {

    @TableId(value = "id", type = IdType.AUTO)
    private Long id;

    private Long tenantId;
    private Long syncJobId;
    private Long idSourceId;
    /** CREATE/UPDATE/DISABLE/DELETE/SKIP/FAIL */
    private String action;
    /** USER/ORG */
    private String objectType;
    private Long objectId;
    private String externalId;
    private String objectName;
    private String reason;
    /** 字段级变更前后值（JSON 文本） */
    private String diff;

    @TableField(fill = FieldFill.INSERT)
    private LocalDateTime createdAt;
}
