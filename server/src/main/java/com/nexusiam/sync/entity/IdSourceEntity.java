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
 * 身份源。config / field_mapping / merge_fields / reverse_push_config 均为 JSON 文本，
 * 其中连接凭据字段由 DataCryptoService 加密后落库。
 */
@Data
@Builder
@NoArgsConstructor
@AllArgsConstructor
@TableName("nxi_id_source")
public class IdSourceEntity {

    @TableId(value = "id", type = IdType.AUTO)
    private Long id;

    private Long tenantId;
    private String code;
    private String name;
    /** LDAP/AD/DINGTALK/FEISHU/WECOM/SCIM/CSV/DATABASE */
    private String type;
    /** INBOUND/OUTBOUND/BIDIRECTIONAL */
    private String direction;
    /**
     * 同步数据分类，逗号分隔的 {@code SyncConstants.OBJECT_*} 取值。
     * {@code null} / 空 = 不按分类过滤，沿用连接器能力全部同步（与本列新增前一致）。
     */
    private String dataTypes;
    private String config;
    private String fieldMapping;
    /** FULL/INCREMENTAL/REALTIME */
    private String syncMode;
    /** SOURCE_WINS/IAM_WINS/FIELD_MERGE */
    private String conflictStrategy;
    private String mergeFields;
    private String cronExpression;
    private Integer autoCreateUser;
    private Integer autoDisableUser;
    private Integer autoDeleteUser;
    private Long targetOrgId;
    /** 角色/权限点同步的落地应用；null 表示平台级（app_id = 0） */
    private Long targetAppId;
    private Integer reversePushEnabled;
    private String reversePushConfig;
    private String webhookSecret;
    private LocalDateTime lastSyncAt;
    private String lastSyncStatus;
    private String status;

    @TableField(fill = FieldFill.INSERT)
    private LocalDateTime createdAt;

    @TableField(fill = FieldFill.INSERT_UPDATE)
    private LocalDateTime updatedAt;

    @TableField(fill = FieldFill.INSERT)
    private String createdBy;

    @TableLogic
    private Integer deleted;
}
