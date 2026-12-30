package com.nexusiam.identity.entity;

import com.baomidou.mybatisplus.annotation.FieldFill;
import com.baomidou.mybatisplus.annotation.IdType;
import com.baomidou.mybatisplus.annotation.TableField;
import com.baomidou.mybatisplus.annotation.TableId;
import com.baomidou.mybatisplus.annotation.TableLogic;
import com.baomidou.mybatisplus.annotation.TableName;
import lombok.Data;

import java.time.LocalDateTime;

@Data
@TableName("nxi_user_group")
public class UserGroupEntity {

    @TableId(type = IdType.AUTO)
    private Long id;

    private Long tenantId;
    private String code;
    private String name;
    private String description;
    private String type;
    private String ruleExpression;
    private String ruleJson;
    private Integer refreshIntervalMinutes;
    private LocalDateTime lastSyncAt;
    private Integer memberCount;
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
