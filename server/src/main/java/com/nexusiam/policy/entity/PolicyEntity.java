package com.nexusiam.policy.entity;

import com.baomidou.mybatisplus.annotation.FieldFill;
import com.baomidou.mybatisplus.annotation.IdType;
import com.baomidou.mybatisplus.annotation.TableField;
import com.baomidou.mybatisplus.annotation.TableId;
import com.baomidou.mybatisplus.annotation.TableLogic;
import com.baomidou.mybatisplus.annotation.TableName;
import lombok.Data;

import java.io.Serializable;
import java.time.LocalDateTime;

@Data
@TableName("nxi_policy")
public class PolicyEntity implements Serializable {

    @TableId(type = IdType.AUTO)
    private Long id;
    private Long tenantId;
    private String code;
    private String name;
    private String description;
    /** ACL / RBAC / ABAC / PBAC */
    private String model;
    /** DSL / JSON */
    private String definitionType;
    private String definition;
    private String definitionJson;
    private String resourceScope;
    private String actionScope;
    private Integer priority;
    /** ALLOW / DENY / STEP_UP */
    private String effectOnMatch;
    private String stepUpFactors;
    private Integer enabled;
    private Integer dryRun;
    private Integer currentVersion;
    private Integer systemBuiltin;

    @TableField(fill = FieldFill.INSERT)
    private LocalDateTime createdAt;
    @TableField(fill = FieldFill.INSERT_UPDATE)
    private LocalDateTime updatedAt;
    private String createdBy;
    private String updatedBy;

    @TableLogic
    private Integer deleted;
}
