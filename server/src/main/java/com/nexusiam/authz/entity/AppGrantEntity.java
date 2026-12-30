package com.nexusiam.authz.entity;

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
 * 应用授权关系：哪些用户/组/角色/组织可以 SSO 到该应用。
 */
@Data
@Builder
@NoArgsConstructor
@AllArgsConstructor
@TableName("nxi_app_grant")
public class AppGrantEntity {

    @TableId(value = "id", type = IdType.AUTO)
    private Long id;

    private Long tenantId;
    private Long appId;

    /** USER/GROUP/ROLE/ORG */
    private String subjectType;

    private Long subjectId;

    /** 映射到应用内角色 */
    private String appRole;

    private LocalDateTime expireAt;

    @TableField(fill = FieldFill.INSERT)
    private LocalDateTime createdAt;

    @TableField(fill = FieldFill.INSERT)
    private String createdBy;

    @TableLogic
    private Integer deleted;
}
