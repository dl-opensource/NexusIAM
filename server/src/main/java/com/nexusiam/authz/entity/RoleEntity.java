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
 * 角色。支持继承（inherit_role_ids）与职责分离互斥（mutually_exclusive）。
 */
@Data
@Builder
@NoArgsConstructor
@AllArgsConstructor
@TableName("nxi_role")
public class RoleEntity {

    @TableId(value = "id", type = IdType.AUTO)
    private Long id;

    private Long tenantId;

    private String code;
    private String name;
    private String description;

    /** SYSTEM/CUSTOM/APP */
    private String type;

    /** TENANT/ORG/APP */
    private String scopeType;

    private Long scopeId;

    /**
     * 所属应用；{@code 0} 表示 IAM 平台自身，与 {@code tenant_id = 0} 表示平台级同一约定。
     *
     * <p>参与唯一键 {@code uk_role_code (tenant_id, app_id, code, …)}，所以列是
     * {@code NOT NULL DEFAULT 0} 而不是可空——MySQL 把多个 NULL 视为互不相同，
     * 可空的 app_id 会让平台角色编码可以无限重复。</p>
     */
    private Long appId;

    /** 继承的角色 ID，逗号分隔 */
    private String inheritRoleIds;

    /** 互斥角色（SoD 职责分离），逗号分隔的角色 ID 或角色编码 */
    private String mutuallyExclusive;

    /** 最大成员数，0 表示不限 */
    private Integer maxMembers;

    /** LOW/MEDIUM/HIGH/CRITICAL */
    private String riskLevel;

    /** 定期审查间隔（天），0 表示不审查 */
    private Integer reviewIntervalDays;

    /** 1 表示系统内置，不可删除 */
    private Integer systemBuiltin;

    /** ACTIVE/DISABLED */
    private String status;

    /** 上游身份源中的 ID，与 {@link #idSourceId} 组合定位一行 */
    private String externalId;

    private Long idSourceId;

    @TableField(fill = FieldFill.INSERT)
    private LocalDateTime createdAt;

    @TableField(fill = FieldFill.INSERT_UPDATE)
    private LocalDateTime updatedAt;

    @TableField(fill = FieldFill.INSERT)
    private String createdBy;

    @TableLogic
    private Integer deleted;
}
