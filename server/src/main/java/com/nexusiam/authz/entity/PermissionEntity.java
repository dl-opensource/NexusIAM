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
 * 权限点（资源 + 操作）。
 */
@Data
@Builder
@NoArgsConstructor
@AllArgsConstructor
@TableName("nxi_permission")
public class PermissionEntity {

    @TableId(value = "id", type = IdType.AUTO)
    private Long id;

    private Long tenantId;

    /**
     * 所属应用；{@code 0} 表示 IAM 平台自身。
     *
     * <p>与 {@code tenant_id = 0} 表示平台级是同一条约定的第二维，读范围因此同样放宽成
     * 「平台 + 当前应用」。刻意不是 {@code null}：它参与唯一键 {@code uk_perm_code}，
     * 而 MySQL 把多个 NULL 视为互不相同，可空的 app_id 会让平台权限码可以无限重复。</p>
     */
    private Long appId;

    /** 权限编码，如 app:finance:approve */
    private String code;

    private String name;
    private String description;

    /** 资源类型 */
    private String resourceType;

    /** 资源匹配模式，支持通配 */
    private String resourcePattern;

    /** read/write/delete/approve/* */
    private String action;

    /** 权限所属模块，用于树形分组 */
    private String category;

    /** LOW/MEDIUM/HIGH/CRITICAL */
    private String riskLevel;

    /** 1 表示系统内置，不可编辑与删除 */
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

    @TableLogic
    private Integer deleted;
}
