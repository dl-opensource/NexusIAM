package com.nexusiam.authz.entity;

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
 * 角色-权限绑定。effect=DENY 的绑定用于显式收敛权限，不参与权限码展开。
 */
@Data
@Builder
@NoArgsConstructor
@AllArgsConstructor
@TableName("nxi_role_permission")
public class RolePermissionEntity {

    @TableId(value = "id", type = IdType.AUTO)
    private Long id;

    private Long tenantId;
    private Long roleId;
    private Long permissionId;

    /** ALLOW/DENY */
    private String effect;

    /** ABAC 条件表达式 */
    private String conditionExpr;

    @TableField(fill = FieldFill.INSERT)
    private LocalDateTime createdAt;
}
