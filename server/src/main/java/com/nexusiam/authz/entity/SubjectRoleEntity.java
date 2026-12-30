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
 * 主体-角色绑定（用户/组/组织/服务账号/Agent）。
 */
@Data
@Builder
@NoArgsConstructor
@AllArgsConstructor
@TableName("nxi_subject_role")
public class SubjectRoleEntity {

    @TableId(value = "id", type = IdType.AUTO)
    private Long id;

    private Long tenantId;

    /** USER/GROUP/ORG/SERVICE_ACCOUNT/AGENT */
    private String subjectType;

    private Long subjectId;

    private Long roleId;

    /** 角色生效的组织范围，NULL 表示全租户生效 */
    private Long orgId;

    /** MANUAL/RULE/APPROVAL/SYNC */
    private String source;

    /** 来源审批单 */
    private Long grantTicketId;

    private LocalDateTime effectiveAt;

    /** 到期自动回收 */
    private LocalDateTime expireAt;

    /** ACTIVE/REVOKED */
    private String status;

    @TableField(fill = FieldFill.INSERT)
    private LocalDateTime createdAt;

    @TableField(fill = FieldFill.INSERT)
    private String createdBy;

    private LocalDateTime revokedAt;
    private String revokedBy;
    private String revokeReason;

    @TableLogic
    private Integer deleted;
}
