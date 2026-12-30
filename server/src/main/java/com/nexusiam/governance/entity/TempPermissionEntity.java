package com.nexusiam.governance.entity;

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
 * 临时权限申请（JIT 时限授权）。
 *
 * <p>本表只是"工单"，真正生效的授权落在 {@code nxi_subject_role}（ROLE / PERMISSION）
 * 或 {@code nxi_policy}（RESOURCE）上；工单通过 {@code grant_ticket_id} / 策略编码
 * {@code JIT-<ticketNo>} 与真实授权双向关联，到期回收两条链路都会走。</p>
 */
@Data
@Builder
@NoArgsConstructor
@AllArgsConstructor
@TableName("nxi_temp_permission")
public class TempPermissionEntity {

    @TableId(value = "id", type = IdType.AUTO)
    private Long id;

    private Long tenantId;

    /** 工单号，全局唯一，同时作为 RESOURCE 型授权的策略编码后缀 */
    private String ticketNo;

    /** 发起人（可与被授权主体不同，支持代申请） */
    private Long applicantId;

    /** USER/SERVICE_ACCOUNT/AGENT */
    private String applicantType;

    /** 被授权主体类型：USER/GROUP/ORG/SERVICE_ACCOUNT/AGENT */
    private String subjectType;

    private Long subjectId;

    /** ROLE/PERMISSION/RESOURCE */
    private String grantType;

    private Long roleId;

    private Long permissionId;

    /** RESOURCE 型授权的资源标识，如 db:prod:orders */
    private String resource;

    /** RESOURCE 型授权的动作，如 read/write/export */
    private String action;

    private String reason;

    /** 申请时长（分钟），生效时刻起算 */
    private Integer durationMinutes;

    private LocalDateTime effectiveAt;

    private LocalDateTime expireAt;

    /** PENDING/APPROVED/REJECTED/ACTIVE/EXPIRED/REVOKED/CANCELLED */
    private String status;

    /** 命中的审批流定义 */
    private Long approvalFlowId;

    /** LOW/MEDIUM/HIGH/CRITICAL */
    private String riskLevel;

    /** 1 表示低风险自动通过，未经人工审批 */
    private Integer autoApproved;

    /** 1 表示已发送过到期前提醒，避免重复打扰 */
    private Integer notifiedBefore;

    private LocalDateTime revokedAt;

    private String revokeReason;

    @TableField(fill = FieldFill.INSERT)
    private LocalDateTime createdAt;

    @TableField(fill = FieldFill.INSERT_UPDATE)
    private LocalDateTime updatedAt;

    @TableLogic
    private Integer deleted;
}
