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
 * 审批流定义。
 *
 * <p>{@code steps} / {@code matchConditions} / {@code autoApproveRules} 三列都是 MySQL JSON，
 * 这里按字符串承载、由服务层用 {@code JsonUtils} 序列化，避免引入额外的 TypeHandler：
 * 与 {@code PolicyEntity.definitionJson}、{@code MsgTemplateEntity.variables} 的做法一致。</p>
 */
@Data
@Builder
@NoArgsConstructor
@AllArgsConstructor
@TableName("nxi_approval_flow")
public class GovApprovalFlowEntity {

    @TableId(value = "id", type = IdType.AUTO)
    private Long id;

    private Long tenantId;

    private String code;
    private String name;

    /** TEMP_PERMISSION/ACCESS_REVIEW/ROLE_CHANGE */
    private String businessType;

    /** 命中条件 JSON：风险等级、授权类型、时长区间等，见 ApprovalMatchConditions */
    private String matchConditions;

    /** 审批节点数组 JSON，见 ApprovalStep */
    private String steps;

    /** 自动审批规则数组 JSON，见 AutoApproveRule */
    private String autoApproveRules;

    /** 单节点默认超时（分钟） */
    private Integer timeoutMinutes;

    /** REJECT/ESCALATE/AUTO_APPROVE */
    private String timeoutAction;

    /** 逗号分隔的通知渠道：INBOX,EMAIL,SMS,WEBHOOK */
    private String notifyChannels;

    /** 数字越小优先级越高 */
    private Integer priority;

    /** ACTIVE/DISABLED */
    private String status;

    @TableField(fill = FieldFill.INSERT)
    private LocalDateTime createdAt;

    @TableField(fill = FieldFill.INSERT_UPDATE)
    private LocalDateTime updatedAt;

    @TableLogic
    private Integer deleted;
}
