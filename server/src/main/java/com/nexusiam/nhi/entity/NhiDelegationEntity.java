package com.nexusiam.nhi.entity;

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
 * 权限委派 nxi_delegation：授权方（人或上游 Agent）把自身权限的一个子集临时交给受托方
 * （Agent / 服务账号 / 用户）代为行使。
 *
 * <p>{@link #scopeValues} 是申请的范围，{@link #effectiveScope} 是与授权方权限取交集后
 * 真正生效的范围 —— 两者分开存是为了留下"申请了什么 vs 批了什么"的可审计证据，
 * 而不是只保留最终结果。再委派时 {@link #parentDelegationId} 指向父委派，
 * 交集以父委派的 effectiveScope 为基准，因此链路只会越收越窄。</p>
 */
@Data
@Builder
@NoArgsConstructor
@AllArgsConstructor
@TableName("nxi_delegation")
public class NhiDelegationEntity {

    @TableId(value = "id", type = IdType.AUTO)
    private Long id;

    private Long tenantId;

    /** 对外委派标识，全局唯一 */
    private String delegationId;

    /** USER/SERVICE_ACCOUNT/AGENT */
    private String delegatorType;
    private Long delegatorId;

    /** USER/AGENT/SERVICE_ACCOUNT */
    private String delegateType;
    private Long delegateId;

    /** ROLE/PERMISSION/RESOURCE/TOOL */
    private String scopeType;

    /** 被授予的权限范围（不得超过授权方自身），JSON 字符串数组 */
    private String scopeValues;

    /** 实际生效范围（与授权方权限取交集后），JSON 字符串数组 */
    private String effectiveScope;

    private Integer chainDepth;

    /** 再委派时的父委派 */
    private String parentDelegationId;

    private Integer requireConfirmation;

    /** 最大可用次数，0 表示不限次 */
    private Integer maxUses;
    private Integer usedCount;

    private LocalDateTime effectiveAt;
    private LocalDateTime expireAt;

    private LocalDateTime revokedAt;
    private String revokedBy;
    private String revokeReason;

    /** ACTIVE/EXPIRED/REVOKED/SUSPENDED */
    private String status;

    @TableField(fill = FieldFill.INSERT)
    private LocalDateTime createdAt;

    @TableField(fill = FieldFill.INSERT_UPDATE)
    private LocalDateTime updatedAt;

    @TableLogic
    private Integer deleted;
}
