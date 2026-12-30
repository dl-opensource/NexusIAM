package com.nexusiam.sync.entity;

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
 * 身份同步出站推送的投递台账 {@code nxi_sync_push_delivery}。
 *
 * <p>与 {@code AppProvisioningDeliveryEntity} 同形的<b>运行产物</b>：没有 {@code deleted} /
 * {@code updated_at}，行要留着回答「当时推了什么、对端回了什么」，按保留期物理清理而不是软删。</p>
 *
 * <p>{@code nxi_sync_log} 的 FAIL 是审计（发生过什么），本表是队列（还欠什么）。
 * 只有前者时，一次下游抖动之后没有任何路径会把那一行再推一次。</p>
 */
@Data
@Builder
@NoArgsConstructor
@AllArgsConstructor
@TableName("nxi_sync_push_delivery")
public class SyncPushDeliveryEntity {

    @TableId(value = "id", type = IdType.AUTO)
    private Long id;

    private Long tenantId;
    private Long idSourceId;
    /** USER/ORG/USER_ORG/ROLE/PERMISSION/ROLE_PERMISSION，见 {@link com.nexusiam.sync.SyncConstants}。 */
    private String objectType;
    /** 只有 USER 有值（{@code nxi_user.id}），其余五类与 {@code nxi_sync_log} 同口径记 NULL。 */
    private Long objectId;
    private String externalId;
    private String objectName;
    /** 入队那一刻的载荷快照：{@code OutboundUser} / {@code OutboundObject} 的 JSON。 */
    private String requestBody;
    /** PENDING/SUCCESS/FAILED/DEAD/SKIPPED。 */
    private String status;
    private Integer attempts;
    /** 同步 SPI 只回失败原因文本、没有状态码，本列恒为 NULL。 */
    private Integer responseStatus;
    private String errorMessage;
    private Integer durationMs;
    private LocalDateTime nextRetryAt;
    private LocalDateTime lockedUntil;

    @TableField(fill = FieldFill.INSERT)
    private LocalDateTime createdAt;
}