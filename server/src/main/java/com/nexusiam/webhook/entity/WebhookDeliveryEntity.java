package com.nexusiam.webhook.entity;

import com.baomidou.mybatisplus.annotation.FieldFill;
import com.baomidou.mybatisplus.annotation.IdType;
import com.baomidou.mybatisplus.annotation.TableField;
import com.baomidou.mybatisplus.annotation.TableId;
import com.baomidou.mybatisplus.annotation.TableName;
import lombok.Data;

import java.time.LocalDateTime;

/**
 * 投递记录表无 deleted / updated_at 列，实体只声明真实存在的字段。
 */
@Data
@TableName("nxi_webhook_delivery")
public class WebhookDeliveryEntity {

    @TableId(type = IdType.AUTO)
    private Long id;
    private Long tenantId;
    private Long webhookId;
    private String eventId;
    private String eventType;
    private Integer deliveryNo;
    private String requestPayload;
    private String requestHeaders;
    private Integer responseStatus;
    private String responseBody;
    private String signature;
    /** PENDING / SUCCESS / FAILED / DEAD / SKIPPED。DEAD = 用尽 retryMax，不再自动重试。 */
    private String status;
    private String errorMessage;
    private Integer durationMs;
    private LocalDateTime nextRetryAt;
    /**
     * 认领租约到期时刻。租约有效期内别的节点领不走这一行；到期后自动回到可见状态，
     * 因此领取后进程被杀不会让重试永久丢失。存量库不会自动获得这一列
     * （{@code CREATE TABLE IF NOT EXISTS} 整条跳过），由 {@code SchemaBootstrap} 按 schema DDL 补列。
     */
    private LocalDateTime lockedUntil;
    @TableField(fill = FieldFill.INSERT)
    private LocalDateTime createdAt;
}
