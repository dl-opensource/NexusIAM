package com.nexusiam.webhook.entity;

import com.baomidou.mybatisplus.annotation.FieldFill;
import com.baomidou.mybatisplus.annotation.IdType;
import com.baomidou.mybatisplus.annotation.TableField;
import com.baomidou.mybatisplus.annotation.TableId;
import com.baomidou.mybatisplus.annotation.TableLogic;
import com.baomidou.mybatisplus.annotation.TableName;
import lombok.Data;

import java.time.LocalDateTime;

@Data
@TableName("nxi_webhook")
public class WebhookEntity {

    @TableId(type = IdType.AUTO)
    private Long id;
    private Long tenantId;
    private String name;
    private String description;
    private String url;
    private String httpMethod;
    /** 订阅的事件类型，逗号分隔或 * */
    private String events;
    private String contentType;
    private String secretCipher;
    private String signatureAlgorithm;
    private String signatureHeader;
    private String headers;
    private Integer includeDetail;
    private String filterExpression;
    private Integer retryMax;
    private Integer retryBackoffSeconds;
    private Integer timeoutMs;
    private Integer rateLimitPerMinute;
    private String ipAllowList;
    private Integer enabled;
    private LocalDateTime lastDeliveryAt;
    private String lastDeliveryStatus;
    private Integer failureCount;
    private Integer autoDisabled;
    @TableField(fill = FieldFill.INSERT)
    private LocalDateTime createdAt;
    @TableField(fill = FieldFill.INSERT_UPDATE)
    private LocalDateTime updatedAt;
    @TableField(fill = FieldFill.INSERT)
    private String createdBy;
    @TableLogic
    private Integer deleted;
}
