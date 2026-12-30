package com.nexusiam.template.entity;

import com.baomidou.mybatisplus.annotation.FieldFill;
import com.baomidou.mybatisplus.annotation.IdType;
import com.baomidou.mybatisplus.annotation.TableField;
import com.baomidou.mybatisplus.annotation.TableId;
import com.baomidou.mybatisplus.annotation.TableName;
import lombok.Data;

import java.time.LocalDateTime;

@Data
@TableName("nxi_msg_send_log")
public class MsgSendLogEntity {

    @TableId(type = IdType.AUTO)
    private Long id;
    private Long tenantId;
    private String channel;
    private String templateCode;
    private Long templateId;
    private String scene;
    private String locale;
    private String recipient;
    private String recipientName;
    private String subject;
    private String contentDigest;
    private String provider;
    private String providerMessageId;
    private String status;
    private Integer attemptCount;
    private String errorCode;
    private String errorMessage;
    private String variables;
    private String relatedEventId;
    private LocalDateTime sentAt;
    private LocalDateTime deliveredAt;
    private LocalDateTime readAt;
    @TableField(fill = FieldFill.INSERT)
    private LocalDateTime createdAt;
    @TableField(fill = FieldFill.INSERT_UPDATE)
    private LocalDateTime updatedAt;
}
