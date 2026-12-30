package com.nexusiam.notify.impl.entity;

import com.baomidou.mybatisplus.annotation.FieldFill;
import com.baomidou.mybatisplus.annotation.IdType;
import com.baomidou.mybatisplus.annotation.TableField;
import com.baomidou.mybatisplus.annotation.TableId;
import com.baomidou.mybatisplus.annotation.TableLogic;
import com.baomidou.mybatisplus.annotation.TableName;
import lombok.Data;

import java.time.LocalDateTime;

/**
 * 站内信。表无 updated_at 列，实体只声明真实存在的字段。
 */
@Data
@TableName("nxi_inbox_message")
public class InboxMessageEntity {

    @TableId(type = IdType.AUTO)
    private Long id;
    private Long tenantId;
    private Long userId;
    private String category;
    private String title;
    private String content;
    private String level;
    private String linkUrl;
    private String bizType;
    private String bizId;
    private Integer readFlag;
    private LocalDateTime readAt;
    private Long sendLogId;
    @TableField(fill = FieldFill.INSERT)
    private LocalDateTime createdAt;
    @TableLogic
    private Integer deleted;
}
