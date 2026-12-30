package com.nexusiam.template.entity;

import com.baomidou.mybatisplus.annotation.FieldFill;
import com.baomidou.mybatisplus.annotation.IdType;
import com.baomidou.mybatisplus.annotation.TableField;
import com.baomidou.mybatisplus.annotation.TableId;
import com.baomidou.mybatisplus.annotation.TableLogic;
import com.baomidou.mybatisplus.annotation.TableName;
import lombok.Data;

import java.time.LocalDateTime;

@Data
@TableName("nxi_mail_config")
public class MailConfigEntity {

    @TableId(type = IdType.AUTO)
    private Long id;
    private Long tenantId;
    private String provider;
    private String host;
    private Integer port;
    private String username;
    private String passwordCipher;
    private Integer useSsl;
    private Integer useStarttls;
    private String fromAddress;
    private String fromName;
    private String replyTo;
    private String apiKeyCipher;
    private String apiEndpoint;
    private String region;
    private Integer dailyLimit;
    private Integer ratePerMinute;
    private Integer connectionTimeoutMs;
    private Integer readTimeoutMs;
    private Integer isDefault;
    private LocalDateTime lastTestAt;
    private String lastTestResult;
    private String status;
    @TableField(fill = FieldFill.INSERT)
    private LocalDateTime createdAt;
    @TableField(fill = FieldFill.INSERT_UPDATE)
    private LocalDateTime updatedAt;
    @TableLogic
    private Integer deleted;
}
