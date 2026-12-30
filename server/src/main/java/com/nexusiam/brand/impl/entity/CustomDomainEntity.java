package com.nexusiam.brand.impl.entity;

import com.baomidou.mybatisplus.annotation.FieldFill;
import com.baomidou.mybatisplus.annotation.IdType;
import com.baomidou.mybatisplus.annotation.TableField;
import com.baomidou.mybatisplus.annotation.TableId;
import com.baomidou.mybatisplus.annotation.TableLogic;
import com.baomidou.mybatisplus.annotation.TableName;
import lombok.Data;

import java.time.LocalDateTime;

@Data
@TableName("nxi_custom_domain")
public class CustomDomainEntity {

    @TableId(type = IdType.AUTO)
    private Long id;
    private Long tenantId;
    private String domain;
    private String purpose;
    private String sslMode;
    private String certificatePem;
    private String privateKeyCipher;
    private LocalDateTime certNotBefore;
    private LocalDateTime certNotAfter;
    private String cnameTarget;
    private String verifyToken;
    private Integer verified;
    private LocalDateTime verifiedAt;
    private Integer isPrimary;
    private String status;
    @TableField(fill = FieldFill.INSERT)
    private LocalDateTime createdAt;
    @TableField(fill = FieldFill.INSERT_UPDATE)
    private LocalDateTime updatedAt;
    @TableLogic
    private Integer deleted;
}
