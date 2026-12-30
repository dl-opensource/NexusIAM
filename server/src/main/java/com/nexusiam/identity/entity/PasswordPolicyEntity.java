package com.nexusiam.identity.entity;

import com.baomidou.mybatisplus.annotation.FieldFill;
import com.baomidou.mybatisplus.annotation.IdType;
import com.baomidou.mybatisplus.annotation.TableField;
import com.baomidou.mybatisplus.annotation.TableId;
import com.baomidou.mybatisplus.annotation.TableLogic;
import com.baomidou.mybatisplus.annotation.TableName;
import lombok.Data;

import java.time.LocalDateTime;

@Data
@TableName("nxi_password_policy")
public class PasswordPolicyEntity {

    @TableId(type = IdType.AUTO)
    private Long id;

    private Long tenantId;
    private String name;
    private Integer minLength;
    private Integer maxLength;
    private Integer requireUppercase;
    private Integer requireLowercase;
    private Integer requireDigit;
    private Integer requireSpecial;
    private Integer disallowUsername;
    private Integer historyCount;
    private Integer expireDays;
    private Integer warnBeforeDays;
    private Integer maxFailedAttempts;
    private Integer lockDurationMinutes;
    private Integer breachCheckEnabled;
    private String customRegex;
    private Integer isDefault;
    private String status;

    @TableField(fill = FieldFill.INSERT)
    private LocalDateTime createdAt;

    @TableField(fill = FieldFill.INSERT_UPDATE)
    private LocalDateTime updatedAt;

    @TableLogic
    private Integer deleted;
}
