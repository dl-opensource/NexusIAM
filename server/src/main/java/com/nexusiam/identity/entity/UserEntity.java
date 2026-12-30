package com.nexusiam.identity.entity;

import com.baomidou.mybatisplus.annotation.FieldFill;
import com.baomidou.mybatisplus.annotation.IdType;
import com.baomidou.mybatisplus.annotation.TableField;
import com.baomidou.mybatisplus.annotation.TableId;
import com.baomidou.mybatisplus.annotation.TableLogic;
import com.baomidou.mybatisplus.annotation.TableName;
import lombok.Data;

import java.time.LocalDate;
import java.time.LocalDateTime;

@Data
@TableName("nxi_user")
public class UserEntity {

    @TableId(type = IdType.AUTO)
    private Long id;

    /**
     * 对外主体标识。系统生成（{@code CodecUtils.uuid()}，32 位小写十六进制），
     * 只在创建用户时写入，此后任何路径都不改写它 —— 它是跨系统关联的锚点，
     * 被改掉等于把这个人的历史数据整体搬到另一个人身上。
     */
    private String uuid;

    private Long tenantId;
    private String username;
    private String email;
    private Integer emailVerified;
    private String mobile;
    private Integer mobileVerified;
    private String mobileCountryCode;
    private String nickname;
    private String displayName;
    private String realName;
    private String avatar;
    private String gender;
    private LocalDate birthDate;
    private String locale;
    private String timezone;
    private String employeeNo;
    private String jobTitle;
    private LocalDate hireDate;
    private LocalDate leaveDate;
    private Long primaryOrgId;
    private String status;
    private String userType;
    private Integer isPlatformAdmin;
    private LocalDateTime passwordChangedAt;
    private LocalDateTime passwordExpiredAt;
    private Integer mustChangePassword;
    private Integer failedLoginCount;
    private LocalDateTime lockedUntil;
    private LocalDateTime lastLoginAt;
    private String lastLoginIp;
    private Integer mfaEnabled;
    private String mfaEnrolledFactors;
    private String externalId;
    private Long idSourceId;
    private String attributes;
    private String extra;
    private String remark;

    @TableField(fill = FieldFill.INSERT)
    private LocalDateTime createdAt;

    @TableField(fill = FieldFill.INSERT_UPDATE)
    private LocalDateTime updatedAt;

    @TableField(fill = FieldFill.INSERT)
    private String createdBy;

    @TableField(fill = FieldFill.INSERT_UPDATE)
    private String updatedBy;

    @TableLogic
    private Integer deleted;
}
