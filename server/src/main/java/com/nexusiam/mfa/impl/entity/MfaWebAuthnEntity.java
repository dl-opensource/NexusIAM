package com.nexusiam.mfa.impl.entity;

import com.baomidou.mybatisplus.annotation.FieldFill;
import com.baomidou.mybatisplus.annotation.IdType;
import com.baomidou.mybatisplus.annotation.TableField;
import com.baomidou.mybatisplus.annotation.TableId;
import com.baomidou.mybatisplus.annotation.TableLogic;
import com.baomidou.mybatisplus.annotation.TableName;
import lombok.Data;

import java.io.Serializable;
import java.time.LocalDateTime;

@Data
@TableName("nxi_mfa_webauthn")
public class MfaWebAuthnEntity implements Serializable {

    @TableId(type = IdType.AUTO)
    private Long id;
    private Long tenantId;
    private Long userId;
    private String credentialId;
    private String credentialIdHash;
    private String publicKey;
    private Long signatureCount;
    private String algorithm;
    private String aaguid;
    private String authenticatorName;
    private String deviceName;
    private String transports;
    private String attestationFormat;
    private Integer backupEligible;
    private Integer backupState;
    private Integer isPrimary;
    private LocalDateTime lastUsedAt;
    private LocalDateTime expireAt;
    private String status;
    @TableField(fill = FieldFill.INSERT)
    private LocalDateTime createdAt;
    @TableField(fill = FieldFill.INSERT_UPDATE)
    private LocalDateTime updatedAt;
    @TableLogic
    private Integer deleted;
}
