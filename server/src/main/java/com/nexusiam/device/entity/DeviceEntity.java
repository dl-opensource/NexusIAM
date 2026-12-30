package com.nexusiam.device.entity;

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
@TableName("nxi_device")
public class DeviceEntity implements Serializable {

    public static final String COMPLIANCE_COMPLIANT = "COMPLIANT";
    public static final String COMPLIANCE_NON_COMPLIANT = "NON_COMPLIANT";
    public static final String COMPLIANCE_UNKNOWN = "UNKNOWN";

    @TableId(type = IdType.AUTO)
    private Long id;
    private Long tenantId;
    private Long userId;
    private String fingerprint;
    private String deviceName;
    private String browser;
    private String os;
    private String platform;
    private String userAgent;
    private Integer trusted;
    private LocalDateTime trustedUntil;
    private Integer blocked;
    private String complianceStatus;
    private String complianceDetail;
    private LocalDateTime firstSeenAt;
    private LocalDateTime lastSeenAt;
    private String lastSeenIp;
    private Integer seenCount;
    @TableField(fill = FieldFill.INSERT)
    private LocalDateTime createdAt;
    @TableField(fill = FieldFill.INSERT_UPDATE)
    private LocalDateTime updatedAt;
    @TableLogic
    private Integer deleted;
}
