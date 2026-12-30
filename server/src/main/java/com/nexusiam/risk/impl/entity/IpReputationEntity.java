package com.nexusiam.risk.impl.entity;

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
@TableName("nxi_ip_reputation")
public class IpReputationEntity implements Serializable {

    public static final String LIST_ALLOW = "ALLOW";
    public static final String LIST_DENY = "DENY";
    public static final String LIST_WATCH = "WATCH";

    @TableId(type = IdType.AUTO)
    private Long id;
    private Long tenantId;
    private String ipOrCidr;
    private String listType;
    private String reason;
    private String source;
    private Integer riskDelta;
    private String geoCountry;
    private Integer isProxy;
    private Integer isVpn;
    private Integer isTor;
    private LocalDateTime effectiveAt;
    private LocalDateTime expireAt;
    private Long hitCount;
    @TableField(fill = FieldFill.INSERT)
    private LocalDateTime createdAt;
    @TableField(fill = FieldFill.INSERT_UPDATE)
    private LocalDateTime updatedAt;
    private String createdBy;
    @TableLogic
    private Integer deleted;
}
