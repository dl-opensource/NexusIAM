package com.nexusiam.mfa.impl.entity;

import com.baomidou.mybatisplus.annotation.FieldFill;
import com.baomidou.mybatisplus.annotation.IdType;
import com.baomidou.mybatisplus.annotation.TableField;
import com.baomidou.mybatisplus.annotation.TableId;
import com.baomidou.mybatisplus.annotation.TableName;
import lombok.Data;

import java.io.Serializable;
import java.time.LocalDateTime;

@Data
@TableName("nxi_auth_attempt")
public class AuthAttemptEntity implements Serializable {

    public static final String RESULT_SUCCESS = "SUCCESS";
    public static final String RESULT_FAILURE = "FAILURE";
    public static final String RESULT_CHALLENGE = "CHALLENGE";

    @TableId(type = IdType.AUTO)
    private Long id;
    private Long tenantId;
    private Long userId;
    private String username;
    private Long appId;
    private String authType;
    private String result;
    private String failureReason;
    private Integer riskScore;
    private String riskFactors;
    private String ip;
    private String geoCountry;
    private String geoRegion;
    private String geoCity;
    private String deviceFp;
    private String userAgent;
    @TableField(fill = FieldFill.INSERT)
    private LocalDateTime createdAt;
}
