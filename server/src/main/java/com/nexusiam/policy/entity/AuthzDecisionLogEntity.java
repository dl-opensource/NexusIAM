package com.nexusiam.policy.entity;

import com.baomidou.mybatisplus.annotation.FieldFill;
import com.baomidou.mybatisplus.annotation.IdType;
import com.baomidou.mybatisplus.annotation.TableField;
import com.baomidou.mybatisplus.annotation.TableId;
import com.baomidou.mybatisplus.annotation.TableName;
import lombok.Data;

import java.io.Serializable;
import java.time.LocalDateTime;

/**
 * 授权决策日志。表为 append-only，无逻辑删除与更新时间列。
 */
@Data
@TableName("nxi_authz_decision_log")
public class AuthzDecisionLogEntity implements Serializable {

    @TableId(type = IdType.AUTO)
    private Long id;
    private Long tenantId;
    private String requestId;
    private String subjectType;
    private String subjectId;
    private String subjectName;
    private String resource;
    private String action;
    private String environment;
    private String decision;
    private String obligation;
    private Long matchedPolicyId;
    private String matchedPolicyCode;
    private Integer matchedVersion;
    private String reason;
    private String evaluationPath;
    private Integer riskScore;
    private Integer durationMs;
    private String pepSource;

    @TableField(fill = FieldFill.INSERT)
    private LocalDateTime createdAt;
}
