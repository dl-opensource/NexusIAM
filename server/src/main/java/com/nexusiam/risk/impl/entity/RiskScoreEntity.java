package com.nexusiam.risk.impl.entity;

import com.baomidou.mybatisplus.annotation.FieldFill;
import com.baomidou.mybatisplus.annotation.IdType;
import com.baomidou.mybatisplus.annotation.TableField;
import com.baomidou.mybatisplus.annotation.TableId;
import com.baomidou.mybatisplus.annotation.TableName;
import lombok.Data;

import java.io.Serializable;
import java.time.LocalDateTime;

@Data
@TableName("nxi_risk_score")
public class RiskScoreEntity implements Serializable {

    @TableId(type = IdType.AUTO)
    private Long id;
    private Long tenantId;
    private String subjectType;
    private Long subjectId;
    private String sessionId;
    private String eventId;
    private Integer score;
    private String level;
    private String factors;
    private String explainText;
    private String aiExplanation;
    private String ip;
    private String geo;
    private String deviceFp;
    @TableField(fill = FieldFill.INSERT)
    private LocalDateTime createdAt;
}
