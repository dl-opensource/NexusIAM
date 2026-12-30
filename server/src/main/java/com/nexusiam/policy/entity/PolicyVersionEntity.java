package com.nexusiam.policy.entity;

import com.baomidou.mybatisplus.annotation.FieldFill;
import com.baomidou.mybatisplus.annotation.IdType;
import com.baomidou.mybatisplus.annotation.TableField;
import com.baomidou.mybatisplus.annotation.TableId;
import com.baomidou.mybatisplus.annotation.TableName;
import lombok.Data;

import java.io.Serializable;
import java.time.LocalDateTime;

@Data
@TableName("nxi_policy_version")
public class PolicyVersionEntity implements Serializable {

    @TableId(type = IdType.AUTO)
    private Long id;
    private Long tenantId;
    private Long policyId;
    private Integer version;
    private String definition;
    private String definitionJson;
    private String changeSummary;
    private String diff;
    private Integer published;

    @TableField(fill = FieldFill.INSERT)
    private LocalDateTime createdAt;
    private String createdBy;
}
