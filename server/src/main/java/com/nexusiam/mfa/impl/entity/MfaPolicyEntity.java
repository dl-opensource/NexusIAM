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
@TableName("nxi_mfa_policy")
public class MfaPolicyEntity implements Serializable {

    @TableId(type = IdType.AUTO)
    private Long id;
    private Long tenantId;
    private String name;
    private String description;
    /** ALWAYS / ADAPTIVE / NEVER / CONDITIONAL */
    private String mode;
    /** 逗号分隔，顺序即优先级 */
    private String enabledFactors;
    private String preferredFactor;
    private Integer riskThreshold;
    private Integer rememberDeviceDays;
    private String conditions;
    private Integer allowRecoveryCode;
    private Integer enforceEnrollment;
    /**
     * 租户默认策略标记，同租户内至多一条（由 {@code uk_mfa_default} 在库层保证）。
     * 生效解析只认该标记，不按「id 最小的启用行」取值。
     */
    private Integer isDefault;
    private String status;
    @TableField(fill = FieldFill.INSERT)
    private LocalDateTime createdAt;
    @TableField(fill = FieldFill.INSERT_UPDATE)
    private LocalDateTime updatedAt;
    @TableLogic
    private Integer deleted;
}
