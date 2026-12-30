package com.nexusiam.brand.impl.entity;

import com.baomidou.mybatisplus.annotation.FieldFill;
import com.baomidou.mybatisplus.annotation.IdType;
import com.baomidou.mybatisplus.annotation.TableField;
import com.baomidou.mybatisplus.annotation.TableId;
import com.baomidou.mybatisplus.annotation.TableName;
import lombok.Data;

import java.time.LocalDateTime;

@Data
@TableName("nxi_config_version")
public class ConfigVersionEntity {

    @TableId(type = IdType.AUTO)
    private Long id;
    private Long tenantId;
    private String configType;
    private String configKey;
    private Integer version;
    private String state;
    private String snapshot;
    private String changeNote;
    private LocalDateTime publishedAt;
    private String publishedBy;
    @TableField(fill = FieldFill.INSERT)
    private LocalDateTime createdAt;
    private String createdBy;
}
