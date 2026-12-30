package com.nexusiam.identity.entity;

import com.baomidou.mybatisplus.annotation.FieldFill;
import com.baomidou.mybatisplus.annotation.IdType;
import com.baomidou.mybatisplus.annotation.TableField;
import com.baomidou.mybatisplus.annotation.TableId;
import com.baomidou.mybatisplus.annotation.TableLogic;
import com.baomidou.mybatisplus.annotation.TableName;
import lombok.Data;

import java.time.LocalDateTime;

@Data
@TableName("nxi_user_attr_schema")
public class UserAttrSchemaEntity {

    @TableId(type = IdType.AUTO)
    private Long id;

    private Long tenantId;
    private String fieldKey;
    private String fieldLabel;
    private String fieldType;
    private String enumOptions;
    private Integer required;
    private Integer uniqueField;
    private Integer masked;
    private Integer editableByUser;
    private Integer showInProfile;
    private Integer showOnRegister;
    private Integer sortNo;
    private String validationRegex;
    private String status;

    @TableField(fill = FieldFill.INSERT)
    private LocalDateTime createdAt;

    @TableField(fill = FieldFill.INSERT_UPDATE)
    private LocalDateTime updatedAt;

    @TableLogic
    private Integer deleted;
}
