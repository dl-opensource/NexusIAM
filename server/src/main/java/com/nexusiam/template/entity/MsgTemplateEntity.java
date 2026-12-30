package com.nexusiam.template.entity;

import com.baomidou.mybatisplus.annotation.FieldFill;
import com.baomidou.mybatisplus.annotation.IdType;
import com.baomidou.mybatisplus.annotation.TableField;
import com.baomidou.mybatisplus.annotation.TableId;
import com.baomidou.mybatisplus.annotation.TableLogic;
import com.baomidou.mybatisplus.annotation.TableName;
import lombok.Data;

import java.time.LocalDateTime;

@Data
@TableName("nxi_msg_template")
public class MsgTemplateEntity {

    @TableId(type = IdType.AUTO)
    private Long id;
    private Long tenantId;
    private String code;
    private String name;
    private String channel;
    private String scene;
    private String subjectTemplate;
    private String contentTemplate;
    private String blocksJson;
    private String contentType;
    private String editorMode;
    private String variables;
    private String defaultLocale;
    private Integer inheritBrand;
    private Integer footerEnabled;
    private Integer unsubscribeEnabled;
    private String smsSignName;
    private String smsTplId;
    private Integer currentVersion;
    private Integer systemBuiltin;
    private String status;
    @TableField(fill = FieldFill.INSERT)
    private LocalDateTime createdAt;
    @TableField(fill = FieldFill.INSERT_UPDATE)
    private LocalDateTime updatedAt;
    private String createdBy;
    private String updatedBy;
    @TableLogic
    private Integer deleted;
}
