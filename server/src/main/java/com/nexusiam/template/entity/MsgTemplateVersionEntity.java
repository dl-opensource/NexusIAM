package com.nexusiam.template.entity;

import com.baomidou.mybatisplus.annotation.FieldFill;
import com.baomidou.mybatisplus.annotation.IdType;
import com.baomidou.mybatisplus.annotation.TableField;
import com.baomidou.mybatisplus.annotation.TableId;
import com.baomidou.mybatisplus.annotation.TableName;
import lombok.Data;

import java.time.LocalDateTime;

@Data
@TableName("nxi_msg_template_version")
public class MsgTemplateVersionEntity {

    @TableId(type = IdType.AUTO)
    private Long id;
    private Long tenantId;
    private Long templateId;
    private String locale;
    private Integer version;
    private String subjectTemplate;
    private String contentTemplate;
    private String blocksJson;
    private String changeNote;
    @TableField(fill = FieldFill.INSERT)
    private LocalDateTime createdAt;
    private String createdBy;
}
