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
@TableName("nxi_tenant")
public class TenantEntity {

    @TableId(type = IdType.AUTO)
    private Long id;

    private String code;
    private String name;
    private String displayName;
    /*
     * 主体身份三件套。词表与校验在 SubjectIdentity 里定一份，写入前由 TenantService 归一：
     * 号码存去空白、大写的原值，它是 uk_tenant_credit 的比对基准。
     * 这两列不加密——工商登记的公开信息，加密后唯一索引与人工对账都算不了。
     */
    private String tenantType;
    private String credentialType;
    private String socialCreditCode;
    private String legalName;
    private String status;
    private String plan;
    private String defaultLocale;
    private String domain;
    private String contactEmail;
    private String contactPhone;
    /** 联系人姓名。与邮箱/电话同一组 PII，同样落密文。 */
    private String contactName;
    private Integer isDefault;
    private Integer federationEnabled;
    /*
     * 四类配额，0 一律表示不限。列顺序与 01_core_identity.sql 一致。
     * 平台租户（tenant_id = 0）在 nxi_tenant 里没有行，所以它天然不受任何配额约束。
     */
    private Integer maxUsers;
    private Integer maxApps;
    private Long maxStorageBytes;
    private Integer maxApiRpm;
    private LocalDateTime expireAt;
    private String remark;

    @TableField(fill = FieldFill.INSERT)
    private LocalDateTime createdAt;

    @TableField(fill = FieldFill.INSERT_UPDATE)
    private LocalDateTime updatedAt;

    @TableField(fill = FieldFill.INSERT)
    private String createdBy;

    @TableField(fill = FieldFill.INSERT_UPDATE)
    private String updatedBy;

    @TableLogic
    private Integer deleted;
}
