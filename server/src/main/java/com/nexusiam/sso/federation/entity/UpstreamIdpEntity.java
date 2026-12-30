package com.nexusiam.sso.federation.entity;

import com.baomidou.mybatisplus.annotation.FieldFill;
import com.baomidou.mybatisplus.annotation.IdType;
import com.baomidou.mybatisplus.annotation.TableField;
import com.baomidou.mybatisplus.annotation.TableId;
import com.baomidou.mybatisplus.annotation.TableLogic;
import com.baomidou.mybatisplus.annotation.TableName;
import lombok.AllArgsConstructor;
import lombok.Builder;
import lombok.Data;
import lombok.NoArgsConstructor;

import java.time.LocalDateTime;

/**
 * 上游身份提供方（{@code nxi_upstream_idp}）。
 *
 * <p>{@code config} 是形状随 {@code type} 变化的 JSON，其中凭据键（clientSecret / appSecret /
 * corpSecret 等）在写库前一律经 {@code DataCryptoService} 加密，出参一律脱敏。
 * 详见 {@code UpstreamIdpService}。</p>
 *
 * <p>{@code type} 列名与 SQL 保留字无冲突（MySQL 8 中 {@code TYPE} 非保留字），
 * 且 Lombok 生成的 {@code getType()} 不会与 MyBatis-Plus 的驼峰映射冲突，
 * 因此这里不写多余的 {@code @TableField}。</p>
 */
@Data
@Builder
@NoArgsConstructor
@AllArgsConstructor
@TableName("nxi_upstream_idp")
public class UpstreamIdpEntity {

    @TableId(value = "id", type = IdType.AUTO)
    private Long id;

    private Long tenantId;

    /** 租户内唯一的标识，出现在 {@code /sso/upstream/{code}/authorize} 路径上。 */
    private String code;

    private String name;

    /** OIDC/OAUTH2/DINGTALK/FEISHU/WECOM/GOOGLE/ENTRA/GITHUB/WECHAT/QQ/WEIBO/CAS */
    private String type;

    private String logo;
    private String icon;

    /** 协议参数 JSON，凭据键密文存储。 */
    private String config;

    /** 上游 claim -> IAM 字段 的映射 JSON。 */
    private String attributeMapping;

    /** AUTO_BY_EMAIL / FIRST_LOGIN_MANUAL / FORBIDDEN / ADMIN_ONLY */
    private String accountLinkPolicy;

    private Integer autoProvision;

    private String trustedEmailDomains;

    private Long targetOrgId;

    /**
     * 组织落地模式：{@code OFF} / {@code FIRST_ONLY} / {@code FOLLOW} / {@code PRIMARY_ONLY}。
     *
     * <p>列默认 {@code 'OFF'}：只用 {@code targetOrgId}，不解析上游部门。</p>
     */
    private String orgLandingMode;

    /** 部门标识按哪个身份源（{@code nxi_id_source.id}）的 {@code external_id} 反查 {@code nxi_org}。 */
    private Long orgSourceId;

    /** 上游返回体里部门标识的 claim 点路径，支持数组（如企微的 {@code department}）。 */
    private String orgClaimPath;

    /** 逗号分隔的角色编码，自动建号时授予。 */
    private String defaultRoles;

    private Integer jitEnabled;
    private Integer showOnLoginPage;
    private Integer sortNo;
    private String buttonText;
    private String buttonColor;

    /** ACTIVE / INACTIVE */
    private String status;

    private LocalDateTime lastUsedAt;

    @TableField(fill = FieldFill.INSERT)
    private LocalDateTime createdAt;

    @TableField(fill = FieldFill.INSERT_UPDATE)
    private LocalDateTime updatedAt;

    @TableField(fill = FieldFill.INSERT)
    private String createdBy;

    @TableLogic
    @TableField(fill = FieldFill.INSERT)
    private Integer deleted;
}
