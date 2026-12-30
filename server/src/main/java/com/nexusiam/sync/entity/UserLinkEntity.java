package com.nexusiam.sync.entity;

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
 * 用户外部身份绑定。
 *
 * <p>{@code provider_id} 是个多态列，写完它就必须同时写 {@code provider_kind}：
 * 同步链路把它指向 {@code nxi_id_source}，联邦链路与管理端手工关联把它指向
 * {@code nxi_upstream_idp}。两张表各自自增，数值会撞；两个 kind 的取值在每一处
 * 读写谓词里都得带上，否则一侧会读到另一侧的行。</p>
 */
@Data
@Builder
@NoArgsConstructor
@AllArgsConstructor
@TableName("nxi_user_link")
public class UserLinkEntity {

    /** {@code provider_id} 属于 {@code nxi_id_source}：身份源同步器写的绑定。 */
    public static final String KIND_ID_SOURCE = "ID_SOURCE";

    /** {@code provider_id} 属于 {@code nxi_upstream_idp}：上游登录与管理端手工建的绑定。 */
    public static final String KIND_UPSTREAM_IDP = "UPSTREAM_IDP";

    @TableId(value = "id", type = IdType.AUTO)
    private Long id;

    private Long tenantId;
    private Long userId;
    /** LDAP/DINGTALK/FEISHU/WECOM/GOOGLE/ENTRA/GITHUB/WECHAT/QQ/WEIBO/SCIM/OIDC/SAML，纯展示语义 */
    private String providerType;
    /** ID_SOURCE / UPSTREAM_IDP，决定 provider_id 去哪张表找；进了唯一键，不能为 null */
    private String providerKind;
    private Long providerId;
    private String openId;
    private String unionId;
    private String displayName;
    private String email;
    private String avatar;
    private String rawProfile;
    /** AUTO/MANUAL/ADMIN */
    private String bindMode;
    private String status;
    private LocalDateTime lastLoginAt;

    @TableField(fill = FieldFill.INSERT)
    private LocalDateTime createdAt;

    @TableField(fill = FieldFill.INSERT_UPDATE)
    private LocalDateTime updatedAt;

    @TableLogic
    private Integer deleted;
}
