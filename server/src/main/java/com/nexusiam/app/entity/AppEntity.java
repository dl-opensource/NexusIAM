package com.nexusiam.app.entity;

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
 * 应用注册表 nxi_app：统一承载 OIDC/SAML2/CAS/JWT/PROXY/FORWARD_AUTH/OAUTH2_PROXY/API 各类应用。
 *
 * <p>DDL 未提供独立的凭据列，OAuth2 客户端密钥材料（密文 + 哈希 + 宽限期）以保留键
 * {@code _credential} 存放于 {@link #jwtConfig} 协议参数 JSON 中，对外 VO 永不回显明文。</p>
 *
 * <p>DDL 里的 {@code risk_policy_id} 刻意不映射：产品没有 nxi_risk_policy 表，风险评分只读
 * 全局 {@code nexusiam.risk.*} 权重，映射出来就是一个存得进、没人读的假配置项。列本身保留，
 * 历史值不受影响。</p>
 */
@Data
@Builder
@NoArgsConstructor
@AllArgsConstructor
@TableName("nxi_app")
public class AppEntity {

    @TableId(value = "id", type = IdType.AUTO)
    private Long id;

    private Long tenantId;

    /** 应用编码，租户内唯一 */
    private String code;

    private String name;

    private String description;

    /** OIDC/SAML2/CAS/JWT/PROXY/FORWARD_AUTH/OAUTH2_PROXY/API */
    private String protocol;

    private String logo;

    /** 应用主页，门户点击跳转 */
    private String homeUrl;

    private String category;

    private Integer sortNo;

    private Integer visibleInPortal;

    /** OAuth2/OIDC client_id，全局唯一 */
    private String clientId;

    private Long samlSpId;

    private Long casServiceId;

    /**
     * 协议参数 JSON。
     *
     * <p>读者分四类，都按协议各自取键，互不重叠：{@code OidcClientRegistrar} 与
     * {@code TokenClaimService}（OIDC / OAUTH2_PROXY / API 的授权类型、scope、有效期、追加声明）、
     * {@code SingleLogoutService}（六个协议的 backchannel / frontchannel 登出地址与 sub 来源）、
     * {@code JwtDirectTokenService}（JWT 直发的 {@code jwtTtlSeconds} 与 {@code subSource}），
     * 以及 {@code AppService} 保存期的归一（{@code putOrRemoveJwtTtl} 会在非直发协议上删掉
     * {@code jwtTtlSeconds}）。SAML2 / CAS / PROXY / FORWARD_AUTH 只读登出两项。
     * 保留键 {@code _credential} 存 OAuth2 客户端密钥材料。</p>
     */
    private String jwtConfig;

    /** EXPLICIT/POLICY/ALL */
    private String authorizationMode;

    /** SP/IDP/BOTH */
    private String ssoInitiation;

    private Long mfaPolicyId;

    private Integer provisioningEnabled;

    private String provisioningConfig;

    private String status;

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
