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
 * 签名密钥 nxi_signing_key：OIDC 与 SAML 共用，支持轮换与宽限期验签。
 *
 * <p>真实的读者有三处：{@code JwkSourceFactory}（对外发布 JWKS，并给 SAS 签 id_token / access_token）、
 * {@code sso.saml} 包下的断言签名与 IdP 元数据、以及 {@code JwtDirectTokenService}（{@code AppProtocol.JWT}
 * 的直发令牌）。三处都按<b>应用 / 请求所属租户</b>取密钥，与 {@code /api/v1/keys/jwks} 的发布口径一致——
 * 验签方拿到的公钥必须就是签发时用的那一把。</p>
 *
 * <p>DDL 没有 activated_at / verifiable_until 列，因此：</p>
 * <ul>
 *   <li>{@link #rotatedAt} 对 ACTIVE 密钥表示"激活时刻"，对 RETIRED 密钥表示"降级时刻"；</li>
 *   <li>退役密钥的可验签截止时间 = rotatedAt + overlapDays，由服务层计算，不落库。</li>
 * </ul>
 */
@Data
@Builder
@NoArgsConstructor
@AllArgsConstructor
@TableName("nxi_signing_key")
public class SigningKeyEntity {

    @TableId(value = "id", type = IdType.AUTO)
    private Long id;

    /** 0 表示平台级共享密钥 */
    private Long tenantId;

    /** JWKS kid，全局唯一 */
    private String kid;

    /** RS256/RS384/RS512/ES256/ES384/SM2 */
    private String algorithm;

    /**
     * SIGNING/ENCRYPTION。
     *
     * <p>列名与字段名都必须避开 USAGE —— 它是 MySQL 保留字（GRANT USAGE）。只改列名不够：
     * 字段仍叫 usage 时 MyBatis-Plus 会在 SELECT 里生成 {@code key_usage AS usage}，
     * 未加引号的别名同样触发语法错误。</p>
     */
    private String keyUsage;

    /** RSA/EC/SM2 */
    private String keyType;

    /** X.509 SubjectPublicKeyInfo PEM，公开信息 */
    private String publicKeyPem;

    /** 主密钥（租户 DEK）加密后的 PKCS#8 私钥，严禁外泄 */
    private String privateKeyCipher;

    private String certificatePem;

    private LocalDateTime notBefore;

    private LocalDateTime notAfter;

    private LocalDateTime rotatedAt;

    /** 轮换后继任密钥的 kid */
    private String successorKid;

    /** PENDING/ACTIVE/RETIRED/REVOKED */
    private String status;

    @TableField(fill = FieldFill.INSERT)
    private LocalDateTime createdAt;

    @TableField(fill = FieldFill.INSERT_UPDATE)
    private LocalDateTime updatedAt;

    @TableLogic
    private Integer deleted;
}
