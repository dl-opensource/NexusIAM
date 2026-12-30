package com.nexusiam.sso.saml;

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
 * SAML 2.0 服务方（SP）注册表 nxi_saml_sp。
 *
 * <p>租户拦截器未启用，所有查询必须显式携带 tenant_id。</p>
 *
 * <p>{@link #spCertificate} 与 {@link #attributeMapping} 都是公开/配置数据：前者是 SP 的
 * X.509 证书（公钥），用于验证 LogoutRequest / AuthnRequest 内嵌签名；后者是 IAM 字段到
 * SAML Attribute 的映射 JSON。{@link #encryptionCertificatePem} 只在 SP 的加密证书与签名证书
 * 不是同一张时才需要填。</p>
 */
@Data
@Builder
@NoArgsConstructor
@AllArgsConstructor
@TableName("nxi_saml_sp")
public class SamlSpEntity {

    public static final String STATUS_ACTIVE = "ACTIVE";
    public static final String STATUS_DISABLED = "DISABLED";

    public static final String BINDING_POST = "POST";
    public static final String BINDING_ARTIFACT = "ARTIFACT";

    @TableId(value = "id", type = IdType.AUTO)
    private Long id;

    private Long tenantId;

    /** SP 的 SAML entityID，租户内唯一 */
    private String entityId;

    private String name;

    /** AssertionConsumerService URL */
    private String acsUrl;

    /** POST / ARTIFACT */
    private String acsBinding;

    private String sloUrl;

    /** POST / REDIRECT */
    private String sloBinding;

    /** 上传的 SP 元数据 XML 原文，便于复核与重新解析 */
    private String spMetadata;

    /** SP 的 X.509 证书 PEM，公钥信息，非机密 */
    private String spCertificate;

    /**
     * SP 的<b>加密</b>证书 PEM（元数据里 {@code use="encryption"} 那张），非机密。
     * 为空表示该 SP 没单独登记加密证书，加密断言时回落到 {@link #spCertificate}。
     */
    private String encryptionCertificatePem;

    private String nameIdFormat;

    private Integer signAssertion;

    private Integer signResponse;

    private Integer encryptAssertion;

    private Integer wantAuthnRequestsSigned;

    private Integer forceAuthn;

    /** IAM 字段 -> SAML Attribute 映射 JSON */
    private String attributeMapping;

    private String defaultRelayState;

    /** 指定签名密钥；为空时回落到租户 ACTIVE 的 RS256 SIGNING 密钥 */
    private Long signingKeyId;

    private String status;

    @TableField(fill = FieldFill.INSERT)
    private LocalDateTime createdAt;

    @TableField(fill = FieldFill.INSERT_UPDATE)
    private LocalDateTime updatedAt;

    @TableLogic
    private Integer deleted;

    public boolean signAssertionEnabled() {
        return signAssertion == null || signAssertion != 0;
    }

    public boolean signResponseEnabled() {
        return signResponse != null && signResponse != 0;
    }

    public boolean encryptAssertionEnabled() {
        return encryptAssertion != null && encryptAssertion != 0;
    }

    /**
     * 断言加密到底用哪张证书：优先用登记的加密证书，没有则回落签名证书。
     *
     * <p>配置校验与实际签发必须调同一个方法，否则会出现「保存时验的是 A 证书、
     * 签发时用的是 B 证书」——而这类分叉只有在 SP 侧报 unable to decrypt 时才会暴露。</p>
     */
    public String assertionEncryptionCertificate() {
        return SamlXmlSupport.hasText(encryptionCertificatePem) ? encryptionCertificatePem : spCertificate;
    }

    public boolean wantSignedAuthnRequests() {
        return wantAuthnRequestsSigned != null && wantAuthnRequestsSigned != 0;
    }

    public boolean forceAuthnEnabled() {
        return forceAuthn != null && forceAuthn != 0;
    }

    public boolean isActive() {
        return STATUS_ACTIVE.equalsIgnoreCase(status);
    }
}
