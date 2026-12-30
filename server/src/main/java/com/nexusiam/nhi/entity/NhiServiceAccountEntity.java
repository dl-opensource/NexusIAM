package com.nexusiam.nhi.entity;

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
 * 服务账号 nxi_service_account：微服务、CI/CD、脚本、工作负载与机器人使用的非人类身份。
 *
 * <p>客户端密钥以信封加密存于 {@link #secretCipher}，不落哈希 —— Agent 断言的 HMAC 验签要用密钥原文，
 * 常量时间比对、指纹计算与创建/轮换后的一次性回显也都要还原明文
 * （与 {@code nxi_app} 的处理方式一致，详见 {@code NhiServiceAccountService} 的类注释）。
 * 校验路径统一走"解密后常量时间比较"，任何 VO / 日志 / 审计明细只出现脱敏指纹。</p>
 */
@Data
@Builder
@NoArgsConstructor
@AllArgsConstructor
@TableName("nxi_service_account")
public class NhiServiceAccountEntity {

    @TableId(value = "id", type = IdType.AUTO)
    private Long id;

    private Long tenantId;

    /** 对外使用的标识，等同 OIDC client_id */
    private String clientId;

    private String name;
    private String description;

    /** SERVICE/CICD/SCRIPT/WORKLOAD/BOT */
    private String kind;

    /** 责任人（自然人用户 ID），非人类身份必须可追溯到人 */
    private Long ownerUserId;
    private Long ownerOrgId;

    /** dev/test/staging/prod */
    private String environment;

    /** 客户端密钥，租户 DEK 加密后的密文 */
    private String secretCipher;

    private LocalDateTime secretLastRotated;

    /** 强制轮换周期（天），0 表示不强制 */
    private Integer rotationPolicyDays;

    /** 到期前多少天开始告警 */
    private Integer rotationWarnDays;

    /** SYMMETRIC/RSA/SM2 */
    private String keyPairType;

    /** mTLS / JWT 断言验签公钥（X.509 SubjectPublicKeyInfo PEM） */
    private String publicKeyPem;

    private Integer mtlsEnabled;

    /** 允许的客户端证书链 CA 指纹（SHA-256 hex） */
    private String mtlsCaFingerprint;

    /** CIDR 白名单，逗号分隔；为空表示不限制来源 IP */
    private String ipAllowList;

    /**
     * 期望的单次令牌最大 TTL（秒）。
     *
     * <p><b>只登记、不拦截</b>：平台不给服务账号签发令牌 —— 它的 {@code client_secret} 不进
     * OAuth2 令牌端点（见 {@code NhiMachineCredentialValidator} 类注释），运行时能拿到的凭证只有
     * 属主为本账号的 API Key 与名下 Agent 的 JWT 断言，两者都不是"签发给本账号的令牌"。
     * 没有签发点就没有可裁剪的 TTL，因此这一列只作为治理登记值参与审计留痕，
     * 运行时不读它 —— 界面上也照实说明。</p>
     */
    private Integer maxTokenTtlSeconds;

    /** 允许的 OAuth2 scope，逗号分隔 */
    private String scopes;

    private LocalDateTime expiresAt;
    private LocalDateTime lastUsedAt;
    private String lastUsedIp;

    /** ACTIVE/DISABLED/EXPIRED/REVOKED */
    private String status;

    @TableField(fill = FieldFill.INSERT)
    private LocalDateTime createdAt;

    @TableField(fill = FieldFill.INSERT_UPDATE)
    private LocalDateTime updatedAt;

    @TableField(fill = FieldFill.INSERT)
    private String createdBy;

    @TableLogic
    private Integer deleted;
}
