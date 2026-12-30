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
 * API Key nxi_api_key：可挂在用户、服务账号或 Agent 上的静态长期凭证。
 *
 * <p>明文只在签发/轮换时返回一次，库里仅保留：</p>
 * <ul>
 *   <li>{@link #secretHash} —— 校验用摘要，命中 {@code idx_api_key_hash}；</li>
 *   <li>{@link #secretPrefix} —— 界面识别与人工比对用的非机密前缀；</li>
 *   <li>{@link #previousSecretHash} + {@link #rotationGraceUntil} —— 轮换宽限期，
 *       让在途客户端不至于在切换瞬间集体失败。</li>
 * </ul>
 */
@Data
@Builder
@NoArgsConstructor
@AllArgsConstructor
@TableName("nxi_api_key")
public class NhiApiKeyEntity {

    @TableId(value = "id", type = IdType.AUTO)
    private Long id;

    private Long tenantId;

    /** 公开的 Key 标识（前缀），全局唯一，随明文一起下发 */
    private String keyId;

    private String name;
    private String description;

    /** USER/SERVICE_ACCOUNT/AGENT */
    private String ownerType;
    private Long ownerId;

    /** 仅存哈希，明文只在创建时返回一次 */
    private String secretHash;

    /** 用于界面识别，如 nxi_ak_9f3c */
    private String secretPrefix;

    /** SHA256/SHA512/SM3 */
    private String algorithm;

    /** 权限范围限定，逗号分隔 */
    private String scopes;

    /** 直接授予的权限点，逗号分隔；为空表示完全继承属主权限 */
    private String permissionCodes;

    /** 直接绑定的角色 ID，逗号分隔 */
    private String roleIds;

    private String ipAllowList;

    /** 每分钟最大调用次数，0 表示不限 */
    private Integer rateLimitPerMinute;

    /** 强制轮换周期（天），0 表示不强制 */
    private Integer rotateAfterDays;

    private LocalDateTime lastRotatedAt;

    /** 轮换后旧 Key 的宽限期摘要 */
    private String previousSecretHash;
    private LocalDateTime rotationGraceUntil;

    private LocalDateTime expiresAt;
    private LocalDateTime revokedAt;
    private String revokeReason;

    private LocalDateTime lastUsedAt;
    private String lastUsedIp;
    private Long useCount;

    /** ACTIVE/EXPIRED/REVOKED/DISABLED */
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
