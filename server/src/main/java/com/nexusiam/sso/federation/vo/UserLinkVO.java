package com.nexusiam.sso.federation.vo;

import io.swagger.v3.oas.annotations.media.Schema;
import lombok.AllArgsConstructor;
import lombok.Builder;
import lombok.Data;
import lombok.NoArgsConstructor;

import java.time.LocalDateTime;

/**
 * 账号关联详情。
 *
 * <p>{@code rawProfile} 是上游返回的用户资料快照，可能含手机号/邮箱等个人信息，
 * 因此只在管理端接口返回，且不出现在任何匿名端点上。</p>
 */
@Data
@Builder
@NoArgsConstructor
@AllArgsConstructor
@Schema(description = "用户外部身份关联")
public class UserLinkVO {

    private Long id;
    private Long tenantId;
    private Long userId;
    private String username;
    private String userDisplayName;

    @Schema(description = "上游标识类型，与写入时那个来源方的 type 一致；纯展示语义")
    private String providerType;

    @Schema(description = "providerId 属于哪张表：UPSTREAM_IDP 上游身份提供方 / ID_SOURCE 身份源（同步器）。"
            + "两个来源方的主键各自自增，同一个数值可以代指两张表里的不同记录，必须靠这一列判别")
    private String providerKind;

    @Schema(description = "来源方 ID；UPSTREAM_IDP 时指向 nxi_upstream_idp，ID_SOURCE 时指向 nxi_id_source")
    private Long providerId;

    @Schema(description = "上游身份提供方编码/名称；只有 providerKind=UPSTREAM_IDP 且有对应行时才填")
    private String providerCode;
    private String providerName;

    private String openId;
    private String unionId;
    private String displayName;
    private String email;
    private String avatar;
    private String rawProfile;

    @Schema(description = "AUTO/MANUAL/ADMIN")
    private String bindMode;

    @Schema(description = "ACTIVE/DISABLED")
    private String status;

    private LocalDateTime lastLoginAt;
    private LocalDateTime createdAt;
    private LocalDateTime updatedAt;

    @Schema(description = "解绑安全校验：该用户是否还有其它可用登录方式；同步器写的行永远为 false")
    private Boolean unbindable;

    @Schema(description = "unbindable=false 时的原因")
    private String unbindBlockReason;
}
