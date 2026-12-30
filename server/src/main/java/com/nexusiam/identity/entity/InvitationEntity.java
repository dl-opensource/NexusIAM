package com.nexusiam.identity.entity;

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
 * 注册邀请码。
 *
 * <p>{@code code} 以明文存储，与 {@link OneTimeTokenEntity} 的 {@code tokenHash} 相反，
 * 两者性质不同：一次性令牌是证明持有者身份的 bearer 凭据，泄露即导致账号接管，
 * 因此只存哈希且核销后失效；邀请码是允许注册的授权，管理员必须能反复展示与分享，
 * 存储哈希后无法还原原值。邀请码不授予任何既有账号的访问权，最坏结果是多出一个待激活账号。</p>
 *
 * <p>{@code quota = 0} 表示不限次数，与四类租户配额同一口径。</p>
 */
@Data
@Builder
@NoArgsConstructor
@AllArgsConstructor
@TableName("nxi_invitation")
public class InvitationEntity {

    public static final String STATUS_ACTIVE = "ACTIVE";
    public static final String STATUS_DISABLED = "DISABLED";

    @TableId(value = "id", type = IdType.AUTO)
    private Long id;

    private Long tenantId;
    private String code;
    private String name;
    private Integer quota;
    private Integer usedCount;
    private Long defaultOrgId;
    private String defaultRoles;
    private String userType;
    private LocalDateTime expireAt;
    private String status;
    private String remark;

    @TableField(fill = FieldFill.INSERT)
    private LocalDateTime createdAt;

    @TableField(fill = FieldFill.INSERT_UPDATE)
    private LocalDateTime updatedAt;

    private String createdBy;

    @TableLogic
    private Integer deleted;
}