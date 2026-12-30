package com.nexusiam.auth.dto;

import com.fasterxml.jackson.annotation.JsonInclude;
import io.swagger.v3.oas.annotations.media.Schema;
import lombok.Builder;
import lombok.Data;

import java.time.LocalDateTime;
import java.util.List;

@Data
@Builder
@JsonInclude(JsonInclude.Include.NON_NULL)
@Schema(description = "当前登录用户视图")
public class CurrentUserVO {

    private Long id;
    private Long tenantId;
    private String tenantCode;
    private String tenantName;
    private String username;
    private String displayName;
    private String email;
    @Schema(description = "邮箱是否已验证。本人自助绑定成功后置真，解绑归零；"
            + "管理员改邮箱或 CSV 导入换了地址也会归零（新地址没人验证过）。"
            + "读不到用户行时该字段整体缺省，而不是 false，避免界面显示不真实的「未验证」状态")
    private Boolean emailVerified;
    private String mobile;
    @Schema(description = "手机号国家码，与 mobile 分列存储，绑定弹窗用它回填当前前缀")
    private String mobileCountryCode;
    private Boolean mobileVerified;
    private String avatar;
    private String locale;
    private String status;
    private String principalType;

    @Schema(description = "主责组织")
    private Long primaryOrgId;
    private String primaryOrgName;
    private List<Long> orgIds;

    private List<String> roleCodes;
    private List<String> permissionCodes;
    private List<String> groupCodes;

    private Boolean platformAdmin;
    private Boolean tenantAdmin;
    /**
     * 平台管理员正在「以哪个租户的身份操作」；未切换时整体缺省（{@code NON_NULL}）。
     *
     * <p>它与 {@link #tenantId} 刻意分开：后者是账号真正的归属租户，是会话 Cookie 名、
     * 令牌声明与登出的依据，切换租户不修改它。控制台依据这一对字段在刷新后重建「当前：租户 B」
     * 的横幅；缺少该字段时刷新后横幅消失，而写操作仍然落在 B。
     */
    @Schema(description = "平台管理员切换中的目标租户 ID；未切换时缺省")
    private Long actingTenantId;
    @Schema(description = "平台管理员切换中的目标租户编码；名称由控制台用租户列表补齐")
    private String actingTenantCode;
    private Boolean mfaEnabled;
    private String mfaFactors;
    private Boolean mustChangePassword;
    private Boolean passwordExpired;

    private String sessionId;
    private String loginIp;
    private LocalDateTime lastLoginAt;
    private LocalDateTime sessionExpireAt;
}
