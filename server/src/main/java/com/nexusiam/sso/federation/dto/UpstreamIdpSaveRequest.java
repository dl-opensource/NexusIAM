package com.nexusiam.sso.federation.dto;

import io.swagger.v3.oas.annotations.media.Schema;
import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.Pattern;
import jakarta.validation.constraints.Size;
import lombok.Data;

import java.util.List;
import java.util.Map;

/**
 * 上游身份提供方创建/更新请求。
 *
 * <p>{@code config} 的合法键由 {@code provider-catalog} 按 {@code type} 给出，
 * 保存时逐键校验；凭据键回传 {@code ******} 或 {@code __UNCHANGED__} 表示「沿用库中已存的密文」。</p>
 */
@Data
@Schema(description = "上游身份提供方保存请求")
public class UpstreamIdpSaveRequest {

    @Schema(description = "租户内唯一编码，出现在授权/回调路径上", example = "corp-wecom")
    @NotBlank(message = "编码不能为空")
    @Size(max = 64, message = "编码长度不能超过 64")
    @Pattern(regexp = "^[A-Za-z0-9][A-Za-z0-9._-]*$", message = "编码只允许字母、数字、点、下划线与中划线，且不能以符号开头")
    private String code;

    @Schema(description = "展示名称", example = "企业微信")
    @NotBlank(message = "名称不能为空")
    @Size(max = 128, message = "名称长度不能超过 128")
    private String name;

    @Schema(description = "提供方类型", example = "WECOM")
    @NotBlank(message = "类型不能为空")
    @Size(max = 32)
    private String type;

    @Size(max = 512)
    private String logo;

    @Size(max = 64)
    private String icon;

    @Schema(description = "协议参数，键集合由 provider-catalog 按 type 约定；凭据键落库前加密")
    private Map<String, Object> config;

    @Schema(description = "上游 claim -> IAM 字段映射，支持 a.b.c 点路径", example = "{\"email\":\"mail\",\"displayName\":\"name\"}")
    private Map<String, String> attributeMapping;

    @Schema(description = "账号关联策略：AUTO_BY_EMAIL/FIRST_LOGIN_MANUAL/FORBIDDEN/ADMIN_ONLY")
    @Pattern(regexp = "AUTO_BY_EMAIL|FIRST_LOGIN_MANUAL|FORBIDDEN|ADMIN_ONLY",
            message = "accountLinkPolicy 只能是 AUTO_BY_EMAIL/FIRST_LOGIN_MANUAL/FORBIDDEN/ADMIN_ONLY")
    private String accountLinkPolicy;

    @Schema(description = "首次登录是否自动建号")
    private Boolean autoProvision;

    @Schema(description = "可信邮箱域名列表")
    private List<String> trustedEmailDomains;

    @Schema(description = "自动建号时落地的组织 ID")
    private Long targetOrgId;

    @Schema(description = "组织落地模式：OFF/FIRST_ONLY/FOLLOW/PRIMARY_ONLY；留空按 OFF 处理",
            example = "FIRST_ONLY")
    @Pattern(regexp = "OFF|FIRST_ONLY|FOLLOW|PRIMARY_ONLY",
            message = "orgLandingMode 只能是 OFF/FIRST_ONLY/FOLLOW/PRIMARY_ONLY")
    private String orgLandingMode;

    @Schema(description = "部门标识按哪个身份源的 external_id 反查组织，orgLandingMode 非 OFF 时必填")
    private Long orgSourceId;

    @Schema(description = "上游返回体里部门标识的 claim 点路径，支持数组", example = "department")
    @Size(max = 128, message = "orgClaimPath 长度不能超过 128")
    private String orgClaimPath;

    @Schema(description = "自动建号时授予的角色编码列表")
    private List<String> defaultRoles;

    @Schema(description = "是否每次登录用上游属性刷新本地用户")
    private Boolean jitEnabled;

    @Schema(description = "是否在登录页展示按钮")
    private Boolean showOnLoginPage;

    private Integer sortNo;

    @Size(max = 64)
    private String buttonText;

    @Size(max = 16)
    private String buttonColor;

    @Schema(description = "ACTIVE/INACTIVE")
    @Pattern(regexp = "ACTIVE|INACTIVE", message = "status 只能是 ACTIVE 或 INACTIVE")
    private String status;
}
