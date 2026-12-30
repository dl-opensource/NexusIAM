package com.nexusiam.identity.dto;

import io.swagger.v3.oas.annotations.media.Schema;
import jakarta.validation.constraints.Email;
import jakarta.validation.constraints.Min;
import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.Pattern;
import jakarta.validation.constraints.Size;
import lombok.Data;

import java.time.LocalDateTime;

@Data
@Schema(description = "租户创建/更新请求")
public class TenantSaveRequest {

    @Schema(description = "租户编码，创建后不可修改")
    @NotBlank(message = "租户编码不能为空")
    @Pattern(regexp = "^[a-z][a-z0-9-]{1,63}$", message = "租户编码只允许小写字母、数字与中划线，且以字母开头")
    private String code;

    @NotBlank(message = "租户名称不能为空")
    @Size(max = 128)
    private String name;

    @Size(max = 128)
    private String displayName;

    /**
     * 租户类型。词表见 {@code SubjectIdentity.TYPES}，校验在服务端：本请求字段是自由字符串，
     * 不在此另加正则，避免同一词表维护两份而分叉。新建时为空按 {@code ENTERPRISE} 落位，
     * 更新时为空表示不修改。
     */
    @Schema(description = "租户类型：ENTERPRISE/GOVERNMENT/PUBLIC_INSTITUTION/SOCIAL_ORG/INDIVIDUAL/OTHER")
    @Size(max = 24)
    private String tenantType;

    /**
     * 登记证件类型。与号码是一组，成对校验：号码为空时只能是 {@code NONE}。
     */
    @Schema(description = "登记证件类型：USCC/OVERSEAS/NONE；号码为空时只能是 NONE")
    @Size(max = 24)
    private String credentialType;

    /**
     * 主体登记号码。没有 {@code @Size}：服务先把空白去掉再转大写，长度上限（{@code 32}）
     * 按归一后的值判。在原始串上卡长度，会把「91 3501 00M0 0010 0Y43」这种带分组的写法直接拒绝。
     * {@code USCC} 还多走一道国标校验位。
     *
     * <p>传空串与不传同一回事，都是「清空号码」（号码列可空，见 {@code TenantService.clearTenantColumns}）。</p>
     */
    @Schema(description = "主体登记号码；按 credentialType 解释，空串表示清空")
    private String socialCreditCode;

    /** 登记全称，与 {@code name} 并列存在且语义不同：后者是平台内的显示名称，前者是营业执照上的法定名称。 */
    @Schema(description = "登记全称（营业执照/登记证书上的名称）")
    @Size(max = 128)
    private String legalName;

    @Size(max = 32)
    private String plan;

    @Size(max = 16)
    private String defaultLocale;

    @Schema(description = "主域名，如 acme.nexusiam.local")
    @Size(max = 255)
    private String domain;

    @Email(message = "联系邮箱格式不正确")
    @Size(max = 128)
    private String contactEmail;

    @Size(max = 32)
    private String contactPhone;

    /** 联系人姓名。邮箱与电话已有，缺一个名字时只能对着一个工单邮箱不知道找谁。 */
    @Size(max = 64)
    private String contactName;

    @Schema(description = "是否默认租户")
    private Boolean isDefault;

    @Schema(description = "是否允许跨租户联邦")
    private Boolean federationEnabled;

    @Schema(description = "用户数配额，0 表示不限")
    @Min(value = 0, message = "用户数配额不能为负数，0 表示不限")
    private Integer maxUsers;

    @Schema(description = "应用数配额，0 表示不限")
    @Min(value = 0, message = "应用数配额不能为负数，0 表示不限")
    private Integer maxApps;

    @Schema(description = "存储量配额（字节），0 表示不限")
    @Min(value = 0, message = "存储量配额不能为负数，0 表示不限")
    private Long maxStorageBytes;

    @Schema(description = "接口速率配额（每分钟请求数），0 表示不限")
    @Min(value = 0, message = "接口速率配额不能为负数，0 表示不限")
    private Integer maxApiRpm;

    /**
     * 租户到期时刻。null 表示不设到期（清除已有的到期时间）。
     *
     * <p>整体覆盖而不是「null 表示不改」：控制台表单是整份提交的，清空日期控件后前端传的
     * 正是显式 null。校验在服务端（{@code TenantService#validateExpireAt}）：必须晚于当前时间，
     * 且默认租户不允许设置——到期会连平台管理员自己的登录入口一起拦住。</p>
     */
    @Schema(description = "租户到期时刻，null 表示不设到期；必须是未来时间，默认租户不可设置")
    private LocalDateTime expireAt;

    @Size(max = 512)
    private String remark;
}
