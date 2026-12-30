package com.nexusiam.identity.dto;

import io.swagger.v3.oas.annotations.media.Schema;
import jakarta.validation.constraints.Email;
import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.Pattern;
import jakarta.validation.constraints.Size;
import lombok.Data;

import java.time.LocalDate;
import java.util.List;
import java.util.Map;

@Data
@Schema(description = "用户创建请求")
public class UserCreateRequest {

    @NotBlank(message = "用户名不能为空")
    @Pattern(regexp = "^[A-Za-z0-9._@-]{2,64}$", message = "用户名只允许字母、数字及 . _ @ -，长度 2-64")
    private String username;

    @Email(message = "邮箱格式不正确")
    @Size(max = 128)
    private String email;

    @Size(max = 32)
    private String mobile;

    @Size(max = 8)
    private String mobileCountryCode;

    @Size(max = 64)
    private String nickname;

    @Size(max = 128)
    private String displayName;

    @Size(max = 64)
    private String realName;

    @Size(max = 512)
    private String avatar;

    private String gender;

    private LocalDate birthDate;

    @Size(max = 16)
    private String locale;

    @Size(max = 64)
    private String timezone;

    @Size(max = 64)
    private String employeeNo;

    @Size(max = 128)
    private String jobTitle;

    private LocalDate hireDate;

    @Schema(description = "主组织 ID")
    private Long primaryOrgId;

    @Schema(description = "兼职组织 ID 列表")
    private List<Long> orgIds;

    @Schema(description = "初始状态，默认 PENDING_ACTIVATION")
    private String status;

    @Schema(description = "EMPLOYEE/CONTRACTOR/SERVICE/GUEST")
    private String userType;

    @Schema(description = "初始密码，为空则不创建口令凭证（走邀请/重置流程）")
    private String rawPassword;

    @Schema(description = "是否强制首次登录改密")
    private Boolean mustChangePassword;

    @Schema(description = "扩展属性，按 Schema 校验")
    private Map<String, Object> attributes;

    @Size(max = 512)
    private String remark;
}
