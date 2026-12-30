package com.nexusiam.identity.dto;

import io.swagger.v3.oas.annotations.media.Schema;
import jakarta.validation.constraints.Email;
import jakarta.validation.constraints.Size;
import lombok.Data;

import java.time.LocalDate;
import java.util.List;
import java.util.Map;

@Data
@Schema(description = "用户更新请求，仅更新非空字段")
public class UserUpdateRequest {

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

    private LocalDate leaveDate;

    private Long primaryOrgId;

    @Schema(description = "兼职组织 ID 列表，传入即全量覆盖")
    private List<Long> orgIds;

    @Schema(description = "EMPLOYEE/CONTRACTOR/SERVICE/GUEST")
    private String userType;

    @Schema(description = "扩展属性，传入即按 Schema 校验后全量合并")
    private Map<String, Object> attributes;

    @Size(max = 512)
    private String remark;
}
