package com.nexusiam.identity.dto;

import com.nexusiam.common.tenant.TenantStamped;
import com.nexusiam.identity.entity.UserEntity;
import io.swagger.v3.oas.annotations.media.Schema;
import lombok.Data;

import java.time.LocalDate;
import java.time.LocalDateTime;
import java.util.Map;

@Data
@Schema(description = "用户信息")
public class UserVO implements TenantStamped {

    private Long id;

    @Schema(description = "对外主体标识，系统生成、不可复用、不随改名变化；不是凭据，与 id 同级不脱敏")
    private String uuid;

    private Long tenantId;

    @Schema(description = "租户编码；开放 API 按 tenantId 回填，控制台接口不返回")
    private String tenantCode;

    private String username;
    private String email;
    private Boolean emailVerified;
    private String mobile;
    private Boolean mobileVerified;
    private String mobileCountryCode;
    private String nickname;
    private String displayName;
    private String realName;
    private String avatar;
    private String gender;
    private LocalDate birthDate;
    private String locale;
    private String timezone;
    private String employeeNo;
    private String jobTitle;
    private LocalDate hireDate;
    private LocalDate leaveDate;
    private Long primaryOrgId;
    private String primaryOrgName;
    private String status;
    private String userType;
    private Boolean platformAdmin;
    private LocalDateTime passwordChangedAt;
    private LocalDateTime passwordExpiredAt;
    private Boolean mustChangePassword;
    private Integer failedLoginCount;
    private LocalDateTime lockedUntil;
    private LocalDateTime lastLoginAt;
    private String lastLoginIp;
    private Boolean mfaEnabled;
    private String mfaEnrolledFactors;
    private String externalId;
    private Long idSourceId;

    @Schema(description = "扩展属性，masked=1 的字段按权限脱敏")
    private Map<String, Object> attributes;

    private String remark;
    private LocalDateTime createdAt;
    private LocalDateTime updatedAt;

    public static UserVO from(UserEntity e) {
        UserVO vo = new UserVO();
        vo.setId(e.getId());
        vo.setUuid(e.getUuid());
        vo.setTenantId(e.getTenantId());
        vo.setUsername(e.getUsername());
        vo.setEmail(e.getEmail());
        vo.setEmailVerified(flag(e.getEmailVerified()));
        vo.setMobile(e.getMobile());
        vo.setMobileVerified(flag(e.getMobileVerified()));
        vo.setMobileCountryCode(e.getMobileCountryCode());
        vo.setNickname(e.getNickname());
        vo.setDisplayName(e.getDisplayName());
        vo.setRealName(e.getRealName());
        vo.setAvatar(e.getAvatar());
        vo.setGender(e.getGender());
        vo.setBirthDate(e.getBirthDate());
        vo.setLocale(e.getLocale());
        vo.setTimezone(e.getTimezone());
        vo.setEmployeeNo(e.getEmployeeNo());
        vo.setJobTitle(e.getJobTitle());
        vo.setHireDate(e.getHireDate());
        vo.setLeaveDate(e.getLeaveDate());
        vo.setPrimaryOrgId(e.getPrimaryOrgId());
        vo.setStatus(e.getStatus());
        vo.setUserType(e.getUserType());
        vo.setPlatformAdmin(flag(e.getIsPlatformAdmin()));
        vo.setPasswordChangedAt(e.getPasswordChangedAt());
        vo.setPasswordExpiredAt(e.getPasswordExpiredAt());
        vo.setMustChangePassword(flag(e.getMustChangePassword()));
        vo.setFailedLoginCount(e.getFailedLoginCount());
        vo.setLockedUntil(e.getLockedUntil());
        vo.setLastLoginAt(e.getLastLoginAt());
        vo.setLastLoginIp(e.getLastLoginIp());
        vo.setMfaEnabled(flag(e.getMfaEnabled()));
        vo.setMfaEnrolledFactors(e.getMfaEnrolledFactors());
        vo.setExternalId(e.getExternalId());
        vo.setIdSourceId(e.getIdSourceId());
        vo.setRemark(e.getRemark());
        vo.setCreatedAt(e.getCreatedAt());
        vo.setUpdatedAt(e.getUpdatedAt());
        return vo;
    }

    private static Boolean flag(Integer v) {
        return v != null && v == 1;
    }
}
