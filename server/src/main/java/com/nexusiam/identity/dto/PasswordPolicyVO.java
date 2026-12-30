package com.nexusiam.identity.dto;

import com.nexusiam.common.tenant.TenantContext;
import com.nexusiam.identity.entity.PasswordPolicyEntity;
import io.swagger.v3.oas.annotations.media.Schema;
import lombok.Data;

import java.time.LocalDateTime;

@Data
@Schema(description = "密码策略信息")
public class PasswordPolicyVO {

    private Long id;
    private Long tenantId;
    private String name;
    private Integer minLength;
    private Integer maxLength;
    private Boolean requireUppercase;
    private Boolean requireLowercase;
    private Boolean requireDigit;
    private Boolean requireSpecial;
    private Boolean disallowUsername;
    private Integer historyCount;
    private Integer expireDays;
    private Integer warnBeforeDays;
    private Integer maxFailedAttempts;
    private Integer lockDurationMinutes;
    private Boolean breachCheckEnabled;
    private String customRegex;
    private Boolean isDefault;
    private String status;

    /** 平台级策略（tenant_id=0）：对所有租户生效，只有平台管理员能改，前端据此隐藏编辑与删除 */
    @Schema(description = "平台级策略，租户管理员只读")
    private Boolean platform;

    private LocalDateTime createdAt;
    private LocalDateTime updatedAt;

    public static PasswordPolicyVO from(PasswordPolicyEntity e) {
        PasswordPolicyVO vo = new PasswordPolicyVO();
        vo.setId(e.getId());
        vo.setTenantId(e.getTenantId());
        vo.setName(e.getName());
        vo.setMinLength(e.getMinLength());
        vo.setMaxLength(e.getMaxLength());
        vo.setRequireUppercase(flag(e.getRequireUppercase()));
        vo.setRequireLowercase(flag(e.getRequireLowercase()));
        vo.setRequireDigit(flag(e.getRequireDigit()));
        vo.setRequireSpecial(flag(e.getRequireSpecial()));
        vo.setDisallowUsername(flag(e.getDisallowUsername()));
        vo.setHistoryCount(e.getHistoryCount());
        vo.setExpireDays(e.getExpireDays());
        vo.setWarnBeforeDays(e.getWarnBeforeDays());
        vo.setMaxFailedAttempts(e.getMaxFailedAttempts());
        vo.setLockDurationMinutes(e.getLockDurationMinutes());
        vo.setBreachCheckEnabled(flag(e.getBreachCheckEnabled()));
        vo.setCustomRegex(e.getCustomRegex());
        vo.setIsDefault(flag(e.getIsDefault()));
        vo.setStatus(e.getStatus());
        vo.setPlatform(e.getTenantId() != null && e.getTenantId() == TenantContext.PLATFORM_TENANT_ID);
        vo.setCreatedAt(e.getCreatedAt());
        vo.setUpdatedAt(e.getUpdatedAt());
        return vo;
    }

    private static Boolean flag(Integer v) {
        return v != null && v == 1;
    }
}
