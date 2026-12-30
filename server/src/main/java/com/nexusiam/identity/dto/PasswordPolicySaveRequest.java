package com.nexusiam.identity.dto;

import io.swagger.v3.oas.annotations.media.Schema;
import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.Size;
import lombok.Data;

@Data
@Schema(description = "密码策略保存请求")
public class PasswordPolicySaveRequest {

    @NotBlank(message = "策略名称不能为空")
    @Size(max = 64)
    private String name;

    private Integer minLength;
    private Integer maxLength;
    private Boolean requireUppercase;
    private Boolean requireLowercase;
    private Boolean requireDigit;
    private Boolean requireSpecial;
    private Boolean disallowUsername;

    @Schema(description = "禁止复用最近 N 个密码")
    private Integer historyCount;

    @Schema(description = "密码有效期天数，0 表示永不过期")
    private Integer expireDays;

    private Integer warnBeforeDays;
    private Integer maxFailedAttempts;
    private Integer lockDurationMinutes;
    private Boolean breachCheckEnabled;

    @Size(max = 512)
    private String customRegex;

    private Boolean isDefault;

    @Schema(description = "ACTIVE/DISABLED")
    private String status;
}
