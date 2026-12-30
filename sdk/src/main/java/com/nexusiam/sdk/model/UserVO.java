package com.nexusiam.sdk.model;

import java.time.LocalDate;
import java.time.LocalDateTime;
import java.util.Map;

/**
 * 用户。
 *
 * <p>通过开放 API 获取的 {@code email} / {@code mobile} 恒为脱敏值：
 * 未脱敏原文仅供控制台内带审计留痕的人工查看，应用令牌无法获取。</p>
 *
 * <p>{@code tenantCode} 由服务端按该行数据的 {@code tenantId} 反查租户表回填，
 * 增删改时不需要也不应上送，租户由令牌对应的应用决定。</p>
 */
public record UserVO(
        Long id,
        String uuid,
        Long tenantId,
        String tenantCode,
        String username,
        String email,
        Boolean emailVerified,
        String mobile,
        Boolean mobileVerified,
        String mobileCountryCode,
        String nickname,
        String displayName,
        String realName,
        String avatar,
        String gender,
        LocalDate birthDate,
        String locale,
        String timezone,
        String employeeNo,
        String jobTitle,
        LocalDate hireDate,
        LocalDate leaveDate,
        Long primaryOrgId,
        String primaryOrgName,
        String status,
        String userType,
        Boolean platformAdmin,
        LocalDateTime passwordChangedAt,
        LocalDateTime passwordExpiredAt,
        Boolean mustChangePassword,
        Integer failedLoginCount,
        LocalDateTime lockedUntil,
        LocalDateTime lastLoginAt,
        String lastLoginIp,
        Boolean mfaEnabled,
        String mfaEnrolledFactors,
        String externalId,
        Long idSourceId,
        Map<String, Object> attributes,
        String remark,
        LocalDateTime createdAt,
        LocalDateTime updatedAt) {
}
