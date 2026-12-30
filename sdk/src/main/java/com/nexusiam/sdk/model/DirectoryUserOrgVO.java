package com.nexusiam.sdk.model;

import java.time.LocalDateTime;

/** 用户 ↔ 组织关系行，目录同步用。{@code tenantCode} 由服务端按 {@code tenantId} 回填。 */
public record DirectoryUserOrgVO(
        Long id,
        Long tenantId,
        String tenantCode,
        Long userId,
        Long orgId,
        Boolean primary,
        String jobTitle,
        Integer sortNo,
        LocalDateTime createdAt) {
}
