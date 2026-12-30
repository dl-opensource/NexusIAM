package com.nexusiam.sdk.model;

import java.time.LocalDateTime;
import java.util.List;

/**
 * 角色。
 *
 * <p>{@code builtin} 为真的内置角色不可改码、不可停用、不可删除，其编码也不能被自定义角色占用。
 * {@code platform} 为真表示属于平台层（{@code appId=0}），对租户内应用可见但不可修改；
 * 这类角色的 {@code tenantCode} 为固定值 {@code platform}，不是调用方租户编码。</p>
 */
public record RoleVO(
        Long id,
        Long tenantId,
        String tenantCode,
        String code,
        String name,
        String description,
        String type,
        String scopeType,
        Long scopeId,
        Long appId,
        List<Long> inheritRoleIds,
        List<String> mutuallyExclusive,
        Integer maxMembers,
        String riskLevel,
        Integer reviewIntervalDays,
        String status,
        Boolean builtin,
        Boolean platform,
        Long memberCount,
        String createdBy,
        LocalDateTime createdAt,
        LocalDateTime updatedAt) {

    public RoleVO {
        inheritRoleIds = inheritRoleIds == null ? List.of() : List.copyOf(inheritRoleIds);
        mutuallyExclusive = mutuallyExclusive == null ? List.of() : List.copyOf(mutuallyExclusive);
    }
}
