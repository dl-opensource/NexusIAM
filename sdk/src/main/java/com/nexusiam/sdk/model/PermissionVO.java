package com.nexusiam.sdk.model;

import java.time.LocalDateTime;

/**
 * 权限点。
 *
 * <p>{@code code} 的格式为「资源:动作」，例如 {@code user:read}。
 * {@code builtin} 为真的内置权限点仅允许修改名称与描述，不可删除、不可改码。</p>
 *
 * <p>{@code tenantCode} 可能与本应用的租户不同：权限点列表默认同时返回平台目录
 * （{@code tenantCode = platform}）与本租户副本，按行自身的编码判断其所属层级。</p>
 */
public record PermissionVO(
        Long id,
        Long tenantId,
        String tenantCode,
        Long appId,
        String code,
        String name,
        String description,
        String resourceType,
        String resourcePattern,
        String action,
        String category,
        String riskLevel,
        String status,
        Boolean builtin,
        Boolean platform,
        LocalDateTime createdAt,
        LocalDateTime updatedAt) {
}
