package com.nexusiam.sdk.model;

import java.time.LocalDateTime;

/**
 * 角色 ↔ 权限点关系行，目录同步用。
 *
 * <p>仅包含 {@code permissionId}：权限码按 ID 关联 {@link PermissionVO} 清单。
 * {@code effect} 为 {@code DENY} 表示显式收权，不参与权限码展开；仅计算 {@code ALLOW}
 * 会使本地得出的权限范围宽于平台侧。</p>
 */
public record DirectoryRolePermissionVO(
        Long id,
        Long tenantId,
        String tenantCode,
        Long roleId,
        Long permissionId,
        String effect,
        String conditionExpr,
        LocalDateTime createdAt) {
}
