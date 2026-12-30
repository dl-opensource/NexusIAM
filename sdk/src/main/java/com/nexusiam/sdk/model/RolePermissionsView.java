package com.nexusiam.sdk.model;

import java.util.List;

/**
 * {@code roles().effectivePermissions(...)} 的原始返回形状。
 *
 * <p>服务端将角色 ID 与权限全集一并置于 {@code data}，SDK 保留该结构而非
 * 仅返回列表：调用方通常需要 {@code roleId} 记录日志，无需再次查询。</p>
 */
public record RolePermissionsView(Long roleId, List<PermissionVO> permissions) {

    public RolePermissionsView {
        permissions = permissions == null ? List.of() : List.copyOf(permissions);
    }
}
