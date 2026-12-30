package com.nexusiam.sdk.model;

import java.util.List;

/**
 * 覆盖角色权限。
 *
 * <p>全量替换语义：本次未传的权限会被回收。传空列表表示清空该角色的全部权限，
 * 仅持有不完整权限 ID 列表时不应调用本接口。</p>
 */
public class RolePermissionBindRequest {

    private List<Long> permissionIds;

    public RolePermissionBindRequest() {
    }

    public RolePermissionBindRequest(List<Long> permissionIds) {
        this.permissionIds = permissionIds;
    }

    public List<Long> getPermissionIds() {
        return permissionIds;
    }

    public RolePermissionBindRequest setPermissionIds(List<Long> permissionIds) {
        this.permissionIds = permissionIds;
        return this;
    }
}
