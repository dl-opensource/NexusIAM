package com.nexusiam.sdk.api;

import com.nexusiam.sdk.http.HttpTransport;
import com.nexusiam.sdk.model.BindingDiff;
import com.nexusiam.sdk.model.DeleteOptions;
import com.nexusiam.sdk.model.PageResult;
import com.nexusiam.sdk.model.PermissionVO;
import com.nexusiam.sdk.model.RolePermissionBindRequest;
import com.nexusiam.sdk.model.RolePermissionsView;
import com.nexusiam.sdk.model.RoleQuery;
import com.nexusiam.sdk.model.RoleSaveRequest;
import com.nexusiam.sdk.model.RoleVO;

import java.util.List;

/**
 * 角色管理。
 *
 * <p>权限码相互独立：读取 {@code role:read}，创建 {@code role:create}，
 * 更新 {@code role:update}，删除 {@code role:delete}，修改权限绑定 {@code role:bind}。
 * 仅被授予 {@code role:read} 的应用无法修改绑定，这是预期的授权边界。</p>
 */
public final class RolesApi {

    private static final String BASE = "roles";

    private final HttpTransport transport;

    public RolesApi(HttpTransport transport) {
        this.transport = transport;
    }

    /** 分页查询角色。 */
    public PageResult<RoleVO> list(RoleQuery query) {
        return transport.getPage(BASE, transport.queryOf(query), RoleVO.class);
    }

    /** 查询角色详情。 */
    public RoleVO get(long roleId) {
        return transport.get(BASE + '/' + HttpTransport.segment(roleId), null, RoleVO.class);
    }

    /** 创建角色，返回新角色 ID。内置角色编码不可占用。 */
    public Long create(RoleSaveRequest request) {
        return Results.requiredLong(transport.nodeSend("POST", BASE, request), "id");
    }

    /** 更新角色。内置角色不可改码、不可停用。 */
    public void update(long roleId, RoleSaveRequest request) {
        transport.putIgnoreResponse(BASE + '/' + HttpTransport.segment(roleId), request);
    }

    /** 删除角色。仍被主体引用时会被拒绝，需要先解绑。 */
    public void delete(long roleId) {
        transport.delete(BASE + '/' + HttpTransport.segment(roleId), null);
    }

    /** 删除角色，可要求强制删除。 */
    public void delete(long roleId, DeleteOptions options) {
        transport.delete(BASE + '/' + HttpTransport.segment(roleId), options);
    }

    /** 角色当前生效的权限点全集（含继承）。 */
    public List<PermissionVO> effectivePermissions(long roleId) {
        RolePermissionsView view = transport.get(
                BASE + '/' + HttpTransport.segment(roleId) + "/permissions", null, RolePermissionsView.class);
        return view == null ? List.of() : view.permissions();
    }

    /**
     * 全量覆盖角色的权限绑定，返回本次新增与回收的权限码。
     *
     * <p>全量替换：不在 {@code permissionIds} 中的现有权限会被回收。传空列表表示清空。</p>
     */
    public BindingDiff bindPermissions(long roleId, List<Long> permissionIds) {
        return transport.put(BASE + '/' + HttpTransport.segment(roleId) + "/permissions",
                new RolePermissionBindRequest(permissionIds), BindingDiff.class);
    }
}
