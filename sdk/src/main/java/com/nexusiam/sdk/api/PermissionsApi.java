package com.nexusiam.sdk.api;

import com.nexusiam.sdk.http.HttpTransport;
import com.nexusiam.sdk.model.PageResult;
import com.nexusiam.sdk.model.PermissionQuery;
import com.nexusiam.sdk.model.PermissionSaveRequest;
import com.nexusiam.sdk.model.PermissionTreeVO;
import com.nexusiam.sdk.model.PermissionVO;

import java.util.List;

/**
 * 权限点管理，需要 {@code permission:read} / {@code permission:create} /
 * {@code permission:update} / {@code permission:delete}。
 *
 * <p>此处权限点是应用可调用开放接口的编码，与用户的角色授权相互独立。
 * 确认应用实际获得的权限码使用 {@code access().grants()}。</p>
 */
public final class PermissionsApi {

    private static final String BASE = "permissions";

    private final HttpTransport transport;

    public PermissionsApi(HttpTransport transport) {
        this.transport = transport;
    }

    /** 分页查询权限点。 */
    public PageResult<PermissionVO> list(PermissionQuery query) {
        return transport.getPage(BASE, transport.queryOf(query), PermissionVO.class);
    }

    /** 权限点树，按模块分组，用于渲染授权勾选器。 */
    public List<PermissionTreeVO> tree() {
        return transport.getList(BASE + "/tree", null, PermissionTreeVO.class);
    }

    /** 查询单个权限点。 */
    public PermissionVO get(long permissionId) {
        return transport.get(BASE + '/' + HttpTransport.segment(permissionId), null, PermissionVO.class);
    }

    /** 创建权限点，返回新权限点 ID。编码形如 {@code 资源:动作}，租户内唯一。 */
    public Long create(PermissionSaveRequest request) {
        return Results.requiredLong(transport.nodeSend("POST", BASE, request), "id");
    }

    /** 更新权限点。内置权限点仅允许改名称与描述。 */
    public void update(long permissionId, PermissionSaveRequest request) {
        transport.putIgnoreResponse(BASE + '/' + HttpTransport.segment(permissionId), request);
    }

    /** 删除权限点。内置权限点不可删除，仍被角色引用时也会被拒绝。 */
    public void delete(long permissionId) {
        transport.delete(BASE + '/' + HttpTransport.segment(permissionId), null);
    }
}
