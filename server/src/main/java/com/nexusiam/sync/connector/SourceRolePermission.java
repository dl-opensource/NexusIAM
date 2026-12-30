package com.nexusiam.sync.connector;

import lombok.Builder;
import lombok.Data;

import java.util.LinkedHashMap;
import java.util.Map;

/**
 * 归一化的源「角色-权限」关联行。两端都用外部标识，由 SyncEngine 换成本轮落库后的内部 ID。
 *
 * <p>{@code effect} 只接受 ALLOW：{@code nxi_role_permission.effect = DENY} 至今没有任何代码写入，
 * 权限码展开（{@code PermissionMapper.selectCodesByRoleIds}）也一律过滤 {@code effect = 'ALLOW'}，
 * 所以同步一条 DENY 进来只会得到一行「界面上看得见、鉴权时永远不生效」的死绑定。
 * 遇到 DENY 由 SyncEngine 记一条 SKIP 并写明原因，不静默改写成 ALLOW。</p>
 */
@Data
@Builder
public class SourceRolePermission {

    private String roleExternalId;
    private String permissionExternalId;
    /** ALLOW/DENY，空按 ALLOW 处理 */
    private String effect;
    private Map<String, Object> rawAttributes;

    public Map<String, Object> safeRawAttributes() {
        return rawAttributes == null ? new LinkedHashMap<>() : rawAttributes;
    }

    public String label() {
        return roleExternalId + " -> " + permissionExternalId;
    }
}
