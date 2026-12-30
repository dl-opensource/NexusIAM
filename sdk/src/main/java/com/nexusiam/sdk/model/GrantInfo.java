package com.nexusiam.sdk.model;

import java.util.List;

/**
 * {@code /me/grants} 的返回：本应用实际拿到了哪些权限码。
 *
 * <p>权限码按 {@code app_id + permission_code} 授予，与用户的角色无关。
 * 出现 403 时应先与 {@code FactoryApiCatalog} 中声明的
 * {@code permission} 逐项比对，缺少任一权限码则对应接口不可调用。</p>
 */
public record GrantInfo(
        Long tenantId,
        String tenantCode,
        String appCode,
        String clientId,
        List<String> permissions) {

    public GrantInfo {
        permissions = permissions == null ? List.of() : List.copyOf(permissions);
    }

    public boolean has(String permissionCode) {
        return permissions.contains(permissionCode);
    }
}
