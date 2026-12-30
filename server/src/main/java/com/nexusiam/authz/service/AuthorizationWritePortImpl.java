package com.nexusiam.authz.service;

import com.nexusiam.authz.spi.AuthorizationWritePort;
import lombok.RequiredArgsConstructor;
import org.springframework.stereotype.Service;

import java.util.Collection;

/**
 * {@link AuthorizationWritePort} 的实现：把端口调用转发给 {@link RoleService} 与
 * {@link PermissionService}，与 {@code identity.service.UserWritePortImpl} 同构。
 *
 * <p>本身不含业务规则——匹配、查重、缓存失效、审计与事件都在被转发的服务里，
 * 这一层存在的唯一理由是让同步引擎依赖 {@code authz.spi} 而不是 {@code authz.service} 的内部形状。</p>
 */
@Service
@RequiredArgsConstructor
public class AuthorizationWritePortImpl implements AuthorizationWritePort {

    private final RoleService roleService;
    private final PermissionService permissionService;

    @Override
    public Long upsertPermission(PermissionUpsertRequest request) {
        return permissionService.upsertFromSource(request);
    }

    @Override
    public Long upsertRole(RoleUpsertRequest request) {
        return roleService.upsertFromSource(request);
    }

    @Override
    public void replaceRolePermissions(Long tenantId, Long roleId, Collection<Long> permissionIds) {
        roleService.bindPermissions(tenantId, roleId, permissionIds);
    }
}
