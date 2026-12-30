package com.nexusiam.sdk.model;

import java.util.List;

/**
 * 权限点树：按模块分组，模块下再按资源分组。
 *
 * <p>该结构用于授权勾选器：一级为业务模块，二级为资源，叶子为可勾选的权限点。</p>
 */
public record PermissionTreeVO(String module, int total, List<ResourceNode> resources) {

    public PermissionTreeVO {
        resources = resources == null ? List.of() : List.copyOf(resources);
    }

    /** 同一资源下的权限点集合。 */
    public record ResourceNode(String resource, int total, List<PermissionVO> permissions) {

        public ResourceNode {
            permissions = permissions == null ? List.of() : List.copyOf(permissions);
        }
    }
}
