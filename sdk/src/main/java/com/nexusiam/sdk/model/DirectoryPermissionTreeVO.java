package com.nexusiam.sdk.model;

import java.util.List;

/**
 * 按租户分组的权限树。
 *
 * <p>分组是该租户视角的<b>生效</b>权限树：平台目录行未被本租户同码副本遮蔽时会出现在其中，
 * 此时其 {@code tenantCode} 仍为 {@code "platform"}，叶子上的编码才是该行的真实归属。
 * 树的租户归属由分组决定，单行归属由叶子决定。</p>
 */
public record DirectoryPermissionTreeVO(
        Long tenantId,
        String tenantCode,
        int total,
        List<PermissionTreeVO> tree) {

    public DirectoryPermissionTreeVO {
        tree = tree == null ? List.of() : List.copyOf(tree);
    }
}
