package com.nexusiam.authz.support;

/**
 * 内置权限点定义。由引导组件（DataBootstrap）在租户初始化时批量播种，
 * {@code module} 落库到 nxi_permission.category，{@code resource} 落库到 resource_type。
 *
 * @param code        权限编码，租户内唯一
 * @param name        展示名称
 * @param module      所属模块（category）
 * @param resource    资源类型（resource_type）
 * @param action      操作，read/write/delete/approve/*
 * @param description 描述
 * @param builtin     是否系统内置（内置项不可编辑与删除）
 */
public record PermissionDefinition(String code,
                                   String name,
                                   String module,
                                   String resource,
                                   String action,
                                   String description,
                                   boolean builtin) {

    public static PermissionDefinition of(String code, String name, String module, String resource, String action) {
        return new PermissionDefinition(code, name, module, resource, action, null, true);
    }

    public static PermissionDefinition builtin(String code, String name, String module, String resource,
                                               String action, String description) {
        return new PermissionDefinition(code, name, module, resource, action, description, true);
    }

    public String safeAction() {
        return action == null || action.isBlank() ? "*" : action.trim();
    }

    public String safeModule() {
        return module == null || module.isBlank() ? "GENERAL" : module.trim();
    }

    public String safeResource() {
        return resource == null || resource.isBlank() ? "GENERIC" : resource.trim();
    }
}
