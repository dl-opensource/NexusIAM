package com.nexusiam.authz.vo;

import io.swagger.v3.oas.annotations.media.Schema;
import lombok.Data;

import java.util.ArrayList;
import java.util.List;

@Data
@Schema(description = "权限树：模块 → 资源 → 权限点")
public class PermissionTreeVO {

    @Schema(description = "模块名（nxi_permission.category）")
    private String module;

    @Schema(description = "模块下权限点总数")
    private int total;

    @Schema(description = "按资源类型分组的子节点")
    private List<ResourceNode> resources = new ArrayList<>();

    @Data
    @Schema(description = "资源节点")
    public static class ResourceNode {

        @Schema(description = "资源类型（nxi_permission.resource_type）")
        private String resource;

        private int total;

        private List<PermissionVO> permissions = new ArrayList<>();
    }
}
