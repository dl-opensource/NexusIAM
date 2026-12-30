package com.nexusiam.authz.dto;

import com.nexusiam.common.api.PageQuery;
import io.swagger.v3.oas.annotations.media.Schema;
import lombok.Data;
import lombok.EqualsAndHashCode;

@Data
@EqualsAndHashCode(callSuper = true)
@Schema(description = "权限点分页检索条件")
public class PermissionQuery extends PageQuery {

    @Schema(description = "按模块（category）过滤")
    private String category;

    @Schema(description = "按所属应用过滤，0 表示只看 IAM 平台自身；留空表示不过滤，平台与业务应用的权限点都会列出")
    private Long appId;

    @Schema(description = "按资源类型过滤")
    private String resourceType;

    @Schema(description = "按操作过滤")
    private String action;

    @Schema(description = "LOW/MEDIUM/HIGH/CRITICAL")
    private String riskLevel;

    @Schema(description = "ACTIVE/DISABLED")
    private String status;

    @Schema(description = "是否只看系统内置权限点")
    private Boolean builtin;

    @Schema(description = "是否包含平台级（tenant_id = 0）权限点，默认 true")
    private Boolean includePlatform = true;
}
