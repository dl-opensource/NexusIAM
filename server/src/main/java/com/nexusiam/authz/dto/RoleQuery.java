package com.nexusiam.authz.dto;

import com.nexusiam.common.api.PageQuery;
import io.swagger.v3.oas.annotations.media.Schema;
import lombok.Data;
import lombok.EqualsAndHashCode;

@Data
@EqualsAndHashCode(callSuper = true)
@Schema(description = "角色分页检索条件")
public class RoleQuery extends PageQuery {

    @Schema(description = "SYSTEM/CUSTOM/APP")
    private String type;

    @Schema(description = "TENANT/ORG/APP")
    private String scopeType;

    @Schema(description = "按所属应用过滤，0 表示只看 IAM 平台自身；留空表示不过滤，平台与业务应用的角色都会列出")
    private Long appId;

    @Schema(description = "LOW/MEDIUM/HIGH/CRITICAL")
    private String riskLevel;

    @Schema(description = "ACTIVE/DISABLED")
    private String status;

    @Schema(description = "是否只看系统内置角色")
    private Boolean builtin;

    @Schema(description = "是否包含平台级（tenant_id = 0）角色，默认 true")
    private Boolean includePlatform = true;
}
