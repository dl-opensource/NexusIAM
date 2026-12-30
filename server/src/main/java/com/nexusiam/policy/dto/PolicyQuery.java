package com.nexusiam.policy.dto;

import com.nexusiam.common.api.PageQuery;
import io.swagger.v3.oas.annotations.media.Schema;
import lombok.Data;
import lombok.EqualsAndHashCode;

@Data
@EqualsAndHashCode(callSuper = true)
@Schema(description = "策略分页检索条件")
public class PolicyQuery extends PageQuery {

    @Schema(description = "策略编码，精确匹配")
    private String code;

    @Schema(description = "策略名称，模糊匹配")
    private String name;

    @Schema(description = "授权模型", allowableValues = {"ACL", "RBAC", "ABAC", "PBAC"})
    private String model;

    @Schema(description = "定义类型", allowableValues = {"DSL", "JSON"})
    private String definitionType;

    @Schema(description = "是否启用")
    private Boolean enabled;

    @Schema(description = "是否影子模式")
    private Boolean dryRun;

    @Schema(description = "是否系统内置")
    private Boolean systemBuiltin;

    @Schema(description = "命中效果", allowableValues = {"ALLOW", "DENY", "STEP_UP"})
    private String effectOnMatch;

    @Schema(description = "包含平台级策略（tenant_id = 0）", defaultValue = "true")
    private boolean includePlatform = true;
}
