package com.nexusiam.openapi.dto;

import io.swagger.v3.oas.annotations.media.Schema;
import lombok.Data;

@Data
@Schema(description = "组织树查询参数")
public class OpenApiOrgTreeQuery {

    @Schema(description = "子树根节点 ID，留空表示整棵树")
    private Long rootId;

    @Schema(description = "关键字，命中节点及其祖先")
    private String keyword;
}
