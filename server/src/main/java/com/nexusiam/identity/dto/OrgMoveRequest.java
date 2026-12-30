package com.nexusiam.identity.dto;

import io.swagger.v3.oas.annotations.media.Schema;
import jakarta.validation.constraints.NotNull;
import lombok.Data;

@Data
@Schema(description = "组织移动请求")
public class OrgMoveRequest {

    @Schema(description = "新的父组织 ID，0 表示移动为根节点")
    @NotNull(message = "newParentId 不能为空")
    private Long newParentId;

    private Integer sortNo;
}
