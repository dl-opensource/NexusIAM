package com.nexusiam.openapi.dto;

import com.nexusiam.common.api.PageQuery;
import io.swagger.v3.oas.annotations.media.Schema;
import lombok.Data;
import lombok.EqualsAndHashCode;

@Data
@EqualsAndHashCode(callSuper = true)
@Schema(description = "用户组分页查询参数")
public class OpenApiGroupQuery extends PageQuery {

    @Schema(description = "STATIC/DYNAMIC，留空表示全部")
    private String type;
}
