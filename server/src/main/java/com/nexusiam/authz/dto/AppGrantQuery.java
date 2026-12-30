package com.nexusiam.authz.dto;

import com.nexusiam.common.api.PageQuery;
import io.swagger.v3.oas.annotations.media.Schema;
import lombok.Data;
import lombok.EqualsAndHashCode;

@Data
@EqualsAndHashCode(callSuper = true)
@Schema(description = "应用授权检索条件")
public class AppGrantQuery extends PageQuery {

    private Long appId;

    @Schema(description = "USER/GROUP/ROLE/ORG")
    private String subjectType;

    private Long subjectId;

    @Schema(description = "应用内角色")
    private String appRole;

    @Schema(description = "是否包含已过期授权，默认 false")
    private Boolean includeExpired = false;

    @Schema(description = "是否包含平台级（tenant_id = 0）授权，默认 true")
    private Boolean includePlatform = true;
}
