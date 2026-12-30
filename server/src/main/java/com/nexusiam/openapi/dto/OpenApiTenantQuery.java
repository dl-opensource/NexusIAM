package com.nexusiam.openapi.dto;

import com.nexusiam.common.api.PageQuery;
import io.swagger.v3.oas.annotations.media.Schema;
import lombok.Data;
import lombok.EqualsAndHashCode;

@Data
@EqualsAndHashCode(callSuper = true)
@Schema(description = "租户分页查询参数")
public class OpenApiTenantQuery extends PageQuery {

    @Schema(description = "ACTIVE/SUSPENDED/ARCHIVED，留空表示全部")
    private String status;

    /** 词表与服务端 {@code SubjectIdentity.TYPES} 一致；取值不在词表内时返回空列表，不报错。 */
    @Schema(description = "租户类型 ENTERPRISE/GOVERNMENT/PUBLIC_INSTITUTION/SOCIAL_ORG/INDIVIDUAL/OTHER，留空表示全部")
    private String type;
}
