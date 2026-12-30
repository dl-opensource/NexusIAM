package com.nexusiam.sso.cas.dto;

import com.nexusiam.common.api.PageQuery;
import io.swagger.v3.oas.annotations.media.Schema;
import lombok.Data;
import lombok.EqualsAndHashCode;

@Data
@EqualsAndHashCode(callSuper = true)
@Schema(description = "CAS 服务分页检索条件")
public class CasServiceQuery extends PageQuery {

    @Schema(description = "1.0/2.0/3.0")
    private String protocolVersion;

    @Schema(description = "ACTIVE/DISABLED")
    private String status;

    @Schema(description = "平台管理员可指定租户，租户管理员忽略该参数")
    private Long tenantId;
}
