package com.nexusiam.identity.dto;

import com.nexusiam.common.api.PageQuery;
import io.swagger.v3.oas.annotations.media.Schema;
import lombok.Data;
import lombok.EqualsAndHashCode;

@Data
@EqualsAndHashCode(callSuper = true)
@Schema(description = "用户分页检索条件")
public class UserQuery extends PageQuery {

    @Schema(description = "按组织过滤：主组织或任一兼职组织命中即算（见 nxi_user_org）")
    private Long orgId;

    @Schema(description = "是否连同全部子孙组织一起筛，默认 true")
    private Boolean includeSubOrgs = true;

    @Schema(description = "PENDING_ACTIVATION/ACTIVE/SUSPENDED/OFFBOARDED/LOCKED")
    private String status;

    @Schema(description = "EMPLOYEE/CONTRACTOR/SERVICE/GUEST")
    private String userType;

    @Schema(description = "是否返回未脱敏的扩展属性")
    private Boolean unmasked = false;
}
