package com.nexusiam.authz.dto;

import com.nexusiam.common.api.PageQuery;
import io.swagger.v3.oas.annotations.media.Schema;
import lombok.Data;
import lombok.EqualsAndHashCode;

import java.time.LocalDateTime;

@Data
@EqualsAndHashCode(callSuper = true)
@Schema(description = "主体角色绑定检索条件")
public class SubjectRoleQuery extends PageQuery {

    @Schema(description = "USER/GROUP/ORG/SERVICE_ACCOUNT/AGENT")
    private String subjectType;

    private Long subjectId;

    private Long roleId;

    @Schema(description = "按生效组织范围过滤")
    private Long orgId;

    @Schema(description = "ACTIVE/REVOKED")
    private String status;

    @Schema(description = "MANUAL/RULE/APPROVAL/SYNC")
    private String source;

    @Schema(description = "只看到期时间早于该时刻的绑定（到期预警）")
    private LocalDateTime expireBefore;

    @Schema(description = "是否包含已过期绑定，默认 false")
    private Boolean includeExpired = false;

    @Schema(description = "是否包含平台级（tenant_id = 0）绑定，默认 true")
    private Boolean includePlatform = true;
}
