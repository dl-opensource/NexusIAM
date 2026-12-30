package com.nexusiam.nhi.dto;

import com.nexusiam.common.api.PageQuery;
import io.swagger.v3.oas.annotations.media.Schema;
import lombok.Data;
import lombok.EqualsAndHashCode;

import java.time.LocalDateTime;

@Data
@EqualsAndHashCode(callSuper = true)
@Schema(description = "权限委派分页检索条件")
public class DelegationQuery extends PageQuery {

    @Schema(description = "USER/SERVICE_ACCOUNT/AGENT")
    private String delegatorType;

    private Long delegatorId;

    @Schema(description = "USER/AGENT/SERVICE_ACCOUNT")
    private String delegateType;

    private Long delegateId;

    @Schema(description = "ROLE/PERMISSION/RESOURCE/TOOL")
    private String scopeType;

    @Schema(description = "ACTIVE/EXPIRED/REVOKED/SUSPENDED")
    private String status;

    @Schema(description = "父委派标识，用于查看某条委派派生出的再委派")
    private String parentDelegationId;

    @Schema(description = "只看再委派（chain_depth > 1）")
    private Boolean chainedOnly;

    @Schema(description = "是否包含已过期/已撤销的记录，默认 false")
    private Boolean includeExpired;

    @Schema(description = "只看未来 N 天内到期的委派，0 或不传表示不过滤")
    private Integer expiringWithinDays;

    @Schema(description = "起始时间（含），按创建时间过滤")
    private LocalDateTime from;

    @Schema(description = "截止时间（不含），按创建时间过滤")
    private LocalDateTime to;
}
