package com.nexusiam.identity.dto;

import com.nexusiam.common.api.PageQuery;
import io.swagger.v3.oas.annotations.media.Schema;
import lombok.Data;
import lombok.EqualsAndHashCode;

@Data
@EqualsAndHashCode(callSuper = true)
@Schema(description = "邀请码分页检索条件")
public class InvitationQuery extends PageQuery {

    @Schema(description = "ACTIVE/DISABLED")
    private String status;

    @Schema(description = "仅返回当前可用的（启用、未过期、配额未耗尽）")
    private Boolean usable;
}