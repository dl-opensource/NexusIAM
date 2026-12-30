package com.nexusiam.governance.dto;

import com.nexusiam.common.api.PageQuery;
import io.swagger.v3.oas.annotations.media.Schema;
import lombok.Data;
import lombok.EqualsAndHashCode;

/**
 * 审查明细检索条件。审查人打开活动后主要按「待我处置」翻页，因此 reviewerId 与 decision 是最常用的两个条件。
 */
@Data
@EqualsAndHashCode(callSuper = true)
@Schema(description = "审查明细检索条件")
public class ReviewItemQuery extends PageQuery {

    @Schema(description = "PENDING/KEEP/REVOKE/MODIFY")
    private String decision;

    @Schema(description = "ROLE/APP")
    private String grantType;

    @Schema(description = "USER/GROUP/ORG/SERVICE_ACCOUNT/AGENT")
    private String subjectType;

    private Long subjectId;

    @Schema(description = "指定审查人")
    private Long reviewerId;

    @Schema(description = "只看分配给当前登录人的明细")
    private Boolean onlyMine;

    @Schema(description = "只看处置已真正落到授权表的明细")
    private Boolean applied;
}
