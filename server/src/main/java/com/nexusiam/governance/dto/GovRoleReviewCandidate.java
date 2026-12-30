package com.nexusiam.governance.dto;

import io.swagger.v3.oas.annotations.media.Schema;
import lombok.Data;

import java.io.Serializable;

/**
 * 到达审查周期的角色投影，供定时任务自动建审查活动使用。
 * 只取需要的列，避免治理模块的只读查询回传授权模块的实体。
 */
@Data
@Schema(description = "到期待审查的角色")
public class GovRoleReviewCandidate implements Serializable {

    private Long id;

    private Long tenantId;

    private String code;

    private String name;

    private String riskLevel;

    private Integer reviewIntervalDays;
}
