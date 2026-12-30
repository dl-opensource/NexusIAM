package com.nexusiam.ueba.dto;

import io.swagger.v3.oas.annotations.media.Schema;
import jakarta.validation.constraints.Pattern;
import jakarta.validation.constraints.Size;
import lombok.Data;

/**
 * 告警处置请求。
 *
 * <p>确认、指派、转调查、关单共用一个请求体：这些动作的差别只在目标状态，
 * 拆成四个 DTO 会产生四份几乎相同的校验注解，而调用方只需指定目标状态。</p>
 *
 * <p>{@code status} 允许为空，表示「只更新处置备注/指派人，不推进状态」，
 * 补充调查记录时使用该形态。状态机校验在服务层执行。</p>
 */
@Data
@Schema(description = "告警处置请求")
public class AlertActionRequest {

    @Pattern(regexp = "ACKNOWLEDGED|INVESTIGATING|RESOLVED|FALSE_POSITIVE|CLOSED",
            message = "目标状态非法")
    @Schema(description = "目标状态；为空表示不推进状态，仅更新备注与指派人",
            example = "ACKNOWLEDGED")
    private String status;

    @Size(max = 512, message = "处置备注最长 512 字符")
    @Schema(description = "处置备注；关单为 RESOLVED / FALSE_POSITIVE / CLOSED 时必填")
    private String resolutionNote;

    @Schema(description = "指派给的处置人用户 ID")
    private Long assigneeId;
}
