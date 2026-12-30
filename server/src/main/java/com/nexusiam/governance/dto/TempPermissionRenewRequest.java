package com.nexusiam.governance.dto;

import io.swagger.v3.oas.annotations.media.Schema;
import jakarta.validation.constraints.Max;
import jakarta.validation.constraints.Min;
import jakarta.validation.constraints.NotNull;
import jakarta.validation.constraints.Size;
import lombok.Data;

import java.io.Serializable;

/**
 * 临时权限续期入参。续期是"再延长一段时长"，不是"改到期时刻"，
 * 这样审计里能看到每一次延长了多久，而不是只看到最后一个结果。
 */
@Data
@Schema(description = "临时权限续期")
public class TempPermissionRenewRequest implements Serializable {

    @NotNull(message = "续期时长不能为空")
    @Min(value = 1, message = "续期时长至少 1 分钟")
    @Max(value = 43200, message = "单次续期最长 30 天")
    @Schema(description = "在当前到期时间基础上追加的分钟数", requiredMode = Schema.RequiredMode.REQUIRED)
    private Integer additionalMinutes;

    @Size(max = 512, message = "续期理由长度不能超过 512")
    @Schema(description = "续期理由，写入审计明细")
    private String reason;

    @Schema(description = "是否重新走审批；默认 false，低风险续期直接延长")
    private Boolean requireApproval = false;
}
