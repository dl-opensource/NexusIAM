package com.nexusiam.identity.dto;

import io.swagger.v3.oas.annotations.media.Schema;
import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.Pattern;
import jakarta.validation.constraints.Size;
import lombok.Data;

/**
 * 扩展字段启停请求。
 *
 * <p>独立于 {@link UserAttrSchemaSaveRequest} 的原因是语义差异：停用/启用是有后果的动作，
 * 审计必须包含字段编码、前后状态与原因，而编辑保存路径没有原因这一项，
 * 也不应因修改描述而改变字段的可见性。</p>
 */
@Data
@Schema(description = "用户扩展字段停用 / 恢复请求")
public class UserAttrSchemaStatusRequest {

    @Schema(description = "目标状态：ACTIVE 恢复 / DISABLED 停用")
    @NotBlank(message = "状态不能为空")
    @Pattern(regexp = "ACTIVE|DISABLED|active|disabled", message = "状态只允许 ACTIVE 或 DISABLED")
    private String status;

    /** 必填。会写进审计明细，是事后判断这次启停是否正当的唯一线索。 */
    @NotBlank(message = "请填写停用 / 恢复该字段的原因")
    @Size(max = 200)
    private String reason;
}
