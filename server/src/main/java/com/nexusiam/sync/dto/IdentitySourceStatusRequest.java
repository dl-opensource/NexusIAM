package com.nexusiam.sync.dto;

import io.swagger.v3.oas.annotations.media.Schema;
import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.Pattern;
import lombok.Data;

/**
 * 身份源启停请求。
 *
 * <p>停用会同时解除该身份源的 cron 定时触发（{@code SyncScheduler}），
 * 但已排队的运行中任务不会被强制打断——请用 {@code POST /api/v1/sync-jobs/{id}/cancel}。</p>
 */
@Data
@Schema(description = "身份源启停请求")
public class IdentitySourceStatusRequest {

    @NotBlank(message = "状态不能为空")
    @Pattern(regexp = "ACTIVE|DISABLED", message = "状态只允许 ACTIVE/DISABLED")
    @Schema(description = "ACTIVE=启用，DISABLED=停用", example = "ACTIVE")
    private String status;
}
