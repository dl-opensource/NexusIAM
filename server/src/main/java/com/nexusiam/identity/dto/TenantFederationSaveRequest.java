package com.nexusiam.identity.dto;

import io.swagger.v3.oas.annotations.media.Schema;
import jakarta.validation.constraints.NotNull;
import lombok.Data;

import java.util.List;

@Data
@Schema(description = "跨租户联邦授权保存请求")
public class TenantFederationSaveRequest {

    @Schema(description = "用户所属租户 ID")
    @NotNull(message = "homeTenantId 不能为空")
    private Long homeTenantId;

    @Schema(description = "被访问租户 ID")
    @NotNull(message = "guestTenantId 不能为空")
    private Long guestTenantId;

    @Schema(description = "允许访问的应用 ID 列表，空表示全部")
    private List<Long> allowedAppIds;

    @Schema(description = "受限身份可携带的角色编码")
    private List<String> allowedRoleCodes;

    @Schema(description = "联邦会话 TTL（秒）")
    private Integer sessionTtlSeconds;

    @Schema(description = "状态 ACTIVE/DISABLED")
    private String status;
}
