package com.nexusiam.authz.dto;

import io.swagger.v3.oas.annotations.media.Schema;
import jakarta.validation.constraints.NotNull;
import jakarta.validation.constraints.Pattern;
import jakarta.validation.constraints.Size;
import lombok.Data;

import java.time.LocalDateTime;

@Data
@Schema(description = "主体角色授予请求")
public class SubjectRoleGrantRequest {

    @NotNull(message = "主体类型不能为空")
    @Pattern(regexp = "USER|GROUP|ORG|SERVICE_ACCOUNT|AGENT", message = "主体类型非法")
    @Schema(description = "USER/GROUP/ORG/SERVICE_ACCOUNT/AGENT", requiredMode = Schema.RequiredMode.REQUIRED)
    private String subjectType;

    @NotNull(message = "主体 ID 不能为空")
    @Schema(description = "主体 ID：用户/组/组织/服务账号/Agent 的主键", requiredMode = Schema.RequiredMode.REQUIRED)
    private Long subjectId;

    @NotNull(message = "角色 ID 不能为空")
    @Schema(description = "角色 ID", requiredMode = Schema.RequiredMode.REQUIRED)
    private Long roleId;

    @Schema(description = "角色生效的组织范围，为空表示全租户生效")
    private Long orgId;

    @Schema(description = "MANUAL/RULE/APPROVAL/SYNC", defaultValue = "MANUAL")
    @Pattern(regexp = "MANUAL|RULE|APPROVAL|SYNC", message = "授权来源非法")
    private String source;

    @Schema(description = "来源审批单 ID")
    private Long grantTicketId;

    @Schema(description = "生效时间，缺省为立即生效")
    private LocalDateTime effectiveAt;

    @Schema(description = "到期时间，到期后自动失效")
    private LocalDateTime expireAt;

    @Size(max = 255)
    @Schema(description = "授权原因，写入审计明细")
    private String reason;

    @Schema(description = "跳过职责分离校验（仅平台管理员可用）", defaultValue = "false")
    private Boolean skipSodCheck = false;
}
