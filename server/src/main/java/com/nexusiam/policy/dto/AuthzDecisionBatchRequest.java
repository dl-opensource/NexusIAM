package com.nexusiam.policy.dto;

import io.swagger.v3.oas.annotations.media.Schema;
import jakarta.validation.Valid;
import jakarta.validation.constraints.NotEmpty;
import jakarta.validation.constraints.Size;
import lombok.Data;

import java.io.Serializable;
import java.util.List;

@Data
@Schema(description = "批量授权决策请求，用于访问审查与权限预演")
public class AuthzDecisionBatchRequest implements Serializable {

    @Schema(description = "决策请求列表，单次最多 200 条", requiredMode = Schema.RequiredMode.REQUIRED)
    @NotEmpty(message = "requests 不能为空")
    @Size(max = 200, message = "单次批量决策最多 200 条")
    @Valid
    private List<AuthzDecisionRequest> requests;

    @Schema(description = "整批都不落决策日志", defaultValue = "false")
    private boolean dryRun = false;
}
