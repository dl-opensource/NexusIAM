package com.nexusiam.policy.dto;

import com.nexusiam.authz.spi.AuthzRequest;
import io.swagger.v3.oas.annotations.media.Schema;
import jakarta.validation.constraints.NotBlank;
import lombok.Data;

import java.io.Serializable;
import java.util.LinkedHashMap;
import java.util.Map;

/**
 * 外部 PEP（网关 / SDK / 管理 API）调用 PDP 的入参。
 */
@Data
@Schema(description = "授权决策请求")
public class AuthzDecisionRequest implements Serializable {

    @Schema(description = "主体类型", allowableValues = {"USER", "SERVICE_ACCOUNT", "AGENT", "GROUP"},
            example = "USER", defaultValue = "USER")
    private String subjectType = "USER";

    @Schema(description = "主体 ID", example = "1001", requiredMode = Schema.RequiredMode.REQUIRED)
    @NotBlank(message = "subjectId 不能为空")
    private String subjectId;

    @Schema(description = "主体名称/用户名", example = "zhangsan")
    private String subjectName;

    @Schema(description = "操作动词，留空按 * 处理", example = "write")
    private String action;

    @Schema(description = "资源标识", example = "db:prod:orders", requiredMode = Schema.RequiredMode.REQUIRED)
    @NotBlank(message = "resource 不能为空")
    private String resource;

    @Schema(description = "主体属性快照；缺省时引擎会经 AuthorizationQueryPort 补齐角色/权限/组")
    private Map<String, Object> subjectAttributes = new LinkedHashMap<>();

    @Schema(description = "资源属性，如 type/owner/tags/sensitivity")
    private Map<String, Object> resourceAttributes = new LinkedHashMap<>();

    @Schema(description = "环境属性：ip/geo/hour/deviceCompliant/riskScore/authMethod/sessionAge/mfaUsed 等")
    private Map<String, Object> environment = new LinkedHashMap<>();

    @Schema(description = "风险评分 0-100，由风险引擎给出", example = "35")
    private Integer riskScore;

    @Schema(description = "风险等级", example = "MEDIUM")
    private String riskLevel;

    @Schema(description = "PEP 来源", allowableValues = {"GATEWAY", "SDK", "API", "CONSOLE"})
    private String pepSource = "API";

    @Schema(description = "只评估不落决策日志", defaultValue = "false")
    private boolean dryRun = false;

    public AuthzRequest toAuthzRequest(Long tenantId, String traceId) {
        return AuthzRequest.builder()
                .tenantId(tenantId)
                .subjectType(subjectType == null ? "USER" : subjectType)
                .subjectId(subjectId)
                .subjectName(subjectName)
                .resource(resource)
                .action(action == null || action.isBlank() ? "*" : action.trim())
                .subjectAttributes(subjectAttributes == null ? new LinkedHashMap<>() : subjectAttributes)
                .resourceAttributes(resourceAttributes == null ? new LinkedHashMap<>() : resourceAttributes)
                .environment(environment == null ? new LinkedHashMap<>() : environment)
                .riskScore(riskScore)
                .riskLevel(riskLevel)
                .pepSource(pepSource)
                .traceId(traceId)
                .dryRun(dryRun)
                .build();
    }
}
