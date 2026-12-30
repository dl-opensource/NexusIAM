package com.nexusiam.policy.dto;

import com.nexusiam.authz.spi.AuthzRequest;
import io.swagger.v3.oas.annotations.media.Schema;
import jakarta.validation.Valid;
import jakarta.validation.constraints.NotBlank;
import lombok.Data;

import java.io.Serializable;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/**
 * 策略试跑入参。两种用法：
 * <ol>
 *   <li>直接给出完整的 {@code request}（等价于一次真实的 PDP 调用）；</li>
 *   <li>只填 username / resource / action 等便捷字段，引擎自行组装。</li>
 * </ol>
 * 试跑永不写决策日志。
 */
@Data
@Schema(description = "策略试跑入参")
public class PolicySimulateRequest implements Serializable {

    @Schema(description = "完整决策请求；填写后忽略下方便捷字段")
    @Valid
    private AuthzDecisionRequest request;

    @Schema(description = "便捷入口：用户名或主体 ID")
    private String username;

    @Schema(description = "便捷入口：主体类型", defaultValue = "USER")
    private String subjectType = "USER";

    @Schema(description = "资源标识", example = "db:prod:orders", requiredMode = Schema.RequiredMode.REQUIRED)
    @NotBlank(message = "resource 不能为空")
    private String resource;

    @Schema(description = "操作动词，留空按 * 处理", example = "write")
    private String action;

    @Schema(description = "便捷入口：主体角色")
    private List<String> roles;

    @Schema(description = "便捷入口：来源 IP")
    private String ip;

    @Schema(description = "便捷入口：风险评分")
    private Integer riskScore;

    @Schema(description = "便捷入口：资源敏感度")
    private String resourceSensitivity;

    @Schema(description = "附加主体属性")
    private Map<String, Object> subjectAttributes = new LinkedHashMap<>();

    @Schema(description = "附加资源属性")
    private Map<String, Object> resourceAttributes = new LinkedHashMap<>();

    @Schema(description = "附加环境属性")
    private Map<String, Object> environment = new LinkedHashMap<>();

    @Schema(description = "只试跑指定编码的策略；留空则跑全部启用策略")
    private String policyCode;

    @Schema(description = "试跑一份尚未保存的策略正文，优先级高于 policyCode")
    private String draftDefinition;

    @Schema(description = "草稿策略的定义类型", allowableValues = {"DSL", "JSON"}, defaultValue = "DSL")
    private String draftDefinitionType = "DSL";

    @Schema(description = "是否把影子模式(dry_run=1)策略也当作生效策略参与试跑", defaultValue = "true")
    private boolean includeDryRun = true;

    @Schema(description = "是否返回求值时的完整变量快照，便于排查属性缺失", defaultValue = "false")
    private boolean includeVariables = false;

    public AuthzRequest toAuthzRequest(Long tenantId, String traceId) {
        if (request != null) {
            return request.toAuthzRequest(tenantId, traceId);
        }
        Map<String, Object> subjectAttrs = new LinkedHashMap<>(subjectAttributes == null ? Map.of() : subjectAttributes);
        if (roles != null && !roles.isEmpty()) {
            subjectAttrs.put("roles", roles);
        }
        if (username != null && !username.isBlank()) {
            subjectAttrs.putIfAbsent("username", username);
        }
        Map<String, Object> resourceAttrs = new LinkedHashMap<>(resourceAttributes == null ? Map.of() : resourceAttributes);
        if (resourceSensitivity != null && !resourceSensitivity.isBlank()) {
            resourceAttrs.putIfAbsent("sensitivity", resourceSensitivity);
        }
        Map<String, Object> env = new LinkedHashMap<>(environment == null ? Map.of() : environment);
        if (ip != null && !ip.isBlank()) {
            env.putIfAbsent("ip", ip);
        }
        return AuthzRequest.builder()
                .tenantId(tenantId)
                .subjectType(subjectType == null ? "USER" : subjectType)
                .subjectId(username)
                .subjectName(username)
                .resource(resource)
                .action(action == null || action.isBlank() ? "*" : action.trim())
                .subjectAttributes(subjectAttrs)
                .resourceAttributes(resourceAttrs)
                .environment(env)
                .riskScore(riskScore)
                .pepSource("CONSOLE")
                .traceId(traceId)
                .dryRun(true)
                .build();
    }
}
