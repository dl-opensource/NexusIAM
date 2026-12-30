package com.nexusiam.nhi.dto;

import io.swagger.v3.oas.annotations.media.Schema;
import jakarta.validation.constraints.Max;
import jakarta.validation.constraints.Min;
import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.Pattern;
import jakarta.validation.constraints.Size;
import lombok.Data;

import java.time.LocalDateTime;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

@Data
@Schema(description = "AI Agent 注册/更新请求")
public class AgentSaveRequest {

    @Schema(description = "Agent 对外标识；留空由平台生成 nxi_ag_xxx，更新时不可修改")
    @Size(max = 128)
    @Pattern(regexp = "^[A-Za-z0-9._-]*$", message = "agent_id 只允许字母、数字、点、下划线与短横线")
    private String agentId;

    @Schema(description = "名称", requiredMode = Schema.RequiredMode.REQUIRED)
    @NotBlank
    @Size(max = 128)
    private String name;

    @Size(max = 512)
    private String description;

    @Schema(description = "GENERIC/CHATBOT/AUTOMATION/COPILOT，默认 GENERIC")
    @Size(max = 32)
    private String kind;

    @Size(max = 64)
    private String vendor;

    @Schema(description = "底层模型标识")
    @Size(max = 128)
    private String model;

    @Size(max = 32)
    private String version;

    @Schema(description = "责任人用户 ID；Agent 必须可追溯到人")
    private Long ownerUserId;

    private Long ownerOrgId;

    @Schema(description = "复用的服务账号 ID；credential_type=CLIENT_SECRET 时必填")
    private Long serviceAccountId;

    @Schema(description = "CLIENT_SECRET/JWT_BEARER/MTLS/API_KEY，默认 CLIENT_SECRET")
    @Size(max = 16)
    private String credentialType;

    @Schema(description = "JWT_BEARER / MTLS 的验签公钥（PEM 或裸 Base64）")
    private String publicKeyPem;

    private Boolean mtlsEnabled;

    @Schema(description = "SANDBOX/STANDARD/TRUSTED，默认 STANDARD")
    @Size(max = 16)
    private String trustLevel;

    @Schema(description = "是否强制人工确认高危操作，默认 true")
    private Boolean sandboxMode;

    @Min(1)
    @Max(10000)
    private Integer maxConcurrency;

    @Min(0)
    @Max(1000000)
    private Integer rateLimitPerMinute;

    @Schema(description = "每日 Token 预算（治理登记值，0 表示不限）；平台未接入 LLM 网关、拿不到 Token 用量，不参与运行时拦截")
    @Min(0)
    private Long dailyTokenBudget;

    @Schema(description = "可访问的数据范围（组织/标签/行级），结构由策略引擎解释")
    private Map<String, Object> dataScope = new LinkedHashMap<>();

    @Schema(description = "可调用工具白名单模式，支持 * 通配；空表示未限定")
    private List<String> allowedToolPatterns = new ArrayList<>();

    @Schema(description = "可调用工具黑名单模式，一票否决")
    private List<String> deniedToolPatterns = new ArrayList<>();

    @Schema(description = "是否允许代表用户行动，默认 false")
    private Boolean delegationEnabled;

    @Schema(description = "委派链最大深度，默认 1")
    @Min(1)
    @Max(5)
    private Integer delegationMaxLevel;

    @Schema(description = "需人工确认的工具/动作")
    private List<String> requireHumanApprovalFor = new ArrayList<>();

    @Schema(description = "注册后的初始生命周期阶段：DRAFT（默认）或 REVIEW；"
            + "ACTIVE 只能通过生命周期接口经审批进入")
    @Size(max = 16)
    private String lifecycleStage;

    @Schema(description = "定期审查间隔（天），0 表示不审查，默认 90")
    @Min(0)
    @Max(3650)
    private Integer reviewIntervalDays;

    @Schema(description = "计划退役时间")
    private LocalDateTime decommissionAt;

    @Schema(description = "注册时一并绑定的角色 ID")
    private List<Long> roleIds = new ArrayList<>();
}
