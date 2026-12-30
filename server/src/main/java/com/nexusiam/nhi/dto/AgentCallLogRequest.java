package com.nexusiam.nhi.dto;

import io.swagger.v3.oas.annotations.media.Schema;
import jakarta.validation.constraints.Max;
import jakarta.validation.constraints.Min;
import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.Size;
import lombok.Data;

import java.util.LinkedHashMap;
import java.util.Map;

/**
 * Agent 工具调用上报请求。
 *
 * <p>{@link #arguments} 与 {@link #result} 是原文，服务端只取其长度与 SHA-256 摘要入库，
 * 原文在方法返回前就被丢弃 —— 工具入参常含个人信息甚至密钥，全量落库等于新建一个数据泄露面。
 * 调用方若需要留存原文，应写自己的业务存储并自行脱敏。</p>
 */
@Data
@Schema(description = "Agent 工具调用上报请求")
public class AgentCallLogRequest {

    @Schema(description = "nxi_agent 主键；留空时取当前认证主体（Agent 自报）",
            requiredMode = Schema.RequiredMode.NOT_REQUIRED)
    private Long agentId;

    @Schema(description = "TOOL（默认）/API/DELEGATED_ACTION")
    @Size(max = 16)
    private String callType;

    @Schema(description = "工具名", requiredMode = Schema.RequiredMode.REQUIRED)
    @NotBlank
    @Size(max = 128)
    private String toolName;

    @Schema(description = "代表哪个用户行动")
    private Long onBehalfOfUserId;

    @Schema(description = "行使的委派标识")
    @Size(max = 64)
    private String delegationId;

    @Size(max = 64)
    private String sessionId;

    @Schema(description = "调用上下文（会话、任务、提示摘要），请自行裁剪敏感内容")
    private Map<String, Object> context = new LinkedHashMap<>();

    @Schema(description = "工具入参原文，仅用于计算摘要与长度，不落库")
    private String arguments;

    @Schema(description = "策略裁决：ALLOW/DENY/STEP_UP/APPROVAL_REQUIRED",
            requiredMode = Schema.RequiredMode.REQUIRED)
    @NotBlank
    @Size(max = 32)
    private String decision;

    @Size(max = 64)
    private String matchedPolicyCode;

    @Schema(description = "拒绝原因，decision 非 ALLOW 时必填")
    @Size(max = 512)
    private String denyReason;

    @Schema(description = "执行结果：SUCCESS/ERROR/TIMEOUT；未真正执行（被拒）时留空")
    @Size(max = 16)
    private String resultStatus;

    @Schema(description = "工具返回值原文，仅用于计算摘要与长度，不落库")
    private String result;

    @Size(max = 1024)
    private String errorMessage;

    @Schema(description = "耗时（毫秒）")
    @Min(0)
    @Max(Integer.MAX_VALUE)
    private Integer durationMs;

    @Size(max = 64)
    private String ip;

    @Schema(description = "链路追踪 ID，留空时取当前上下文")
    @Size(max = 64)
    private String traceId;

    /** 便捷构造：调用方已经算好摘要与长度、不希望原文进入请求体时使用。 */
    @Schema(description = "参数摘要（SHA-256 hex）；给出时忽略 arguments")
    @Size(max = 64)
    private String argumentsDigest;

    @Schema(description = "返回值摘要（SHA-256 hex）；给出时忽略 result")
    @Size(max = 64)
    private String resultDigest;
}
