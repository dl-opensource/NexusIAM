package com.nexusiam.nhi.vo;

import com.nexusiam.common.util.JsonUtils;
import com.nexusiam.nhi.entity.NhiAgentCallLogEntity;
import io.swagger.v3.oas.annotations.media.Schema;
import lombok.Data;

import java.time.LocalDateTime;
import java.util.LinkedHashMap;
import java.util.Map;

/**
 * Agent 工具调用审计视图。入参与返回值只有摘要，原始内容从不落库，因此这里也不会出现。
 */
@Data
@Schema(description = "Agent 调用审计记录")
public class AgentCallLogVO {

    private Long id;
    private Long tenantId;
    private String traceId;

    @Schema(description = "nxi_agent 主键")
    private Long agentId;

    private String agentName;

    @Schema(description = "API/DELEGATED_ACTION/TOOL")
    private String callType;

    private String toolName;

    @Schema(description = "代表哪个用户行动")
    private Long onBehalfOfUserId;

    @Schema(description = "行使的委派标识")
    private String delegationId;

    private String sessionId;

    @Schema(description = "调用上下文（会话、任务、提示摘要）")
    private Map<String, Object> context = new LinkedHashMap<>();

    @Schema(description = "参数摘要（SHA-256），原始参数不落库")
    private String argumentsDigest;

    private Integer argumentsSize;

    @Schema(description = "ALLOW/DENY/STEP_UP/APPROVAL_REQUIRED")
    private String decision;

    private String matchedPolicyCode;
    private String denyReason;

    @Schema(description = "SUCCESS/ERROR/TIMEOUT")
    private String resultStatus;

    private String resultDigest;
    private Integer resultSize;
    private String errorMessage;
    private Integer durationMs;
    private String ip;
    private LocalDateTime createdAt;

    public static AgentCallLogVO from(NhiAgentCallLogEntity e) {
        if (e == null) {
            return null;
        }
        AgentCallLogVO vo = new AgentCallLogVO();
        vo.setId(e.getId());
        vo.setTenantId(e.getTenantId());
        vo.setTraceId(e.getTraceId());
        vo.setAgentId(e.getAgentId());
        vo.setAgentName(e.getAgentName());
        vo.setCallType(e.getCallType());
        vo.setToolName(e.getToolName());
        vo.setOnBehalfOfUserId(e.getOnBehalfOfUserId());
        vo.setDelegationId(e.getDelegationId());
        vo.setSessionId(e.getSessionId());
        vo.setContext(new LinkedHashMap<>(JsonUtils.toMap(e.getContext())));
        vo.setArgumentsDigest(e.getArgumentsDigest());
        vo.setArgumentsSize(e.getArgumentsSize());
        vo.setDecision(e.getDecision());
        vo.setMatchedPolicyCode(e.getMatchedPolicyCode());
        vo.setDenyReason(e.getDenyReason());
        vo.setResultStatus(e.getResultStatus());
        vo.setResultDigest(e.getResultDigest());
        vo.setResultSize(e.getResultSize());
        vo.setErrorMessage(e.getErrorMessage());
        vo.setDurationMs(e.getDurationMs());
        vo.setIp(e.getIp());
        vo.setCreatedAt(e.getCreatedAt());
        return vo;
    }
}
