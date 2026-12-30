package com.nexusiam.nhi.dto;

import com.nexusiam.common.api.PageQuery;
import io.swagger.v3.oas.annotations.media.Schema;
import lombok.Data;
import lombok.EqualsAndHashCode;

import java.time.LocalDateTime;

@Data
@EqualsAndHashCode(callSuper = true)
@Schema(description = "Agent 调用审计检索条件")
public class AgentCallLogQuery extends PageQuery {

    @Schema(description = "nxi_agent 主键")
    private Long agentId;

    @Schema(description = "API/DELEGATED_ACTION/TOOL")
    private String callType;

    @Schema(description = "工具名，精确匹配")
    private String toolName;

    @Schema(description = "ALLOW/DENY/STEP_UP/APPROVAL_REQUIRED")
    private String decision;

    @Schema(description = "SUCCESS/ERROR/TIMEOUT")
    private String resultStatus;

    @Schema(description = "链路追踪 ID")
    private String traceId;

    @Schema(description = "委派标识")
    private String delegationId;

    @Schema(description = "被代表的用户 ID")
    private Long onBehalfOfUserId;

    @Schema(description = "会话 ID")
    private String sessionId;

    @Schema(description = "只看被拒绝的调用（decision <> ALLOW）")
    private Boolean deniedOnly;

    @Schema(description = "起始时间（含），默认统计窗口起点")
    private LocalDateTime from;

    @Schema(description = "截止时间（不含），默认当前时间")
    private LocalDateTime to;
}
