package com.nexusiam.nhi.dto;

import io.swagger.v3.oas.annotations.media.Schema;
import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.Size;
import lombok.Data;

@Data
@Schema(description = "Agent 生命周期跃迁请求")
public class AgentLifecycleRequest {

    /**
     * 支持的动作。注册发生在创建接口，因此这里没有 REGISTER：
     * DRAFT/REVIEW 阶段的 Agent 还不该被任何网关放行。
     */
    @Schema(description = "SUBMIT_REVIEW（提交评审）/ APPROVE（评审通过并激活）/ ACTIVATE（直接激活）/ "
            + "SUSPEND（暂停）/ RESUME（恢复）/ DECOMMISSION（退役注销）/ REVIEW（记录一次定期审查）",
            requiredMode = Schema.RequiredMode.REQUIRED)
    @NotBlank
    private String action;

    @Schema(description = "跃迁原因，写入生命周期事件与审计；SUSPEND / DECOMMISSION 必填")
    @Size(max = 512)
    private String reason;
}
