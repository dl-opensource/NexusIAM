package com.nexusiam.nhi.dto;

import io.swagger.v3.oas.annotations.media.Schema;
import jakarta.validation.constraints.NotNull;
import lombok.Data;

import java.time.LocalDateTime;
import java.util.ArrayList;
import java.util.List;

/**
 * 非人类主体的角色绑定请求。服务账号与 Agent 共用：
 * 它们和自然人一样通过 {@code nxi_subject_role} 拿角色，只是 subject_type 不同。
 */
@Data
@Schema(description = "非人类主体角色绑定请求（全量替换）")
public class SubjectRoleBindRequest {

    @Schema(description = "要绑定的角色 ID 全集；传空列表表示解绑全部角色",
            requiredMode = Schema.RequiredMode.REQUIRED)
    @NotNull
    private List<Long> roleIds = new ArrayList<>();

    @Schema(description = "绑定到期时间，null 表示长期有效")
    private LocalDateTime expireAt;

    @Schema(description = "变更原因，写入审计")
    private String reason;
}
