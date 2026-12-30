package com.nexusiam.governance.dto;

import io.swagger.v3.oas.annotations.media.Schema;
import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.Pattern;
import jakarta.validation.constraints.Size;
import lombok.Data;

import java.io.Serializable;
import java.time.LocalDateTime;

/**
 * 审查明细处置入参。
 *
 * <p>MODIFY 的语义是「保留但收窄」：对角色绑定改写到期时间（可同时改写组织生效范围），
 * 对应用授权改写到期时间。实现上走 {@code SubjectRoleService#grant} / {@code AppGrantService#grant}
 * 的 upsert 路径，而不是直接 UPDATE 授权表，这样授权模块的缓存失效、审计与事件一个都不会漏。</p>
 */
@Data
@Schema(description = "审查明细处置")
public class ReviewItemDecisionRequest implements Serializable {

    @NotBlank(message = "处置结论不能为空")
    @Pattern(regexp = "KEEP|REVOKE|MODIFY", message = "处置结论仅支持 KEEP/REVOKE/MODIFY")
    @Schema(description = "KEEP=保留；REVOKE=回收；MODIFY=保留但收窄（必须给出新的到期时间）",
            requiredMode = Schema.RequiredMode.REQUIRED)
    private String decision;

    @Size(max = 512, message = "处置意见长度不能超过 512")
    @Schema(description = "处置意见，写入明细 comment 列，是复审报告的合规留痕")
    private String comment;

    @Schema(description = "decision=MODIFY 时必填：收窄后的到期时间")
    private LocalDateTime modifyExpireAt;

    @Schema(description = "decision=MODIFY 且明细为角色绑定时可选：改写角色的组织生效范围")
    private Long modifyOrgId;
}
