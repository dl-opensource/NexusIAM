package com.nexusiam.governance.dto;

import io.swagger.v3.oas.annotations.media.Schema;
import jakarta.validation.constraints.NotNull;
import jakarta.validation.constraints.Size;
import lombok.Data;

import java.io.Serializable;

/**
 * 转办 / 加签入参。
 *
 * <p>两者共用一个请求体，差别只在语义：转办（{@code POST /{id}/delegate}）是把待办交给别人、
 * 自己不再处理；加签（{@code POST /{id}/add-approver}）是在当前节点追加一个审批人、自己仍然保留待办。
 * 审批记录的 {@code action} 列只有 APPROVE/REJECT/TRANSFER/COMMENT/TIMEOUT/AUTO 六个取值，
 * 因此加签也记为 TRANSFER，靠备注前缀「加签给 X」区分。</p>
 */
@Data
@Schema(description = "转办/加签")
public class ApprovalDelegateRequest implements Serializable {

    @NotNull(message = "目标审批人不能为空")
    @Schema(description = "接收待办的用户 ID", requiredMode = Schema.RequiredMode.REQUIRED)
    private Long targetUserId;

    @Size(max = 512, message = "说明长度不能超过 512")
    @Schema(description = "转办/加签说明")
    private String comment;
}
