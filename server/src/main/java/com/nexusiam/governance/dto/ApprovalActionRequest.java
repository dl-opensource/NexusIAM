package com.nexusiam.governance.dto;

import io.swagger.v3.oas.annotations.media.Schema;
import jakarta.validation.constraints.Size;
import lombok.Data;

import java.io.Serializable;

/**
 * 审批动作入参：通过 / 驳回 / 撤回共用。
 *
 * <p>意见列长度受 {@code nxi_approval_record.comment VARCHAR(512)} 限制，超出直接拒绝而不是静默截断：
 * 审批意见是合规留痕，被截断的意见在事后追责时会变成误导信息。</p>
 */
@Data
@Schema(description = "审批动作（通过/驳回/撤回）")
public class ApprovalActionRequest implements Serializable {

    @Size(max = 512, message = "审批意见长度不能超过 512")
    @Schema(description = "审批意见，写入不可变的审批记录")
    private String comment;
}
