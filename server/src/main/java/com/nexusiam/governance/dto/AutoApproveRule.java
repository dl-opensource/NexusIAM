package com.nexusiam.governance.dto;

import io.swagger.v3.oas.annotations.media.Schema;
import lombok.Data;

import java.io.Serializable;
import java.util.List;

/**
 * 低风险自动通过规则，序列化后落在 {@code nxi_approval_flow.auto_approve_rules}。
 *
 * <p>命中任意一条即整单自动通过：审批实例仍会创建并以 {@code AUTO} 记录收尾，
 * 保证放行主体在轨迹里可追溯，而不是隐式跳过审批。</p>
 */
@Data
@Schema(description = "自动审批规则（留空表示不限制，字段之间为 AND）")
public class AutoApproveRule implements Serializable {

    @Schema(description = "规则名称，写入审批记录备注")
    private String name;

    @Schema(description = "允许自动通过的风险等级，通常只配 LOW")
    private List<String> riskLevels;

    @Schema(description = "允许自动通过的授权类型")
    private List<String> grantTypes;

    @Schema(description = "允许自动通过的角色 ID")
    private List<Long> roleIds;

    @Schema(description = "申请时长上限（分钟，含），超过则必须人工审批")
    private Integer maxDurationMinutes;

    @Schema(description = "是否要求申请人不是被授权主体本人，默认 true（代申请才允许直通）")
    private Boolean requireOnBehalfOf;
}
