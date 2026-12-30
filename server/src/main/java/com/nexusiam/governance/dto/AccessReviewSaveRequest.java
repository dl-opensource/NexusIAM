package com.nexusiam.governance.dto;

import io.swagger.v3.oas.annotations.media.Schema;
import jakarta.validation.constraints.Max;
import jakarta.validation.constraints.Min;
import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.Pattern;
import jakarta.validation.constraints.Size;
import lombok.Data;

import java.io.Serializable;
import java.util.List;

/**
 * 访问审查活动创建入参。
 *
 * <p>范围由 {@code scopeType + scopeIds} 表达，审查人由 {@code reviewerStrategy} 推导：
 * 策略推导出的审查人会落到每条明细的 {@code reviewer_id} 上，这样"谁该审这一条"在快照时刻就固化，
 * 后续组织负责人换人也不会让在途审查失去归属。</p>
 */
@Data
@Schema(description = "访问审查活动")
public class AccessReviewSaveRequest implements Serializable {

    @Size(max = 64, message = "活动编码长度不能超过 64")
    @Schema(description = "活动编码，租户内唯一；为空则按 AR-yyyyMMdd-序号 自动生成")
    private String code;

    @NotBlank(message = "活动名称不能为空")
    @Size(max = 128, message = "活动名称长度不能超过 128")
    @Schema(description = "活动名称", requiredMode = Schema.RequiredMode.REQUIRED)
    private String name;

    @NotBlank(message = "审查范围类型不能为空")
    @Pattern(regexp = "ORG|ROLE|APP|TENANT", message = "范围类型仅支持 ORG/ROLE/APP/TENANT")
    @Schema(description = "ORG=组织（含子组织）；ROLE=指定角色；APP=指定应用；TENANT=全租户",
            requiredMode = Schema.RequiredMode.REQUIRED)
    private String scopeType;

    @Schema(description = "范围 ID 列表；scopeType=TENANT 时可留空")
    private List<Long> scopeIds;

    @Pattern(regexp = "ORG_LEADER|ROLE_OWNER|FIXED_USER|APP_OWNER", message = "审查人策略非法")
    @Schema(description = "ORG_LEADER=按主体所属组织负责人；ROLE_OWNER=角色的组织负责人兜底；"
            + "FIXED_USER=指定审查人；APP_OWNER=应用负责人", defaultValue = "ORG_LEADER")
    private String reviewerStrategy = "ORG_LEADER";

    @Schema(description = "reviewerStrategy=FIXED_USER 时必填的审查人 ID 列表")
    private List<Long> reviewerIds;

    @Min(value = 1, message = "审查窗口至少 1 天")
    @Max(value = 365, message = "审查窗口最长 365 天")
    @Schema(description = "审查窗口（天），到期后按 autoRevokeOnTimeout 处置未决策明细", defaultValue = "7")
    private Integer durationDays = 7;

    @Schema(description = "窗口结束仍未决策的明细是否按「回收」处理，默认 false（按保留收尾）",
            defaultValue = "false")
    private Boolean autoRevokeOnTimeout = false;

    @Schema(description = "创建后立即开始拍快照并通知审查人；默认 true", defaultValue = "true")
    private Boolean startImmediately = true;

    @Size(max = 512, message = "说明长度不能超过 512")
    @Schema(description = "活动说明。nxi_access_review 没有对应列，本字段只拼进审查通知正文，不落库")
    private String description;

    @Min(value = 1, message = "快照上限至少 1")
    @Max(value = 200000, message = "快照上限过大")
    @Schema(description = "单次快照的最大明细数，避免全租户扫描导致数据库过载", defaultValue = "20000")
    private Integer snapshotLimit = 20000;
}
