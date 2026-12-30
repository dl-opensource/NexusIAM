package com.nexusiam.governance.dto;

import io.swagger.v3.oas.annotations.media.Schema;
import jakarta.validation.constraints.Max;
import jakarta.validation.constraints.Min;
import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.NotNull;
import jakarta.validation.constraints.Pattern;
import jakarta.validation.constraints.Size;
import lombok.Data;

import java.io.Serializable;
import java.time.LocalDateTime;

/**
 * 临时权限（JIT）申请入参。申请人可以为自己申请，也可以为他人/服务账号/Agent 代申请。
 *
 * <p>刻意<b>没有</b>「指定审批流」与「覆盖风险等级」两个入参，它们都是绕过审批的入口：
 * 申请 CRITICAL 角色时填 {@code riskLevel=LOW} 即可命中零审批节点的自动审批流程；
 * 指定 flowId 则短路命中判定 —— 只校验流程的 status 与 businessType、不校验
 * {@code match_conditions}，等于把选流权交回申请人。两个字段都不存在，而非留空。</p>
 *
 * <p>风险等级只由目标角色/权限点自身的 {@code risk_level} 决定，审批流只由 {@code match_conditions}
 * 按优先级命中决定，两者都不接受申请人输入。续期是唯一例外：沿用原工单的风险等级，
 * 否则 RESOURCE 型续期会被重新判成 LOW，见 {@code TempPermissionService.renew}。</p>
 */
@Data
@Schema(description = "临时权限申请")
public class TempPermissionRequest implements Serializable {

    @Pattern(regexp = "USER|GROUP|ORG|SERVICE_ACCOUNT|AGENT", message = "被授权主体类型非法")
    @Schema(description = "被授权主体类型，缺省 USER", defaultValue = "USER")
    private String subjectType = "USER";

    @Schema(description = "被授权主体 ID；为空表示为当前登录人自己申请")
    private Long subjectId;

    @NotBlank(message = "授权类型不能为空")
    @Pattern(regexp = "ROLE|PERMISSION|RESOURCE", message = "授权类型仅支持 ROLE/PERMISSION/RESOURCE")
    @Schema(description = "ROLE=角色；PERMISSION=单个权限点（通过 JIT 载体角色生效）；"
            + "RESOURCE=资源+动作（通过 PBAC 策略生效）", requiredMode = Schema.RequiredMode.REQUIRED)
    private String grantType;

    @Schema(description = "grantType=ROLE 时必填")
    private Long roleId;

    @Schema(description = "grantType=PERMISSION 时必填")
    private Long permissionId;

    @Size(max = 255, message = "资源标识长度不能超过 255")
    @Schema(description = "grantType=RESOURCE 时必填，如 db:prod:orders")
    private String resource;

    @Size(max = 64, message = "动作长度不能超过 64")
    @Schema(description = "grantType=RESOURCE 时的动作，缺省 *")
    private String action;

    @NotBlank(message = "申请理由不能为空")
    @Size(max = 512, message = "申请理由长度不能超过 512")
    @Schema(description = "申请理由，写入审计与审批轨迹", requiredMode = Schema.RequiredMode.REQUIRED)
    private String reason;

    @NotNull(message = "申请时长不能为空")
    @Min(value = 1, message = "申请时长至少 1 分钟")
    @Max(value = 43200, message = "申请时长最长 30 天")
    @Schema(description = "申请时长（分钟），自生效时刻起算", requiredMode = Schema.RequiredMode.REQUIRED)
    private Integer durationMinutes;

    @Schema(description = "预约生效时间，为空表示审批通过后立即生效")
    private LocalDateTime effectiveAt;
}
