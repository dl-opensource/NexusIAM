package com.nexusiam.identity.dto;

import io.swagger.v3.oas.annotations.media.Schema;
import jakarta.validation.constraints.Max;
import jakarta.validation.constraints.Min;
import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.Pattern;
import jakarta.validation.constraints.Size;
import lombok.Data;

import java.time.LocalDateTime;
import java.util.List;

@Data
@Schema(description = "注册邀请码保存请求")
public class InvitationUpsertRequest {

    @Schema(description = "邀请码本身。留空由服务端生成 12 位随机码（去掉了 I/O/l/0/1 这些易混字符，"
            + "便于口头或纸面转交）。填写后必须在本租户内唯一", example = "Acme2026Onboard")
    @Pattern(regexp = "^[A-Za-z0-9_-]{4,64}$", message = "邀请码只允许字母、数字、下划线与中划线，长度 4-64")
    private String code;

    @Schema(description = "用途名称，如「2026 校招批次」", requiredMode = Schema.RequiredMode.REQUIRED)
    @NotBlank(message = "邀请码名称不能为空")
    @Size(max = 128, message = "名称长度不能超过 128")
    private String name;

    @Schema(description = "可注册人数上限，0 表示不限次数。留空按 1 处理", example = "50")
    @Min(value = 0, message = "配额不能为负数")
    @Max(value = 1_000_000, message = "配额不能超过 1000000")
    private Integer quota;

    @Schema(description = "凭此码注册的用户默认落到哪个组织。留空表示不指定，由注册流程按常规处理")
    private Long defaultOrgId;

    @Schema(description = "凭此码注册的用户默认授予的角色，接受角色 ID 或角色编码，保存时逐个校验存在性")
    private List<String> defaultRoles;

    @Schema(description = "凭此码注册的用户的用户类型。留空表示不指定")
    @Pattern(regexp = "EMPLOYEE|CONTRACTOR|SERVICE|GUEST", message = "用户类型非法")
    private String userType;

    @Schema(description = "失效时间，留空表示不过期")
    private LocalDateTime expireAt;

    @Schema(description = "ACTIVE/DISABLED，留空按 ACTIVE 处理")
    @Pattern(regexp = "ACTIVE|DISABLED", message = "状态只能是 ACTIVE 或 DISABLED")
    private String status;

    @Size(max = 512, message = "备注长度不能超过 512")
    private String remark;
}