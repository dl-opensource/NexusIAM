package com.nexusiam.authz.dto;

import io.swagger.v3.oas.annotations.media.Schema;
import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.Pattern;
import jakarta.validation.constraints.PositiveOrZero;
import jakarta.validation.constraints.Size;
import lombok.Data;

import java.util.List;

@Data
@Schema(description = "角色保存请求")
public class RoleSaveRequest {

    /**
     * 角色编码的合法字符集。同步侧（{@code RoleService.upsertFromSource}）按同一条规则拒绝：
     * 放一个不合规则的编码进库，控制台的编辑表单从此永远保存不了这一行。
     */
    public static final String CODE_PATTERN = "^[A-Za-z0-9_-]{1,64}$";

    @NotBlank(message = "角色编码不能为空")
    @Pattern(regexp = CODE_PATTERN, message = "角色编码只允许字母、数字、下划线与中划线")
    private String code;

    @NotBlank(message = "角色名称不能为空")
    @Size(max = 128)
    private String name;

    @Size(max = 512)
    private String description;

    @Schema(description = "SYSTEM/CUSTOM/APP", defaultValue = "CUSTOM")
    @Pattern(regexp = "SYSTEM|CUSTOM|APP", message = "角色类型非法")
    private String type;

    @Schema(description = "TENANT/ORG/APP", defaultValue = "TENANT")
    @Pattern(regexp = "TENANT|ORG|APP", message = "角色作用域类型非法")
    private String scopeType;

    @Schema(description = "作用域对象 ID（scopeType=ORG 时为组织 ID）")
    private Long scopeId;

    @Schema(description = "所属应用 ID，留空表示 IAM 平台自身（app_id = 0）；scopeType=APP 或 type=APP 时必填。"
            + "角色编码在同一个应用内唯一")
    @PositiveOrZero(message = "应用 ID 非法")
    private Long appId;

    @Schema(description = "继承的角色 ID 列表，权限自动向上合并")
    private List<Long> inheritRoleIds;

    @Schema(description = "互斥角色（职责分离），可填角色 ID 或角色编码")
    private List<String> mutuallyExclusive;

    @Schema(description = "最大成员数，0 表示不限", defaultValue = "0")
    @PositiveOrZero
    private Integer maxMembers;

    @Schema(description = "LOW/MEDIUM/HIGH/CRITICAL", defaultValue = "LOW")
    @Pattern(regexp = "LOW|MEDIUM|HIGH|CRITICAL", message = "风险等级非法")
    private String riskLevel;

    @Schema(description = "定期审查间隔（天），0 表示不审查", defaultValue = "0")
    @PositiveOrZero
    private Integer reviewIntervalDays;

    @Schema(description = "ACTIVE/DISABLED", defaultValue = "ACTIVE")
    @Pattern(regexp = "ACTIVE|DISABLED", message = "状态非法")
    private String status;

    @Schema(description = "角色绑定的权限 ID 列表，创建时一并写入")
    private List<Long> permissionIds;
}
