package com.nexusiam.authz.dto;

import io.swagger.v3.oas.annotations.media.Schema;
import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.Pattern;
import jakarta.validation.constraints.PositiveOrZero;
import jakarta.validation.constraints.Size;
import lombok.Data;

@Data
@Schema(description = "权限点保存请求")
public class PermissionSaveRequest {

    /**
     * 权限编码的合法字符集。同步侧（{@code PermissionService.upsertFromSource}）按同一条规则拒绝：
     * 放一个不合规则的编码进库，控制台的编辑表单从此永远保存不了这一行。
     */
    public static final String CODE_PATTERN = "^[A-Za-z0-9_:.*\\-]{1,128}$";

    @NotBlank(message = "权限编码不能为空")
    @Pattern(regexp = CODE_PATTERN, message = "权限编码只允许字母、数字、冒号、点、下划线、中划线与 *")
    @Schema(description = "权限编码，如 app:finance:approve", requiredMode = Schema.RequiredMode.REQUIRED)
    private String code;

    @NotBlank(message = "权限名称不能为空")
    @Size(max = 128)
    private String name;

    @Size(max = 512)
    private String description;

    @Schema(description = "所属应用 ID，留空表示 IAM 平台自身（app_id = 0）。权限编码在同一个应用内唯一")
    @PositiveOrZero(message = "应用 ID 非法")
    private Long appId;

    @Schema(description = "资源类型，如 APP/USER/POLICY", defaultValue = "GENERIC")
    @Size(max = 64)
    private String resourceType;

    @Schema(description = "资源匹配模式，支持通配")
    @Size(max = 255)
    private String resourcePattern;

    @Schema(description = "操作：read/write/delete/approve/*", defaultValue = "*")
    @Size(max = 64)
    private String action;

    @Schema(description = "所属模块，用于权限树分组")
    @Size(max = 64)
    private String category;

    @Schema(description = "LOW/MEDIUM/HIGH/CRITICAL", defaultValue = "LOW")
    @Pattern(regexp = "LOW|MEDIUM|HIGH|CRITICAL", message = "风险等级非法")
    private String riskLevel;

    @Schema(description = "ACTIVE/DISABLED", defaultValue = "ACTIVE")
    @Pattern(regexp = "ACTIVE|DISABLED", message = "状态非法")
    private String status;
}
