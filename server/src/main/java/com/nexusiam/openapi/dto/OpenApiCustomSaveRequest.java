package com.nexusiam.openapi.dto;

import io.swagger.v3.oas.annotations.media.Schema;
import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.Pattern;
import jakarta.validation.constraints.Size;
import lombok.Data;

import java.util.LinkedHashMap;
import java.util.Map;

/**
 * 自定义开放接口的保存请求。
 *
 * <p>自定义接口仅支持绑定一个出厂操作与预置参数，不允许填写任意 URL 或脚本：
 * 开放自由 URL 等价于向持有令牌的调用方提供租户内的 SSRF/任意调用入口，
 * 而出厂操作目录已收敛可触达的能力与权限码。</p>
 */
@Data
@Schema(description = "自定义开放接口保存请求")
public class OpenApiCustomSaveRequest {

    @NotBlank(message = "接口编码不能为空")
    @Pattern(regexp = "^[A-Za-z0-9][A-Za-z0-9_-]{1,63}$", message = "接口编码只允许字母、数字、下划线与中划线，长度 2-64")
    @Schema(description = "路径段：{method} /open/v1/custom/{code}", requiredMode = Schema.RequiredMode.REQUIRED)
    private String code;

    @NotBlank(message = "接口名称不能为空")
    @Size(max = 128)
    private String name;

    @Size(max = 512)
    private String description;

    @NotBlank(message = "HTTP 方法不能为空")
    @Pattern(regexp = "GET|POST|PUT|PATCH|DELETE", message = "仅支持 GET/POST/PUT/PATCH/DELETE")
    @Schema(description = "对外开放的 HTTP 方法，可与绑定的出厂操作不同（例如以 POST 暴露一次查询）")
    private String method;

    @NotBlank(message = "绑定的出厂操作不能为空")
    @Schema(description = "绑定的出厂操作编码，取值见运维接口 GET /api/v1/open-apis/operations",
            requiredMode = Schema.RequiredMode.REQUIRED)
    private String operationCode;

    @Schema(description = "预置参数：实际调用时同名的请求参数/路径变量优先，其余以此处为准")
    private Map<String, Object> presetParams = new LinkedHashMap<>();

    @Schema(description = "附加权限码；配置后调用方应用除出厂操作自身的权限码外，还需持有该权限码")
    @Size(max = 128)
    private String permissionCode;

    private Integer sortNo;

    @Schema(description = "ENABLED/DISABLED，停用后调用返回 404")
    @Pattern(regexp = "ENABLED|DISABLED", message = "状态只能是 ENABLED 或 DISABLED")
    private String status;
}
