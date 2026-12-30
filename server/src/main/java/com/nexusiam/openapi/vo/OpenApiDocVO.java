package com.nexusiam.openapi.vo;

import lombok.Data;

import java.util.ArrayList;
import java.util.List;

/**
 * 开放 API 文档的视图对象。
 *
 * <p>字段全部由 {@code FactoryApiCatalog} 的操作定义与入参 DTO 上的 {@code @Schema} 反射生成，
 * 文档页因此与真实行为保持一致，避免文档声明支持而调用返回 400。</p>
 */
@Data
public class OpenApiDocVO {

    private String title = "NexusIAM 开放 API";

    private String version = "v1";

    private String description;

    /** 接口统一前缀。 */
    private String basePath = "/open/v1";

    /** 换取访问令牌的端点。 */
    private String tokenEndpoint;

    /** 可选的租户自检请求头。 */
    private String tenantHeader = "X-Tenant-Code";

    /** 接入步骤，文档页首屏直接展示，明确认证方式。 */
    private List<String> authSteps = new ArrayList<>();

    /**
     * 换令牌与自检的命令行样例，可直接复制执行。
     *
     * <p>域名由后端按 {@code nexusiam.issuer}（未配置时回落 {@code nexusiam.base-url}）计算，
     * 不由前端拼接：前后端各自维护域名会产生不一致，例如一侧仍为 localhost。</p>
     */
    private String tokenRequestExample;

    /**
     * 认证与授权失败的处置指引，顺序即调用方应排查的顺序。
     *
     * <p>状态码由 {@code OpenApiErrorPolicy} 算出，与 {@code OpenApiAuthFilter} 的真实行为同源。</p>
     */
    private List<ErrorGuideVO> errorGuides = new ArrayList<>();

    private List<GroupVO> groups = new ArrayList<>();

    /** 本租户配置的自定义接口。 */
    private List<CustomVO> customs = new ArrayList<>();

    /** 一条 HTTP 状态到处置动作的指引。 */
    @Data
    public static class ErrorGuideVO {

        /** HTTP 状态码。 */
        private Integer status;

        /** 响应体 {@code code} 字段中会出现的数字。 */
        private List<Integer> codes = new ArrayList<>();

        /** 返回该状态的情形。 */
        private String meaning;

        /** 调用方的处置动作。 */
        private String action;
    }

    @Data
    public static class GroupVO {

        private String name;

        private List<OperationVO> operations = new ArrayList<>();
    }

    @Data
    public static class OperationVO {

        private String code;

        private String name;

        private String description;

        private String method;

        /** 完整路径，已含 {@code /open/v1} 前缀。 */
        private String path;

        /** 调用方应用必须被授予的权限码；为空表示认证即可调用。 */
        private String permission;

        private List<ParamVO> pathVariables = new ArrayList<>();

        private List<ParamVO> parameters = new ArrayList<>();

        private List<ParamVO> body = new ArrayList<>();

        /** 请求体示例（字段值为占位，仅用于展示结构）。 */
        private String bodyExample;
    }

    @Data
    public static class ParamVO {

        private String name;

        private String type;

        private Boolean required;

        private String description;

        private String example;
    }

    @Data
    public static class CustomVO {

        private Long id;

        private String code;

        private String name;

        private String description;

        private String method;

        private String path;

        private String operationCode;

        private String operationName;

        private String permissionCode;

        private String status;

        private List<ParamVO> presetParams = new ArrayList<>();
    }
}
