package com.nexusiam.sso.proxy;

import io.swagger.v3.oas.annotations.media.Schema;
import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.Size;
import lombok.Data;

import java.util.Map;

/**
 * 反向代理路由保存请求（新建 / 更新共用）。
 *
 * <p>{@code upstreamUrl} 与 {@code stripPath} 只是给网关配置生成器
 * （{@code GET /forward-auth/deploy-hints}）和运维排查用的<b>描述性元数据</b>：
 * NexusIAM 不做真正的反向代理转发，永远不会把流量打到 {@code upstreamUrl}。</p>
 */
@Data
@Schema(description = "反向代理路由保存请求")
public class ProxyRouteSaveRequest {

    @Schema(description = "路由名称，租户内唯一", requiredMode = Schema.RequiredMode.REQUIRED)
    @NotBlank(message = "路由名称不能为空")
    @Size(max = 128, message = "路由名称最长 128 字符")
    private String name;

    @Schema(description = "FORWARD_AUTH（默认）/ OAUTH2_PROXY", defaultValue = "FORWARD_AUTH")
    @Size(max = 16)
    private String mode;

    @Schema(description = "受保护路径前缀，必须以 / 开头", example = "/grafana",
            requiredMode = Schema.RequiredMode.REQUIRED)
    @NotBlank(message = "受保护路径前缀不能为空")
    @Size(max = 255, message = "路径前缀最长 255 字符")
    private String matchPathPrefix;

    @Schema(description = "受保护主机名，留空表示匹配任意 host", example = "grafana.example.com")
    @Size(max = 255, message = "主机名最长 255 字符")
    private String matchHost;

    @Schema(description = "OAUTH2_PROXY 模式必填的后端地址；仅用于生成网关配置，NexusIAM 不转发流量")
    @Size(max = 512, message = "后端地址最长 512 字符")
    private String upstreamUrl;

    @Schema(description = "关联应用 ID，必须属于当前租户")
    private Long appId;

    @Schema(description = "scope / 权限码白名单，逗号分隔；留空表示不限制", example = "monitoring:read")
    @Size(max = 255)
    private String requiredScopes;

    @Schema(description = "角色码白名单，逗号分隔，任一命中即放行；留空表示只要登录即可",
            example = "sre,oncall")
    @Size(max = 255)
    private String requiredRoles;

    @Schema(description = "会话 Cookie 域，供网关配置参考")
    @Size(max = 128)
    private String cookieDomain;

    @Schema(description = "会话有效期（秒），默认 28800")
    private Integer sessionTtlSeconds;

    @Schema(description = "是否向上游注入 X-Auth-Request-* 用户头，默认 true")
    private Boolean passUserHeaders;

    @Schema(description = "自定义头映射 {头名: UserPrincipal 字段码}，字段码见 "
            + "GET /api/v1/meta/iam-fields?usage=proxyHeader",
            example = "{\"X-Custom-User\": \"username\", \"X-Custom-Mail\": \"email\"}")
    private Map<String, String> headerMappings;

    @Schema(description = "网关侧是否需要剥掉路径前缀，默认 false；仅用于生成网关配置")
    private Boolean stripPath;

    @Schema(description = "ACTIVE（默认）/ DISABLED")
    @Size(max = 16)
    private String status;
}
