package com.nexusiam.sso.proxy;

import io.swagger.v3.oas.annotations.media.Schema;
import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.Size;
import lombok.Data;

import java.util.List;

/**
 * 路由试算请求。
 *
 * <p>试算走的是与 {@code /forward-auth/verify} <b>完全同一个</b>
 * {@link ForwardAuthEvaluator#evaluate} 代码路径，只是把「从代理头还原原始请求」换成
 * 「由调用方直接给出 host / path / method」，把「从 Spring Session 读主体」换成
 * 「按 principal 字段合成一个主体」。判定、路由匹配、角色 / scope 校验、头注入全部共用，
 * 因此试算结果就是线上会真实发生的行为。</p>
 */
@Data
@Schema(description = "反向代理路由试算请求")
public class ForwardAuthSimulateRequest {

    @Schema(description = "被代理请求的 Host（可含端口），留空表示只按路径匹配",
            example = "grafana.example.com")
    @Size(max = 255)
    private String host;

    @Schema(description = "被代理请求的路径", example = "/grafana/d/abc",
            requiredMode = Schema.RequiredMode.REQUIRED)
    @NotBlank(message = "path 不能为空")
    @Size(max = 4096)
    private String path;

    @Schema(description = "HTTP 方法，默认 GET", defaultValue = "GET")
    @Size(max = 16)
    private String method;

    @Schema(description = "协议，默认 https", defaultValue = "https")
    @Size(max = 16)
    private String scheme;

    @Schema(description = "STRICT（默认，等价 /forward-auth/verify）/ SESSION_PROBE（等价 /oauth2/auth）",
            defaultValue = "STRICT")
    @Size(max = 32)
    private String mode;

    @Schema(description = "不传 principal 时是否用「当前操作者本人」的身份试算，默认 true；"
            + "设为 false 表示试算未登录访客的行为", defaultValue = "true")
    private Boolean useCurrentPrincipal;

    @Schema(description = "平台管理员可指定按哪个租户的路由表试算；租户管理员忽略该参数")
    private Long tenantId;

    @Schema(description = "合成主体；给出后忽略 useCurrentPrincipal")
    private PrincipalSpec principal;

    @Data
    @Schema(description = "试算用的合成主体")
    public static class PrincipalSpec {

        @Schema(description = "登录名，留空则用当前操作者的登录名", example = "alice")
        @Size(max = 128)
        private String username;

        @Schema(description = "用户 ID，留空则用当前操作者的 ID")
        private Long userId;

        @Schema(description = "邮箱")
        @Size(max = 255)
        private String email;

        @Schema(description = "角色码集合")
        private List<String> roles;

        @Schema(description = "scope 集合；判定时与 permissions 取并集比对 required_scopes")
        private List<String> scopes;

        @Schema(description = "权限码集合")
        private List<String> permissions;

        @Schema(description = "用户组码集合")
        private List<String> groups;

        @Schema(description = "主体类型 USER / SERVICE_ACCOUNT / AGENT，默认 USER")
        @Size(max = 32)
        private String principalType;

        @Schema(description = "主体状态，默认 ACTIVE；填 LOCKED 可试算被锁定后的行为")
        @Size(max = 32)
        private String status;

        @Schema(description = "是否按平台管理员试算，默认 false")
        private Boolean platformAdmin;
    }
}
