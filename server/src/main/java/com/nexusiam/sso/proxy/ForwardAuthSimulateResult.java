package com.nexusiam.sso.proxy;

import io.swagger.v3.oas.annotations.media.Schema;
import lombok.Data;

import java.util.ArrayList;
import java.util.List;

/**
 * 路由试算结果。设计目标是让运维在<b>不改动任何网关配置、不重启任何进程</b>的前提下，
 * 秒级回答「这条路径到底会被哪条路由管住、会放行还是拒绝、上游会收到哪些身份头」。
 *
 * <p>反代配错时浏览器只能看到 401 / 403，看不到原因，传统排查路径是
 * 「改配置 → 重启网关 → 再试」，一轮几分钟。这里把判定过程完整回显，
 * 尤其是 {@link #evaluationPath} 与角色 / scope 的命中明细。</p>
 */
@Data
@Schema(description = "反向代理路由试算结果")
public class ForwardAuthSimulateResult {

    @Schema(description = "是否放行")
    private boolean allowed;

    @Schema(description = "网关会收到的 HTTP 状态码：200 / 202 / 401 / 403")
    private int httpStatus;

    @Schema(description = "机器可读原因码", example = "ROLE_REQUIRED")
    private String reasonCode;

    @Schema(description = "人类可读原因")
    private String reasonMessage;

    @Schema(description = "判定明细，按执行顺序")
    private List<String> evaluationPath = new ArrayList<>();

    @Schema(description = "调用 POST /{id}/simulate 时回显的路由 ID")
    private Long requestedRouteId;

    @Schema(description = "实际命中的路由是否就是 requestedRouteId；null 表示未按路由试算")
    private Boolean matchesRequestedRoute;

    @Schema(description = "实际命中的路由；null 表示没有路由覆盖该请求")
    private RouteHit route;

    @Schema(description = "无会话时跨租户并列命中的路由（此时判定为拒绝，不猜租户）")
    private List<RouteHit> ambiguousRoutes = new ArrayList<>();

    @Schema(description = "放行时会注入上游的头；被拒时恒为空")
    private List<HeaderEntry> injectedHeaders = new ArrayList<>();

    @Schema(description = "命中的角色码（白名单为任一命中即可）")
    private List<String> matchedRoles = new ArrayList<>();

    @Schema(description = "未命中的角色码")
    private List<String> missingRoles = new ArrayList<>();

    @Schema(description = "命中的 scope / 权限码")
    private List<String> matchedScopes = new ArrayList<>();

    @Schema(description = "未命中的 scope / 权限码")
    private List<String> missingScopes = new ArrayList<>();

    @Schema(description = "未认证时网关应跳转的登录地址")
    private String loginRedirectUrl;

    @Schema(description = "本次试算使用的身份来源说明")
    private String simulatedAs;

    @Schema(description = "租户解析方式：SESSION / HOST_LOOKUP / UNKNOWN")
    private String tenantResolution;

    private Long tenantId;

    @Schema(description = "是否按 oauth2-proxy /oauth2/auth 的会话探测语义试算")
    private boolean sessionProbeMode;

    @Schema(description = "归一化后的请求，用于确认 host / path 的解析结果与预期一致")
    private ParsedRequest parsedRequest;

    @Schema(description = "解析或试算过程中的提示")
    private List<String> warnings = new ArrayList<>();

    @Schema(description = "部署安全提示")
    private List<String> securityNotes = new ArrayList<>();

    @Data
    @Schema(description = "命中的路由")
    public static class RouteHit {
        private Long id;
        private Long tenantId;
        private String name;
        private String mode;
        private String matchHost;
        private String matchPathPrefix;
        private List<String> requiredRoles = new ArrayList<>();
        private List<String> requiredScopes = new ArrayList<>();
        private Boolean passUserHeaders;
        private String upstreamUrl;
        private Boolean stripPath;
        private String status;

        public static RouteHit from(ProxyRouteEntity entity) {
            RouteHit hit = new RouteHit();
            hit.setId(entity.getId());
            hit.setTenantId(entity.getTenantId());
            hit.setName(entity.getName());
            hit.setMode(entity.getMode());
            hit.setMatchHost(entity.getMatchHost());
            hit.setMatchPathPrefix(entity.getMatchPathPrefix());
            hit.setRequiredRoles(ProxyRouteVO.split(entity.getRequiredRoles()));
            hit.setRequiredScopes(ProxyRouteVO.split(entity.getRequiredScopes()));
            hit.setPassUserHeaders(entity.isPassUserHeaders());
            hit.setUpstreamUrl(entity.getUpstreamUrl());
            hit.setStripPath(entity.isStripPath());
            hit.setStatus(entity.getStatus());
            return hit;
        }
    }

    @Data
    @Schema(description = "会注入上游的单个头")
    public static class HeaderEntry {
        private String name;
        private String value;
        @Schema(description = "STANDARD = oauth2-proxy 事实标准头；CUSTOM = header_mappings 自定义头")
        private String source;
        @Schema(description = "CUSTOM 头对应的 UserPrincipal 字段码")
        private String field;
    }

    @Data
    @Schema(description = "归一化后的被代理请求")
    public static class ParsedRequest {
        private String scheme;
        private String host;
        private String matchHost;
        private String path;
        private String query;
        private String method;
        private String originalUrl;

        public static ParsedRequest from(ForwardAuthRequestInfo info) {
            ParsedRequest parsed = new ParsedRequest();
            parsed.setScheme(info.getScheme());
            parsed.setHost(info.getHostHeader());
            parsed.setMatchHost(info.getMatchHost());
            parsed.setPath(info.getPath());
            parsed.setQuery(info.getQuery());
            parsed.setMethod(info.getMethod());
            parsed.setOriginalUrl(info.getOriginalUrl());
            return parsed;
        }
    }
}
