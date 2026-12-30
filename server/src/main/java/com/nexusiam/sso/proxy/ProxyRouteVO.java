package com.nexusiam.sso.proxy;

import com.nexusiam.common.util.JsonUtils;
import io.swagger.v3.oas.annotations.media.Schema;
import lombok.Data;

import java.time.LocalDateTime;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/**
 * 反向代理路由视图对象。
 *
 * <p>{@link Summary} 是给运维排查端点 {@code GET /forward-auth/routes} 用的精简视图，
 * 不含 {@code upstreamUrl} / {@code headerMappings} 这类会暴露内网拓扑的字段。</p>
 */
@Data
@Schema(description = "反向代理路由")
public class ProxyRouteVO {

    private Long id;
    private Long tenantId;
    private String name;
    private String mode;
    private String matchPathPrefix;
    private String matchHost;
    /** 仅描述性元数据：NexusIAM 不转发流量，该地址供网关配置使用 */
    private String upstreamUrl;
    private Long appId;
    private String appName;
    private List<String> requiredScopes;
    private List<String> requiredRoles;
    private String cookieDomain;
    private Integer sessionTtlSeconds;
    private Boolean passUserHeaders;
    private Map<String, String> headerMappings;
    private Boolean stripPath;
    private String status;
    private LocalDateTime createdAt;
    private LocalDateTime updatedAt;

    public static ProxyRouteVO from(ProxyRouteEntity entity) {
        return from(entity, null);
    }

    public static ProxyRouteVO from(ProxyRouteEntity entity, String appName) {
        ProxyRouteVO vo = new ProxyRouteVO();
        vo.setId(entity.getId());
        vo.setTenantId(entity.getTenantId());
        vo.setName(entity.getName());
        vo.setMode(entity.getMode());
        vo.setMatchPathPrefix(entity.getMatchPathPrefix());
        vo.setMatchHost(entity.getMatchHost());
        vo.setUpstreamUrl(entity.getUpstreamUrl());
        vo.setAppId(entity.getAppId());
        vo.setAppName(appName);
        vo.setRequiredScopes(split(entity.getRequiredScopes()));
        vo.setRequiredRoles(split(entity.getRequiredRoles()));
        vo.setCookieDomain(entity.getCookieDomain());
        vo.setSessionTtlSeconds(entity.getSessionTtlSeconds());
        vo.setPassUserHeaders(entity.isPassUserHeaders());
        vo.setHeaderMappings(parseMappings(entity.getHeaderMappings()));
        vo.setStripPath(entity.isStripPath());
        vo.setStatus(entity.getStatus());
        vo.setCreatedAt(entity.getCreatedAt());
        vo.setUpdatedAt(entity.getUpdatedAt());
        return vo;
    }

    public Summary toSummary() {
        Summary summary = new Summary();
        summary.setId(id);
        summary.setName(name);
        summary.setMode(mode);
        summary.setMatchHost(matchHost);
        summary.setMatchPathPrefix(matchPathPrefix);
        summary.setRequiredRoles(requiredRoles == null ? List.of() : requiredRoles);
        summary.setRequiredScopes(requiredScopes == null ? List.of() : requiredScopes);
        summary.setPassUserHeaders(passUserHeaders);
        summary.setCustomHeaderNames(headerMappings == null
                ? List.of() : new ArrayList<>(headerMappings.keySet()));
        summary.setStatus(status);
        return summary;
    }

    /** 逗号分隔字符串 -> 去空去重列表。 */
    public static List<String> split(String csv) {
        List<String> values = new ArrayList<>();
        if (csv == null || csv.isBlank()) {
            return values;
        }
        for (String part : csv.split(",")) {
            String value = part.trim();
            if (!value.isEmpty() && !values.contains(value)) {
                values.add(value);
            }
        }
        return values;
    }

    /** CSV 归一化：去空白、去重、去空项；空输入返回 null（数据库存 NULL 表示不限制）。 */
    public static String normalizeCsv(String csv) {
        List<String> values = split(csv);
        return values.isEmpty() ? null : String.join(",", values);
    }

    public static Map<String, String> parseMappings(String json) {
        if (json == null || json.isBlank()) {
            return null;
        }
        Map<String, Object> raw = JsonUtils.toMap(json);
        if (raw == null || raw.isEmpty()) {
            return null;
        }
        Map<String, String> mappings = new LinkedHashMap<>(raw.size());
        raw.forEach((key, value) -> {
            if (key != null && value != null) {
                mappings.put(key, String.valueOf(value));
            }
        });
        return mappings.isEmpty() ? null : mappings;
    }

    @Data
    @Schema(description = "反向代理路由摘要（不含内网地址等敏感字段）")
    public static class Summary {
        private Long id;
        private String name;
        private String mode;
        private String matchHost;
        private String matchPathPrefix;
        private List<String> requiredRoles;
        private List<String> requiredScopes;
        private Boolean passUserHeaders;
        private List<String> customHeaderNames;
        private String status;
    }
}
