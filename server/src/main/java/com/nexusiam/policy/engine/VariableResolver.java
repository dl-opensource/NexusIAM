package com.nexusiam.policy.engine;

import com.nexusiam.authz.spi.AuthzRequest;
import com.nexusiam.authz.spi.AuthorizationQueryPort;
import com.nexusiam.common.tenant.TenantContext;
import lombok.extern.slf4j.Slf4j;

import java.time.LocalDateTime;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;

/**
 * 把 {@link AuthzRequest} 摊平成策略 DSL 可寻址的变量命名空间。
 *
 * <p>身份场景下主体属性来源分散（请求快照、RBAC 端口、租户上下文），
 * 这里统一归一到 subject / resource / action / environment / time / request 六个命名空间，
 * 并对常见别名做兼容（depart ↔ department、geo ↔ country）。</p>
 */
@Slf4j
public final class VariableResolver {

    private final AuthorizationQueryPort authorizationQueryPort;

    public VariableResolver(Optional<AuthorizationQueryPort> authorizationQueryPort) {
        this.authorizationQueryPort = authorizationQueryPort.orElse(null);
    }

    public Map<String, Object> resolve(AuthzRequest request) {
        Map<String, Object> root = new LinkedHashMap<>();
        LocalDateTime now = LocalDateTime.now();
        root.put("subject", subject(request));
        root.put("resource", resource(request));
        root.put("action", request.getAction());
        root.put("environment", environment(request, now));
        root.put("time", time(now));
        root.put("request", requestScope(request));
        return root;
    }

    private Map<String, Object> subject(AuthzRequest request) {
        Map<String, Object> subject = new LinkedHashMap<>();
        Map<String, Object> attributes = safe(request.getSubjectAttributes());
        subject.putAll(attributes);
        subject.put("attributes", attributes);
        subject.put("id", request.getSubjectId());
        subject.put("username", request.getSubjectName());
        subject.put("name", request.getSubjectName());
        subject.put("type", request.getSubjectType());
        subject.put("tenantId", request.getTenantId());
        putIfAbsent(subject, "userType", request.getSubjectType());
        putIfPresent(subject, "status", attributes.get("status"));
        putIfPresent(subject, "onBehalfOf", firstNonNull(attributes.get("onBehalfOf"),
                attributes.get("onBehalfOfUserId"), attributes.get("on_behalf_of")));
        putIfPresent(subject, "delegationId", attributes.get("delegationId"));

        List<String> roles = stringList(attributes.get("roles"));
        List<String> groups = stringList(attributes.get("groups"));
        List<String> permissions = stringList(attributes.get("permissions"));
        Long subjectId = parseLong(request.getSubjectId());
        if (authorizationQueryPort != null && subjectId != null) {
            if (roles.isEmpty()) {
                roles = new ArrayList<>(safeSet(() -> authorizationQueryPort.roleCodesOf(
                        request.getTenantId(), request.getSubjectType(), subjectId)));
            }
            if (permissions.isEmpty()) {
                permissions = new ArrayList<>(safeSet(() -> authorizationQueryPort.permissionCodesOf(
                        request.getTenantId(), request.getSubjectType(), subjectId)));
            }
            if (groups.isEmpty()) {
                groups = new ArrayList<>(safeSet(() -> authorizationQueryPort.groupCodesOf(
                        request.getTenantId(), subjectId)));
            }
        }
        subject.put("roles", roles);
        subject.put("groups", groups);
        subject.put("permissions", permissions);
        putIfAbsent(subject, "orgIds", orgIds(attributes));

        String depart = stringValue(firstNonNull(attributes.get("depart"), attributes.get("department"),
                attributes.get("dept"), attributes.get("orgName")));
        if (depart != null) {
            subject.put("depart", depart);
            subject.put("department", depart);
        }
        return subject;
    }

    private Object orgIds(Map<String, Object> attributes) {
        Object raw = firstNonNull(attributes.get("orgIds"), attributes.get("org_ids"));
        List<Object> ids = new ArrayList<>();
        if (raw instanceof List<?> list) {
            ids.addAll(list);
        } else if (raw instanceof String s && !s.isBlank()) {
            for (String part : s.split(",")) {
                if (!part.isBlank()) {
                    ids.add(part.trim());
                }
            }
        } else if (raw != null) {
            ids.add(raw);
        }
        return ids;
    }

    private Map<String, Object> resource(AuthzRequest request) {
        Map<String, Object> resource = new LinkedHashMap<>();
        Map<String, Object> attributes = safe(request.getResourceAttributes());
        resource.putAll(attributes);
        resource.put("attributes", attributes);
        resource.put("id", request.getResource());
        resource.put("name", firstNonNull(attributes.get("name"), request.getResource()));
        putIfPresent(resource, "type", attributes.get("type"));
        putIfPresent(resource, "owner", attributes.get("owner"));
        putIfPresent(resource, "tags", attributes.get("tags") == null
                ? null : stringList(attributes.get("tags")));
        putIfPresent(resource, "sensitivity", firstNonNull(attributes.get("sensitivity"),
                attributes.get("sensitivityLevel"), attributes.get("classification")));
        putIfPresent(resource, "appId", attributes.get("appId"));
        return resource;
    }

    private Map<String, Object> environment(AuthzRequest request, LocalDateTime now) {
        Map<String, Object> environment = new LinkedHashMap<>();
        environment.putAll(safe(request.getEnvironment()));

        String ip = stringValue(firstNonNull(environment.get("ip"), environment.get("clientIp"),
                TenantContext.ip()));
        if (ip != null) {
            environment.put("ip", ip);
        }
        Object geo = firstNonNull(environment.get("geo"), environment.get("country"));
        if (geo != null) {
            environment.put("geo", geo);
            environment.put("country", geo);
        }
        environment.put("riskScore", firstNonNull(environment.get("riskScore"),
                request.getRiskScore(), 0));
        environment.put("riskLevel", firstNonNull(environment.get("riskLevel"), request.getRiskLevel()));
        putIfAbsent(environment, "hour", now.getHour());
        putIfAbsent(environment, "minute", now.getMinute());
        putIfAbsent(environment, "weekday", now.getDayOfWeek().getValue());
        putIfAbsent(environment, "weekdayName", now.getDayOfWeek().name());
        putIfAbsent(environment, "date", now.toLocalDate().toString());
        return environment;
    }

    private Map<String, Object> time(LocalDateTime now) {
        Map<String, Object> time = new LinkedHashMap<>();
        time.put("now", now);
        time.put("year", now.getYear());
        time.put("month", now.getMonthValue());
        time.put("dayOfMonth", now.getDayOfMonth());
        time.put("hour", now.getHour());
        time.put("minute", now.getMinute());
        time.put("weekday", now.getDayOfWeek().getValue());
        time.put("weekdayName", now.getDayOfWeek().name());
        time.put("date", now.toLocalDate().toString());
        return time;
    }

    private Map<String, Object> requestScope(AuthzRequest request) {
        Map<String, Object> scope = new LinkedHashMap<>();
        scope.put("pepSource", request.getPepSource());
        scope.put("traceId", request.getTraceId());
        scope.put("dryRun", request.isDryRun());
        scope.put("tenantId", request.getTenantId());
        scope.put("subjectType", request.getSubjectType());
        return scope;
    }

    // ============================== 工具方法 ==============================

    private Map<String, Object> safe(Map<String, Object> source) {
        return source == null ? Map.of() : source;
    }

    private java.util.Set<String> safeSet(java.util.function.Supplier<java.util.Set<String>> supplier) {
        try {
            java.util.Set<String> value = supplier.get();
            return value == null ? java.util.Set.of() : value;
        } catch (Exception e) {
            log.debug("enrich subject attributes from AuthorizationQueryPort failed: {}", e.getMessage());
            return java.util.Set.of();
        }
    }

    private List<String> stringList(Object value) {
        List<String> list = new ArrayList<>();
        if (value instanceof List<?> items) {
            for (Object item : items) {
                if (item != null) {
                    list.add(String.valueOf(item));
                }
            }
        } else if (value instanceof java.util.Collection<?> items) {
            for (Object item : items) {
                if (item != null) {
                    list.add(String.valueOf(item));
                }
            }
        } else if (value instanceof String s && !s.isBlank()) {
            for (String part : s.split(",")) {
                if (!part.isBlank()) {
                    list.add(part.trim());
                }
            }
        } else if (value != null) {
            list.add(String.valueOf(value));
        }
        return list;
    }

    private String stringValue(Object value) {
        return value == null ? null : String.valueOf(value);
    }

    private Object firstNonNull(Object... values) {
        for (Object value : values) {
            if (value != null) {
                return value;
            }
        }
        return null;
    }

    private void putIfAbsent(Map<String, Object> map, String key, Object value) {
        if (value != null && !map.containsKey(key)) {
            map.put(key, value);
        }
    }

    private void putIfPresent(Map<String, Object> map, String key, Object value) {
        if (value != null) {
            map.put(key, value);
        }
    }

    private Long parseLong(String value) {
        if (value == null || value.isBlank()) {
            return null;
        }
        try {
            return Long.valueOf(value.trim());
        } catch (NumberFormatException e) {
            return null;
        }
    }
}
