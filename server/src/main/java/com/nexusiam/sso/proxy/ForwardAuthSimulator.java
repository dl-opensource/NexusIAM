package com.nexusiam.sso.proxy;

import com.nexusiam.common.api.BizException;
import com.nexusiam.common.api.ErrorCode;
import com.nexusiam.identity.principal.UserPrincipal;
import lombok.RequiredArgsConstructor;
import org.springframework.stereotype.Component;

import java.util.ArrayList;
import java.util.List;
import java.util.Locale;
import java.util.Map;

/**
 * 试算编排器。
 *
 * <p><b>本类不包含任何判定逻辑</b>：它只做两件事——把试算入参翻译成判定核心认识的
 * {@link ForwardAuthRequestInfo} 与 {@link UserPrincipal}，以及把
 * {@link ForwardAuthDecision} 翻译成给运维看的结果对象。真正的路由匹配、角色 / scope 校验、
 * 头注入全部由 {@link ForwardAuthEvaluator} 完成，与 {@code /forward-auth/verify} 完全同一套代码。
 * 这是刻意的：两份判定逻辑必然漂移，而漂移的试算比没有试算更危险。</p>
 *
 * <p>试算<b>不写审计、不写统计计数</b>，因此可以放心反复调用。</p>
 */
@Component
@RequiredArgsConstructor
public class ForwardAuthSimulator {

    private final ForwardAuthEvaluator evaluator;
    private final ProxyRouteService proxyRouteService;

    /**
     * @param operatorTenantId 操作者所属租户
     * @param operator         操作者主体
     * @param platformAdmin    操作者是否平台管理员（只有平台管理员可以用 tenantId 覆盖试算范围）
     * @param requestedRouteId {@code POST /{id}/simulate} 传进来的路由 ID，可为 null
     */
    public ForwardAuthSimulateResult simulate(Long operatorTenantId, UserPrincipal operator,
                                              boolean platformAdmin, Long requestedRouteId,
                                              ForwardAuthSimulateRequest request) {
        if (request == null) {
            throw new BizException(ErrorCode.BAD_REQUEST, "试算请求体不能为空");
        }
        Long tenantScope = resolveTenantScope(operatorTenantId, platformAdmin, request.getTenantId());
        if (requestedRouteId != null) {
            // 校验路由存在且属于本次试算范围，避免拿一个别家的路由 ID 试算出误导性结论
            proxyRouteService.require(tenantScope, requestedRouteId);
        }

        UserPrincipal subject = resolveSubject(operator, tenantScope, request);
        ForwardAuthRequestInfo info = ForwardAuthRequestParser.of(
                request.getHost(), request.getPath(), request.getMethod(), request.getScheme());
        ForwardAuthEvaluator.Mode mode = ForwardAuthEvaluator.Mode.parse(request.getMode());

        ForwardAuthDecision decision = evaluator.evaluate(info, subject, mode);

        ForwardAuthSimulateResult result = new ForwardAuthSimulateResult();
        result.setAllowed(decision.isAllowed());
        result.setHttpStatus(decision.getHttpStatus());
        result.setReasonCode(decision.getReasonCode());
        result.setReasonMessage(decision.getReasonMessage());
        result.setEvaluationPath(new ArrayList<>(safe(decision.getEvaluationPath())));
        result.setMatchedRoles(new ArrayList<>(safe(decision.getMatchedRoles())));
        result.setMissingRoles(new ArrayList<>(safe(decision.getMissingRoles())));
        result.setMatchedScopes(new ArrayList<>(safe(decision.getMatchedScopes())));
        result.setMissingScopes(new ArrayList<>(safe(decision.getMissingScopes())));
        result.setLoginRedirectUrl(decision.getLoginRedirectUrl());
        result.setTenantResolution(decision.getTenantResolution());
        result.setTenantId(decision.getTenantId());
        result.setSessionProbeMode(decision.isSessionProbeMode());
        result.setParsedRequest(ForwardAuthSimulateResult.ParsedRequest.from(info));
        result.setSimulatedAs(describeSubject(subject, request));

        if (decision.getRoute() != null) {
            result.setRoute(ForwardAuthSimulateResult.RouteHit.from(decision.getRoute()));
        }
        if (decision.getAmbiguousCandidates() != null) {
            decision.getAmbiguousCandidates().forEach(route -> result.getAmbiguousRoutes()
                    .add(ForwardAuthSimulateResult.RouteHit.from(route)));
        }

        result.setRequestedRouteId(requestedRouteId);
        if (requestedRouteId != null) {
            result.setMatchesRequestedRoute(decision.getRoute() != null
                    && requestedRouteId.equals(decision.getRoute().getId()));
        }

        Map<String, String> headers = decision.getHeaders();
        if (headers != null && !headers.isEmpty()) {
            Map<String, String> customMappings = decision.getRoute() == null
                    ? Map.of() : ProxyRouteService.safeMappings(decision.getRoute());
            headers.forEach((name, value) -> {
                ForwardAuthSimulateResult.HeaderEntry entry = new ForwardAuthSimulateResult.HeaderEntry();
                entry.setName(name);
                entry.setValue(value);
                boolean custom = customMappings.containsKey(name);
                entry.setSource(custom ? "CUSTOM" : "STANDARD");
                entry.setField(custom ? customMappings.get(name) : null);
                result.getInjectedHeaders().add(entry);
            });
            result.getSecurityNotes().add("以上头是发给上游应用的可信身份断言，网关侧必须先剥离客户端伪造的同名入站头，"
                    + "否则任何人都能自带 X-Auth-Request-User 冒充他人。"
                    + "可直接粘贴的网关配置见 GET /forward-auth/deploy-hints");
            result.getSecurityNotes().add("头值中的非 ASCII 字符按 UTF-8 百分号编码后写入响应头："
                    + "Servlet 容器以 ISO-8859-1 语义写头，直接写入会被截断。"
                    + "上游需要原值时执行一次 URLDecode。");
        }

        if (info.getMatchHost() == null || info.getMatchHost().isBlank()) {
            result.getWarnings().add("未提供 host，只会命中 match_host 为空的路由；"
                    + "若要试算指定域名的路由请显式传入 host");
        }
        if (decision.getRoute() == null && decision.isAllowed()) {
            result.getWarnings().add("SESSION_PROBE 模式下未命中任何路由也会放行（仅断言登录态）；"
                    + "如果要验证角色 / scope 限制，请用 STRICT 模式并确认路由确实覆盖该路径");
        }
        if (requestedRouteId != null && Boolean.FALSE.equals(result.getMatchesRequestedRoute())) {
            result.getWarnings().add("实际命中的路由不是请求里指定的路由 " + requestedRouteId
                    + "：最长前缀优先规则选中了另一条路由，或该路由并未覆盖此 host + path");
        }
        return result;
    }

    private Long resolveTenantScope(Long operatorTenantId, boolean platformAdmin, Long requestedTenantId) {
        if (requestedTenantId != null && platformAdmin) {
            return requestedTenantId;
        }
        if (requestedTenantId != null && !requestedTenantId.equals(operatorTenantId)) {
            throw new BizException(ErrorCode.TENANT_FORBIDDEN, "无权按其他租户的路由表试算");
        }
        if (operatorTenantId == null) {
            throw new BizException(ErrorCode.UNAUTHENTICATED, "无法确定当前租户，试算需要登录");
        }
        return operatorTenantId;
    }

    private UserPrincipal resolveSubject(UserPrincipal operator, Long tenantScope,
                                         ForwardAuthSimulateRequest request) {
        ForwardAuthSimulateRequest.PrincipalSpec spec = request.getPrincipal();
        if (spec != null) {
            return UserPrincipal.builder()
                    .id(spec.getUserId() != null ? spec.getUserId() : operator.getId())
                    .tenantId(tenantScope)
                    .tenantCode(operator.getTenantCode())
                    .username(hasText(spec.getUsername()) ? spec.getUsername().trim() : operator.getUsername())
                    .displayName(hasText(spec.getUsername()) ? spec.getUsername().trim() : operator.getDisplayName())
                    .email(hasText(spec.getEmail()) ? spec.getEmail().trim() : null)
                    .principalType(hasText(spec.getPrincipalType())
                            ? spec.getPrincipalType().trim().toUpperCase(Locale.ROOT) : UserPrincipal.TYPE_USER)
                    .status(hasText(spec.getStatus())
                            ? spec.getStatus().trim().toUpperCase(Locale.ROOT) : "ACTIVE")
                    .roleCodes(clean(spec.getRoles()))
                    .permissionCodes(clean(spec.getPermissions()))
                    .scopes(clean(spec.getScopes()))
                    .groupCodes(clean(spec.getGroups()))
                    .platformAdmin(spec.getPlatformAdmin() != null
                            ? spec.getPlatformAdmin() : Boolean.TRUE.equals(operator.getPlatformAdmin()))
                    .tenantAdmin(Boolean.TRUE.equals(operator.getTenantAdmin()))
                    .build();
        }
        if (Boolean.FALSE.equals(request.getUseCurrentPrincipal())) {
            // 显式试算未登录访客
            return null;
        }
        if (tenantScope.equals(operator.getTenantId())) {
            return operator;
        }
        // 平台管理员按其他租户试算：复制一份主体快照，只替换租户，其余身份属性保持不变
        return copyWithTenant(operator, tenantScope);
    }

    /** List.copyOf 遇到 null 元素会抛 NPE，试算入参来自外部 JSON，必须先清洗。 */
    private static List<String> clean(List<String> values) {
        if (values == null || values.isEmpty()) {
            return List.of();
        }
        List<String> cleaned = new ArrayList<>(values.size());
        for (String value : values) {
            if (value != null && !value.isBlank()) {
                cleaned.add(value.trim());
            }
        }
        return List.copyOf(cleaned);
    }

    private UserPrincipal copyWithTenant(UserPrincipal source, Long tenantId) {
        return UserPrincipal.builder()
                .id(source.getId())
                .tenantId(tenantId)
                .tenantCode(source.getTenantCode())
                .username(source.getUsername())
                .displayName(source.getDisplayName())
                .email(source.getEmail())
                .mobile(source.getMobile())
                .avatar(source.getAvatar())
                .locale(source.getLocale())
                .principalType(source.getPrincipalType())
                .status(source.getStatus())
                .primaryOrgId(source.getPrimaryOrgId())
                .primaryOrgName(source.getPrimaryOrgName())
                .orgIds(source.getOrgIds())
                .groupCodes(source.getGroupCodes())
                .roleCodes(source.getRoleCodes())
                .permissionCodes(source.getPermissionCodes())
                .scopes(source.getScopes())
                .platformAdmin(source.getPlatformAdmin())
                .tenantAdmin(source.getTenantAdmin())
                .mfaEnabled(source.getMfaEnabled())
                .mfaCompleted(source.getMfaCompleted())
                .riskScore(source.getRiskScore())
                .sessionId(source.getSessionId())
                .build();
    }

    private String describeSubject(UserPrincipal subject, ForwardAuthSimulateRequest request) {
        if (subject == null) {
            return "未登录访客（无会话），按跨租户唯一命中规则匹配路由";
        }
        if (request.getPrincipal() != null) {
            return "合成主体 username=" + subject.getUsername()
                    + ", userId=" + subject.getId()
                    + ", tenantId=" + subject.getTenantId()
                    + ", status=" + subject.getStatus()
                    + ", roles=" + subject.safeRoleCodes()
                    + ", scopes=" + (subject.getScopes() == null ? List.of() : subject.getScopes())
                    + ", permissions=" + subject.safePermissionCodes();
        }
        return "当前操作者本人 username=" + subject.getUsername()
                + ", userId=" + subject.getId()
                + ", tenantId=" + subject.getTenantId()
                + ", roles=" + subject.safeRoleCodes();
    }

    private static boolean hasText(String value) {
        return value != null && !value.isBlank();
    }

    private static <T> List<T> safe(List<T> list) {
        return list == null ? List.of() : list;
    }
}
