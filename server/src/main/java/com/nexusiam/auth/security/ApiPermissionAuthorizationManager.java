package com.nexusiam.auth.security;

import com.nexusiam.identity.principal.UserPrincipal;
import jakarta.servlet.http.HttpServletRequest;
import lombok.extern.slf4j.Slf4j;
import org.springframework.http.HttpMethod;
import org.springframework.security.authentication.AnonymousAuthenticationToken;
import org.springframework.security.authorization.AuthorizationDecision;
import org.springframework.security.authorization.AuthorizationManager;
import org.springframework.security.core.Authentication;
import org.springframework.security.core.GrantedAuthority;
import org.springframework.security.web.access.intercept.RequestAuthorizationContext;
import org.springframework.stereotype.Component;

import java.util.function.Supplier;

/**
 * 按 {@link ApiAccessRules} 判定管理 API 的访问权限。
 *
 * <p>用自定义管理器而不是 {@code hasAuthority(...)} 表达式，是为了让平台超管的通配语义
 * （{@link UserPrincipal#hasPermission} 对 platformAdmin 直接短路）与角色播种的显式权限点
 * 两条路都能通过 —— 前者不依赖 permissionCodes 是否被完整填充。</p>
 *
 * <p>未认证时返回拒绝，由 ExceptionTranslationFilter 交给 EntryPoint 回 401；
 * 已认证但权限不足才走到 AccessDeniedHandler 回 403。</p>
 */
@Slf4j
@Component
public class ApiPermissionAuthorizationManager implements AuthorizationManager<RequestAuthorizationContext> {

    @Override
    public AuthorizationDecision check(Supplier<Authentication> authentication, RequestAuthorizationContext context) {
        HttpServletRequest request = context.getRequest();
        String path = request.getRequestURI().substring(request.getContextPath().length());
        HttpMethod method = HttpMethod.valueOf(request.getMethod());
        ApiAccessRules.Decision decision = ApiAccessRules.decide(path, method);

        if (decision.kind() == ApiAccessRules.Kind.DENY) {
            log.warn("拒绝访问未登记的 API: {} {} principal={}", method, path, name(authentication.get()));
            return new AuthorizationDecision(false);
        }

        Authentication current = authentication.get();
        if (!isAuthenticated(current)) {
            return new AuthorizationDecision(false);
        }
        if (decision.kind() == ApiAccessRules.Kind.ANY_AUTHENTICATED) {
            return new AuthorizationDecision(true);
        }

        boolean allowed = hasPermission(current, decision.permission());
        if (!allowed) {
            log.warn("权限不足: {} {} 需要 {} principal={}",
                    method, path, decision.permission(), name(current));
        }
        return new AuthorizationDecision(allowed);
    }

    private static boolean isAuthenticated(Authentication authentication) {
        return authentication != null
                && authentication.isAuthenticated()
                && !(authentication instanceof AnonymousAuthenticationToken);
    }

    private static boolean hasPermission(Authentication authentication, String permission) {
        if (authentication.getPrincipal() instanceof UserPrincipal principal) {
            return principal.hasPermission(permission);
        }
        for (GrantedAuthority authority : authentication.getAuthorities()) {
            if (permission.equals(authority.getAuthority())) {
                return true;
            }
        }
        return false;
    }

    private static String name(Authentication authentication) {
        return authentication == null ? "anonymous" : authentication.getName();
    }
}
