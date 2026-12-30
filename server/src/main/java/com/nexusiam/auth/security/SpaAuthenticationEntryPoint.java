package com.nexusiam.auth.security;

import com.nexusiam.common.web.TenantLoginRedirect;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import org.springframework.security.core.AuthenticationException;
import org.springframework.security.web.authentication.LoginUrlAuthenticationEntryPoint;
import org.springframework.security.web.savedrequest.HttpSessionRequestCache;
import org.springframework.security.web.savedrequest.RequestCache;
import org.springframework.security.web.savedrequest.SavedRequest;
import org.springframework.web.util.UriUtils;

import java.net.URI;
import java.nio.charset.StandardCharsets;

/**
 * 前后端分离部署下的协议端点登录跳转。
 *
 * <p>Spring Security 自带的 {@link LoginUrlAuthenticationEntryPoint} 在 loginFormUrl 是绝对地址时
 * 会原样返回（{@code buildRedirectUrlToLoginPage} 里对 {@code UrlUtils.isAbsoluteUrl} 直接短路），
 * 不追加 continue 参数。控制台与后端不同源，配的正是绝对地址，于是浏览器被扔到 /login 之后，
 * 原本那次 /oauth2/authorize 请求就丢了：SSO 走完登录回不到应用发起的授权请求，
 * 只能重新从应用侧点一次入口。</p>
 *
 * <p>这里把 {@link RequestCache} 中保存的原始请求以 redirect 参数补回去。只带 path 与 query、
 * 不带 origin —— 浏览器是从哪个源访问后端的（开发期是 Vite 代理的 5173，生产是 Nginx 单一域名），
 * 回跳就该落在哪个源上；写死后端地址会让会话 Cookie 对不上，形成重定向死循环。</p>
 *
 * <p>还要补一个 {@code tenant} 参数，理由见 {@link TenantLoginRedirect}：控制台认租户的两个入口
 * （路径前缀 {@code /t/{code}} 与请求头 {@code X-Tenant-Code}）在「浏览器从应用侧 302 过来」
 * 这条路上一个都用不了。</p>
 */
public class SpaAuthenticationEntryPoint extends LoginUrlAuthenticationEntryPoint {

    /** 与 ExceptionTranslationFilter 使用同一套会话键，因此能读到它刚保存的请求。 */
    private final RequestCache requestCache = new HttpSessionRequestCache();

    public SpaAuthenticationEntryPoint(String loginFormUrl) {
        super(loginFormUrl);
    }

    @Override
    protected String buildRedirectUrlToLoginPage(HttpServletRequest request, HttpServletResponse response,
                                                AuthenticationException exception) {
        String loginUrl = super.buildRedirectUrlToLoginPage(request, response, exception);
        SavedRequest saved = requestCache.getRequest(request, response);
        String target = saved == null ? null : toRelativeTarget(saved.getRedirectUrl());
        if (target == null) {
            return TenantLoginRedirect.withTenant(loginUrl);
        }
        String separator = loginUrl.contains("?") ? "&" : "?";
        // tenant 参数与 redirect 同等重要：少了它，浏览器落在裸 /login 上，前端推导不出租户，
        // 登录就会按默认租户做严格的 findByLoginId——发起方那个租户的用户得到「用户不存在」
        return TenantLoginRedirect.withTenant(
                loginUrl + separator + "redirect=" + UriUtils.encodeQueryParam(target, StandardCharsets.UTF_8));
    }

    /** 绝对地址转成 path?query；不是 http(s) 绝对地址时返回 null，交由父类结果兜底。 */
    private static String toRelativeTarget(String redirectUrl) {
        if (redirectUrl == null || redirectUrl.isBlank()) {
            return null;
        }
        URI uri;
        try {
            uri = URI.create(redirectUrl);
        } catch (IllegalArgumentException ex) {
            return null;
        }
        if (uri.getHost() == null) {
            return null;
        }
        String path = uri.getRawPath() == null || uri.getRawPath().isEmpty() ? "/" : uri.getRawPath();
        return uri.getRawQuery() == null ? path : path + "?" + uri.getRawQuery();
    }
}
