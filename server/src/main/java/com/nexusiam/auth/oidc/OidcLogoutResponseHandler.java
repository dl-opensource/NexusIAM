package com.nexusiam.auth.oidc;

import com.nexusiam.auth.LoginOrchestrator;
import com.nexusiam.common.web.TenantLoginRedirect;
import com.nexusiam.session.spi.SessionPort;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import lombok.extern.slf4j.Slf4j;
import org.springframework.security.core.Authentication;
import org.springframework.security.oauth2.server.authorization.oidc.authentication.OidcLogoutAuthenticationToken;
import org.springframework.security.web.DefaultRedirectStrategy;
import org.springframework.security.web.RedirectStrategy;
import org.springframework.security.web.authentication.AuthenticationSuccessHandler;
import org.springframework.security.web.authentication.logout.SecurityContextLogoutHandler;
import org.springframework.util.StringUtils;
import org.springframework.web.util.UriComponentsBuilder;
import org.springframework.web.util.UriUtils;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.util.List;

/**
 * RP-Initiated Logout（{@code /connect/logout}）的响应处理器。
 *
 * <p><b>为什么必须替换 SAS 的默认实现。</b>该端点始终是启用的：{@code OidcConfigurer} 的构造器无条件
 * 注册了 {@code OidcLogoutEndpointConfigurer}，发现文档也一直宣告 {@code end_session_endpoint}。
 * 但默认的成功处理器只做两件事：清浏览器会话（{@code SecurityContextLogoutHandler}）、
 * 302 回 {@code post_logout_redirect_uri}。<b>它完全不感知 {@code nxi_session}</b>，因此应用调用一次
 * RP-Initiated Logout 之后：会话台账那一行仍为 ACTIVE，控制台在线会话页上是一条失效会话；
 * 单点登出未发给其它已登录应用；审计哈希链上没有这一笔。</p>
 *
 * <p>{@link LoginOrchestrator#logout} 是默认行为的严格超集：关台账、发单点登出、写审计、
 * 发身份事件、清安全上下文、作废会话、清可信设备 Cookie，门户自身的登出按钮即调用它。
 * 因此这里先调用它、再做重定向。<b>顺序不能反</b>：{@code sendRedirect} 会提交响应，
 * 之后清除可信设备 Cookie 的 {@code Set-Cookie} 头无法再写入。</p>
 *
 * <p><b>重定向目标只取已认证令牌上的那一个，绝不回读请求参数。</b>
 * {@code OidcLogoutAuthenticationProvider} 已经把它对着 {@code registeredClient.getPostLogoutRedirectUris()}
 * 逐个比对（不在白名单里直接 {@code invalid_request}），从请求上重读等于引入一个开放重定向。</p>
 *
 * <p>令牌吊销<b>刻意不做</b>：RP-Initiated Logout 表示「该浏览器会话结束」，不表示「这些令牌作废」。
 * 应用后端持 access token 继续调用资源服务器是正常用法。需要一并吊销时走管理员的处置动作
 * （会话页强制下线 / 令牌页吊销），那条路径已接入 {@code SESSION_LINKED} 联动。</p>
 */
@Slf4j
public class OidcLogoutResponseHandler implements AuthenticationSuccessHandler {

    /**
     * 写进 {@code nxi_session.logout_reason}。与门户自助登出的 {@code USER} 分开：
     * 事后排障时得能看出这一次是应用发起的，而不是用户自己点了退出。
     *
     * <p>取端口上的常量而不是就地写字面量，因为 {@code SessionService.normalizeReason} 是一张白名单，
     * 不认识的值一律回落成 {@code USER}——写歪一个字母，这一整条区分就静默消失了。</p>
     */
    static final String REASON = SessionPort.REASON_RP_LOGOUT;

    /** 门户登录页没配时的落点，与 SAS 默认实现一致。 */
    private static final String DEFAULT_TARGET = "/";

    private final LoginOrchestrator loginOrchestrator;
    private final RedirectStrategy redirectStrategy;
    private final String portalLoginUrl;

    public OidcLogoutResponseHandler(LoginOrchestrator loginOrchestrator, String portalLoginUrl) {
        this(loginOrchestrator, new DefaultRedirectStrategy(), portalLoginUrl);
    }

    /** 让同包测试能替掉 {@code RedirectStrategy}，从而不必真的提交一次响应。 */
    OidcLogoutResponseHandler(LoginOrchestrator loginOrchestrator, RedirectStrategy redirectStrategy,
                              String portalLoginUrl) {
        this.loginOrchestrator = loginOrchestrator;
        this.redirectStrategy = redirectStrategy;
        this.portalLoginUrl = portalLoginUrl;
    }

    @Override
    public void onAuthenticationSuccess(HttpServletRequest request, HttpServletResponse response,
                                        Authentication authentication) throws IOException {
        OidcLogoutAuthenticationToken logout = (OidcLogoutAuthenticationToken) authentication;
        // 观测过滤器在 finally 里读它，才能将该阶段归属到正确的应用与用户：/connect/logout 的
        // client_id 参数是可选的，权威的客户端在 id_token 的 aud 里，而 SAS 从不为登出写库。
        request.setAttribute(OidcRequestContext.ATTR_LOGOUT_TOKEN, logout);
        closeLocalSession(request, response, logout);
        redirectStrategy.sendRedirect(request, response, postLogoutTarget(logout));
    }

    private void closeLocalSession(HttpServletRequest request, HttpServletResponse response,
                                   OidcLogoutAuthenticationToken logout) {
        // 与 SAS 默认实现同一个前提：只带了 id_token_hint、没有浏览器会话时，无账可关。
        // 服务端到服务端调这个端点，「关掉谁的会话」根本无从谈起。
        if (!logout.isPrincipalAuthenticated() || !StringUtils.hasText(logout.getSessionId())) {
            return;
        }
        try {
            loginOrchestrator.logout(request, response, REASON);
        } catch (RuntimeException e) {
            // 台账关不上不能让登出本身失败，但浏览器会话必须确实被清掉——否则用户回不到应用，
            // 却仍然登录着身份提供方，这是安全控制上的 fail-open，不能接受。
            // 于是这里补一次 SAS 默认实现原本就会做的那一步。重复调用是安全的：
            // SecurityContextLogoutHandler 自己会对已作废的会话做空判定。
            log.warn("RP-Initiated Logout 关闭本地会话失败，已回退到仅清浏览器会话: {}", e.getMessage());
            new SecurityContextLogoutHandler().logout(request, response, principalOf(logout));
        }
    }

    /**
     * 重定向目标。拼装语义与 SAS 默认实现一致（{@code state} 先 UTF-8 编码再作为查询参数追加，
     * {@code build(true)} 表示整条 URI 已经编码过），只换掉「没有 {@code post_logout_redirect_uri}」
     * 那一支的落点：SAS 默认回 {@code "/"}，而后端根路径上没有任何页面，用户会落在一个 404 上。
     */
    private String postLogoutTarget(OidcLogoutAuthenticationToken logout) {
        String redirectUri = logout.getPostLogoutRedirectUri();
        if (!StringUtils.hasText(redirectUri)) {
            // 落到门户登录页时也要带上租户：与 SpaAuthenticationEntryPoint 同因——
            // 浏览器是从应用侧 302 过来的，路径前缀与 X-Tenant-Code 两个租户入口都用不了
            return StringUtils.hasText(portalLoginUrl)
                    ? TenantLoginRedirect.withTenant(portalLoginUrl)
                    : DEFAULT_TARGET;
        }
        UriComponentsBuilder builder = UriComponentsBuilder.fromUriString(redirectUri);
        if (StringUtils.hasText(logout.getState())) {
            builder.queryParam("state", UriUtils.encode(logout.getState(), StandardCharsets.UTF_8));
        }
        return builder.build(true).toUriString();
    }

    private static Authentication principalOf(OidcLogoutAuthenticationToken logout) {
        Object principal = logout.getPrincipal();
        return principal instanceof Authentication authentication ? authentication : null;
    }

    /** id_token 的 {@code aud} 已经被 provider 校验过包含注册客户端的 client_id，它就是权威归属。 */
    static String clientIdOf(OidcLogoutAuthenticationToken logout) {
        List<String> audience = logout.getIdToken() == null ? null : logout.getIdToken().getAudience();
        return audience == null || audience.isEmpty() ? null : audience.get(0);
    }
}
