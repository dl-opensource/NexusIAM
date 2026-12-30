package com.nexusiam.auth.security;

import com.nexusiam.common.tenant.TenantContext;
import jakarta.servlet.http.Cookie;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.springframework.mock.web.MockHttpServletRequest;
import org.springframework.mock.web.MockHttpServletResponse;

import java.util.List;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * 按租户拆分的会话 Cookie（{@code MockHttpServletRequest/Response}，不起 Spring）。
 *
 * <p>本类断言「同一域名下多个租户会话并存」。不拆分时全站只有一个
 * {@code NEXUSIAM_SESSION}，其中存放的是<b>先登录那个租户</b>的主体；授权服务器那条链是有状态的，
 * 因此用租户 B 的应用发起 OIDC 时，SAS 判定「已认证」后继续执行，跨租户直到
 * {@code OidcTenantIsolationProvider} 才被发现，此时已无法再跳转登录页。</p>
 *
 * <p>拆分之后 cookie 名由 {@code client_id} 解析出的<b>应用租户</b>决定，默认租户的会话在
 * {@code /oauth2/authorize?client_id=B_app} 上读不到，因此走的是 SAS 自身那条既有路径：
 * provider 对未认证主体不抛异常、原样返回令牌 → 授权码为空 → 跳同意页 → {@code /oauth2/consent}
 * 受 {@code authenticated()} 约束 → {@code SpaAuthenticationEntryPoint} 带着 {@code ?tenant=B} 落到登录页。</p>
 *
 * <p>用租户 <b>id</b> 而不是编码做后缀：租户 id 永不为 null（无信号回落平台租户 0），
 * 编码可以是 null；编码在控制台可改，修改一次即终止该租户全部会话；编码要进 cookie 名就必须做字符消毒，
 * 而消毒会产生碰撞（{@code a.b} 与 {@code a_b} 同名、编码 {@code t5} 与 id=5 的后缀同名），
 * 两个租户共用一个 cookie 名正是本类要防护的隔离漏洞。</p>
 */
class TenantScopedSessionIdResolverTest {

    private static final String BASE = "NEXUSIAM_SESSION";

    private final TenantScopedSessionIdResolver resolver = new TenantScopedSessionIdResolver(BASE, false, null);

    @AfterEach
    void tearDown() {
        TenantContext.clear();
    }

    @Test
    @DisplayName("写出的 cookie 名带租户后缀，且 HttpOnly / SameSite=Lax / Path=/ 一项不少")
    void theCookieNameCarriesTheTenant() {
        loginTenant(7L, "tenantb");
        MockHttpServletResponse response = write("sid-7");

        String header = setCookieOf(response);
        assertTrue(header.startsWith(BASE + "_T7=sid-7"),
                "cookie 名必须按租户分裂，否则同一域名下后登进来的租户会覆盖先登进来那个的会话: " + header);
        assertTrue(header.contains("; Path=/"), "路径必须是根，否则 /t/{code} 与协议端点读不到同一颗 cookie: " + header);
        assertTrue(header.contains("; HttpOnly"), "会话 cookie 必须对脚本不可见: " + header);
        assertTrue(header.contains("; SameSite=Lax"),
                "SameSite=Lax 阻断跨站 POST，是 Cookie 会话最实用的 CSRF 防线，拆名字不能把它拆掉: " + header);
        assertFalse(header.contains("; Secure"),
                "cookie-secure=false 时不该出现 Secure，否则本地 http 部署直接登不上: " + header);
        assertFalse(header.contains("Max-Age"),
                "会话 cookie 不应带 Max-Age：携带后成为持久 cookie，关闭浏览器不消失: " + header);
    }

    @Test
    @DisplayName("Secure 由配置决定，不由请求 scheme 决定——这是对外承诺的运维契约")
    void secureFollowsTheConfigurationNotTheRequestScheme() {
        loginTenant(7L, "tenantb");
        TenantScopedSessionIdResolver secureResolver = new TenantScopedSessionIdResolver(BASE, true, null);

        MockHttpServletRequest request = new MockHttpServletRequest("GET", "/oauth2/authorize");
        request.setSecure(false);
        MockHttpServletResponse response = new MockHttpServletResponse();
        secureResolver.setSessionId(request, response, "sid-7");

        String header = setCookieOf(response);
        assertTrue(header.startsWith(BASE + "_T7=sid-7"), header);
        assertTrue(header.contains("; Secure"),
                "Secure 由配置决定而非请求 scheme：反向代理终止 TLS 后容器侧 scheme 为 http，"
                        + "按 scheme 推断会使生产环境的 Set-Cookie 缺少 Secure。"
                        + "须保留 DefaultCookieSerializer 的行为: " + header);
    }

    @Test
    @DisplayName("未配置 Domain 时保持 host-only：行为与改造前完全一致")
    void withoutDomainTheCookieStaysHostOnly() {
        loginTenant(7L, "tenantb");
        String header = setCookieOf(write("sid-7"));

        assertFalse(header.contains("; Domain"),
                "cookie-domain 留空是默认值。一旦这里无条件写出 Domain，所有既有部署的会话边界"
                        + "都会从「一个主机」放大成「整个父域」，而且是在没人要求的情况下: " + header);
    }

    @Test
    @DisplayName("配置 Domain 后租户子域与主域共享同一颗按租户命名的 cookie，登出也带同一个 Domain")
    void domainWidensTheHostBoundaryOnly() {
        loginTenant(7L, "tenantb");
        // 首尾空白 + 前导点都是常见的配置写法（.env 里复制粘贴带的空格、老的 .example.com 习惯）
        TenantScopedSessionIdResolver shared = new TenantScopedSessionIdResolver(BASE, true, " .iam.example.com ");

        MockHttpServletRequest request = new MockHttpServletRequest("GET", "/oauth2/authorize");
        MockHttpServletResponse response = new MockHttpServletResponse();
        shared.setSessionId(request, response, "sid-7");

        String header = setCookieOf(response);
        assertTrue(header.startsWith(BASE + "_T7=sid-7"),
                "租户隔离依赖名字、不依赖 Domain：放宽主机边界不得同时丢失名字里的租户后缀: " + header);
        assertTrue(header.contains("; Domain=iam.example.com"),
                "前导点必须去掉：Spring Session 的 validateDomain 不允许它，"
                        + "透传会在请求期抛 Invalid cookie domain（登录 500），而配置本身显示为正常: " + header);

        MockHttpServletResponse logout = new MockHttpServletResponse();
        shared.expireSession(request, logout);

        String logoutHeader = setCookieOf(logout);
        assertTrue(logoutHeader.startsWith(BASE + "_T7="), logoutHeader);
        assertTrue(logoutHeader.contains("; Domain=iam.example.com"),
                "登出走的也是同一个写入口，必须带同一个 Domain："
                        + "否则 Domain 版那颗删不掉，下次请求又把它送回来，表现为「登出后又被登回来」: " + logoutHeader);
    }

    @Test
    @DisplayName("三颗租户 cookie 并存时只读当前租户那一颗——这一格就是「多租户会话并存」本身")
    void severalTenantSessionsCoexistAndOnlyTheCurrentOneIsRead() {
        MockHttpServletRequest request = new MockHttpServletRequest("GET", "/oauth2/authorize");
        request.setCookies(
                new Cookie(BASE + "_T0", "sid-default"),
                new Cookie(BASE + "_T7", "sid-7"),
                new Cookie(BASE + "_T9", "sid-9"));

        loginTenant(7L, "tenantb");
        assertEquals(List.of("sid-7"), resolver.resolveSessionIds(request),
                "读侧必须自己实现：DefaultCookieSerializer.cookieName 是私有字段，"
                        + "它只认那一个名字。漏了读侧就变成「按租户写、按全局读」，比不拆更糟");

        loginTenant(9L, "tenantc");
        assertEquals(List.of("sid-9"), resolver.resolveSessionIds(request),
                "同一个浏览器换一个租户就要换一颗 cookie，互不覆盖");
    }

    @Test
    @DisplayName("上下文缺失时落到平台租户 _T0，不抛异常")
    void aMissingContextFallsToThePlatformTenantName() {
        TenantContext.clear();
        MockHttpServletRequest request = new MockHttpServletRequest("GET", "/login");
        request.setCookies(new Cookie(BASE + "_T0", "sid-platform"));

        MockHttpServletResponse response = new MockHttpServletResponse();
        resolver.setSessionId(request, response, "sid-new");

        assertTrue(setCookieOf(response).startsWith(BASE + "_T0="),
                "TenantContext.tenantId() 永不为 null（无信号回落 PLATFORM_TENANT_ID = 0），"
                        + "所以这里不需要「无名」分支: " + setCookieOf(response));
        assertEquals(List.of("sid-platform"), resolver.resolveSessionIds(request));
    }

    @Test
    @DisplayName("绝不读裸基名：旧的 NEXUSIAM_SESSION 不会被当成任何租户的会话复用")
    void theBareBaseNameIsNeverRead() {
        MockHttpServletRequest request = new MockHttpServletRequest("GET", "/oauth2/authorize");
        request.setCookies(new Cookie(BASE, "sid-legacy"));

        loginTenant(7L, "tenantb");
        assertEquals(List.of(), resolver.resolveSessionIds(request),
                "回落裸基名就等于让「先登进来那个租户的会话」继续对其它租户可见——那正是本轮要修的缺陷");

        TenantContext.clear();
        assertEquals(List.of(), resolver.resolveSessionIds(request),
                "平台租户也不能读它：升级后那颗 cookie 是孤儿，只等浏览器关闭时自己消失");
    }

    @Test
    @DisplayName("空值 cookie 不当成会话 id：残留的空 cookie 不该让 Spring Session 去查一个空 id")
    void anEmptyCookieValueIsNotASessionId() {
        MockHttpServletRequest request = new MockHttpServletRequest("GET", "/login");
        request.setCookies(new Cookie(BASE + "_T7", ""), new Cookie(BASE + "_T7", null));

        loginTenant(7L, "tenantb");
        assertEquals(List.of(), resolver.resolveSessionIds(request));
    }

    @Test
    @DisplayName("注销只删当前租户那一颗，且 Max-Age=0 原样透传")
    void logoutDeletesTheCurrentTenantsCookieOnly() {
        loginTenant(7L, "tenantb");
        MockHttpServletRequest request = new MockHttpServletRequest("POST", "/api/v1/auth/logout");
        MockHttpServletResponse response = new MockHttpServletResponse();

        resolver.expireSession(request, response);

        String header = setCookieOf(response);
        assertTrue(header.startsWith(BASE + "_T7="),
                "删除的名字必须取自本次请求的租户，否则「登出租户 B」会去删租户 A 的 cookie: " + header);
        assertTrue(header.contains("; Max-Age=0"),
                "空值即删除：Max-Age=0 必须原样写出，否则那颗 cookie 删不掉: " + header);
        assertTrue(header.contains("; Expires="), "过期时间要与 Max-Age=0 同向，老浏览器只认 Expires: " + header);
    }

    /**
     * 错误页重入（ERROR 派发）时租户上下文已被原请求的过滤器链清空，而 cookie 恰在那一刻写入：
     * 按上下文取名会把租户 B 的会话 id 写进平台租户的 {@code NEXUSIAM_SESSION_T0}。
     * 请求属性在派发之间原样保留，因此名字必须从它取。
     */
    @Test
    @DisplayName("上下文被清空后（错误页重入）仍然写当前租户那颗：名字取自请求属性，不取自 ThreadLocal")
    void theCookieNameSurvivesTheContextBeingCleared() {
        MockHttpServletRequest request = new MockHttpServletRequest("GET", "/connect/logout");
        request.setAttribute(TenantContext.ATTR_TENANT_ID, 7L);
        request.setCookies(new Cookie(BASE + "_T7", "sid-7"));

        // 模拟错误页重入：原请求的过滤器链已退完，租户上下文被清空
        TenantContext.clear();

        MockHttpServletResponse response = new MockHttpServletResponse();
        resolver.setSessionId(request, response, "sid-7");

        String header = setCookieOf(response);
        assertTrue(header.startsWith(BASE + "_T7=sid-7"),
                "上下文被清空后落到平台租户 0，于是租户 B 的会话 id 被写进 _T0，"
                                        + "浏览器同时持有 _T2 与 _T0 两个 cookie、值却是同一枚会话 id: " + header);
        assertEquals(List.of("sid-7"), resolver.resolveSessionIds(request),
                "读侧同样按请求属性取名，读写必须同名");
    }

    // ============================== 夹具 ==============================

    private MockHttpServletResponse write(String value) {
        MockHttpServletRequest request = new MockHttpServletRequest("GET", "/oauth2/authorize");
        MockHttpServletResponse response = new MockHttpServletResponse();
        resolver.setSessionId(request, response, value);
        return response;
    }

    /** DefaultCookieSerializer 是用 StringBuilder 自己拼 Set-Cookie 头的，不走 response.addCookie。 */
    private static String setCookieOf(MockHttpServletResponse response) {
        String header = response.getHeader("Set-Cookie");
        return header == null ? "<没有 Set-Cookie 头>" : header;
    }

    private static void loginTenant(long tenantId, String tenantCode) {
        TenantContext.Ctx ctx = TenantContext.Ctx.builder().tenantId(tenantId).build();
        ctx.setTenantCode(tenantCode);
        TenantContext.set(ctx);
    }
}
