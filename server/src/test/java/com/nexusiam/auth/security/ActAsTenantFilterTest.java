package com.nexusiam.auth.security;

import com.nexusiam.common.api.ErrorCode;
import com.nexusiam.common.tenant.TenantContext;
import com.nexusiam.common.tenant.TenantResolver;
import com.nexusiam.identity.principal.UserPrincipal;
import jakarta.servlet.ServletException;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.ObjectProvider;
import org.springframework.mock.web.MockHttpServletRequest;
import org.springframework.mock.web.MockHttpServletResponse;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.core.context.SecurityContextHolder;

import java.io.IOException;
import java.time.LocalDateTime;
import java.util.Optional;
import java.util.concurrent.atomic.AtomicBoolean;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.ArgumentMatchers.anyLong;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

/**
 * 「以租户身份操作」过滤器（{@code MockHttpServletRequest/Response}，不起 Spring）。
 *
 * <p>断言的七组事实：</p>
 * <ol>
 *   <li><b>只改数据作用域。</b>放行之后 {@code effectiveTenantId()} 是目标租户，而
 *       {@code tenantId()} 仍是管理员自身的租户，后者决定会话 Cookie 名，随之变化会终止自身会话。</li>
 *   <li><b>路径收窄。</b>认证生命周期（登录、改密、MFA、登出）与租户管理自身不接受切换：
 *       前者会把口令与会话写到其他主体名下，后者切换后无法再切回。</li>
 *   <li><b>{@code /me} 是唯一的例外。</b>刷新页面后只有它能回答当前是否在以其他租户身份操作，
 *       不放行则表现为横幅消失、写操作仍然落在 B。</li>
 *   <li><b>非平台管理员 403，而不是静默忽略。</b>静默忽略会使一次越权尝试在日志里不留任何记录，
 *       调用方判定操作已成功。</li>
 *   <li><b>目标租户必须存在且可用。</b>停用/不存在的租户在这里即拒绝，不等到写操作才发现。</li>
 *   <li><b>声明租户必须等于主体租户。</b>非平台管理员的请求若被解析为其他租户
 *       （{@code X-Tenant-Code}、{@code X-Tenant-Id}、{@code /t/{code}}、域名都能做到），
 *       一律 403，不把准入交给会话 Cookie 名这一层隐式防线。</li>
 *   <li><b>切到自身所属的租户等同于未切换。</b>不能留下 acting 状态，否则审计多出字段、
 *       {@code /me} 回传、控制台显示一条「正在以自己操作」的横幅。客户端两个入口已禁选，
 *       但切换状态只是一个请求头，服务端必须自行归一化。</li>
 * </ol>
 */
class ActAsTenantFilterTest {

    private static final Long HOME = 1L;
    private static final Long TARGET = 42L;

    private TenantResolver resolver;
    private ActAsTenantFilter filter;

    /** 一次过滤器调用的可观测结果。{@code chained} 为假表示请求被拒绝。 */
    private record Outcome(boolean chained, Long actingId, long effectiveTenantId,
                           long physicalTenantId, MockHttpServletResponse response) {
    }

    @BeforeEach
    void setUp() {
        resolver = mock(TenantResolver.class);
        // 方向刻意是「先一律解析不出来」，每条测试再打开自己需要的那一个：
        // 漏 stub 的后果是测试失败，而不是隐式按「租户存在且活跃」通过
        when(resolver.resolveById(anyLong())).thenReturn(Optional.empty());
        when(resolver.resolveById(TARGET))
                .thenReturn(Optional.of(new TenantResolver.TenantInfo(TARGET, "acme", "Acme", "ACTIVE", false)));

        @SuppressWarnings("unchecked")
        ObjectProvider<TenantResolver> provider = mock(ObjectProvider.class);
        when(provider.getIfAvailable()).thenReturn(resolver);
        filter = new ActAsTenantFilter(provider);

        TenantContext.set(TenantContext.Ctx.builder()
                .tenantId(HOME)
                .tenantCode("default")
                .userId(9L)
                .username("root")
                .platformAdmin(true)
                .build());
        authenticate(true);
    }

    @AfterEach
    void tearDown() {
        TenantContext.clear();
        SecurityContextHolder.clearContext();
    }

    @Test
    @DisplayName("业务接口：生效租户切到目标，物理租户与租户编码不动")
    void businessPathSwitchesDataScopeOnly() throws Exception {
        Outcome outcome = run("GET", "/api/v1/users", String.valueOf(TARGET));

        assertTrue(outcome.chained());
        assertEquals(TARGET, outcome.actingId());
        assertEquals(TARGET.longValue(), outcome.effectiveTenantId(),
                "业务读写必须落到目标租户；留在 HOME 就是「界面显示 B、改动落在 A」");
        assertEquals(HOME.longValue(), outcome.physicalTenantId(),
                "物理租户决定读哪一颗会话 Cookie（{前缀}_T{id}），跟着切换变就是平台管理员被自己踢下线");
    }

    @Test
    @DisplayName("/auth/me 接受切换头：刷新后横幅要靠它重建")
    void meIsTheOnlyAuthPathAccepted() throws Exception {
        Outcome outcome = run("GET", "/api/v1/auth/me", String.valueOf(TARGET));

        assertTrue(outcome.chained());
        assertEquals(TARGET, outcome.actingId(),
                "不让 /me 过，刷新一下横幅就消失，而写操作仍然落在目标租户——这是最危险的失败模式");
    }

    @Test
    @DisplayName("认证生命周期忽略切换头：登录、改密、MFA、登出永远作用在主体自己的租户")
    void authLifecycleIgnoresTheHeader() throws Exception {
        for (String uri : new String[]{
                "/api/v1/auth/login",
                "/api/v1/auth/logout",
                "/api/v1/auth/password",
                "/api/v1/auth/mfa/verify"}) {
            Outcome outcome = run("POST", uri, String.valueOf(TARGET));

            assertTrue(outcome.chained(), () -> uri + " 不该被拒绝，它只是不参与切换");
            assertNull(outcome.actingId(),
                    () -> uri + " 必须按主体自己的租户跑：跟随切换会把口令与会话写到别人名下");
            assertEquals(HOME.longValue(), outcome.effectiveTenantId());
        }
        verify(resolver, never()).resolveById(TARGET);
    }

    @Test
    @DisplayName("租户管理忽略切换头：否则切过去之后就再也看不到租户列表，也就切不回来")
    void tenantAdminPathsIgnoreTheHeader() throws Exception {
        for (String uri : new String[]{"/api/v1/tenants", "/api/v1/tenants/42/act-as", "/api/v1/tenants/42/status"}) {
            Outcome outcome = run("POST", uri, String.valueOf(TARGET));

            assertTrue(outcome.chained());
            assertNull(outcome.actingId(), () -> uri + " 一旦跟随切换，控制台就失去了切回来的入口");
        }
        verify(resolver, never()).resolveById(TARGET);
    }

    @Test
    @DisplayName("协议端点与开放 API 不在本次切换范围内")
    void protocolEndpointsAreNotScoped() throws Exception {
        for (String uri : new String[]{"/oauth2/authorize", "/userinfo", "/open/v1/users", "/saml2/sso"}) {
            Outcome outcome = run("GET", uri, String.valueOf(TARGET));

            assertTrue(outcome.chained());
            assertNull(outcome.actingId(),
                    () -> uri + " 的租户由 client_id / 应用归属决定，与浏览器里某个管理员的切换状态无关");
        }
        verify(resolver, never()).resolveById(TARGET);
    }

    @Test
    @DisplayName("非平台管理员带切换头：403，不静默忽略")
    void nonPlatformAdminIsForbiddenNotSilentlyIgnored() throws Exception {
        authenticate(false);

        Outcome outcome = run("GET", "/api/v1/users", String.valueOf(TARGET));

        assertFalse(outcome.chained());
        assertEquals(403, outcome.response().getStatus());
        assertTrue(outcome.response().getContentAsString()
                        .contains(String.valueOf(ErrorCode.TENANT_FORBIDDEN.getCode())),
                "前端依据该错误码提示 403 原因；返回 200 并忽略该头会使调用方误判为成功");
        assertNull(TenantContext.actingTenantId(), "被拒绝的请求不能留下任何切换状态");
        verify(resolver, never()).resolveById(TARGET);
    }

    @Test
    @DisplayName("匿名请求带切换头：同样 403")
    void anonymousRequestIsForbidden() throws Exception {
        SecurityContextHolder.clearContext();

        Outcome outcome = run("GET", "/api/v1/users", String.valueOf(TARGET));

        assertFalse(outcome.chained());
        assertEquals(403, outcome.response().getStatus());
    }

    @Test
    @DisplayName("目标租户不存在：404，而不是落回自己的租户")
    void unknownTenantIsRejected() throws Exception {
        Outcome outcome = run("GET", "/api/v1/users", "999");

        assertFalse(outcome.chained());
        assertEquals(404, outcome.response().getStatus(),
                "降级为使用调用方自身租户是一种静默错误：管理员判定切换已生效，而每条写操作都落在自己租户");
        assertTrue(outcome.response().getContentAsString()
                .contains(String.valueOf(ErrorCode.TENANT_NOT_FOUND.getCode())));
    }

    @Test
    @DisplayName("目标租户被停用：403，并把是哪个租户说出来")
    void suspendedTenantIsRejected() throws Exception {
        when(resolver.resolveById(TARGET))
                .thenReturn(Optional.of(new TenantResolver.TenantInfo(TARGET, "acme", "Acme", "SUSPENDED", false)));

        Outcome outcome = run("GET", "/api/v1/users", String.valueOf(TARGET));

        assertFalse(outcome.chained());
        assertEquals(403, outcome.response().getStatus());
        assertTrue(outcome.response().getContentAsString().contains("acme"),
                "要说清拒的是谁，否则分不清是编码拼错了还是租户真被停用了");
    }

    @Test
    @DisplayName("目标租户已到期：403 + TENANT_EXPIRED，即使它的状态已经被自动置为 SUSPENDED")
    void expiredTenantReportsItsOwnCodeEvenWhenAutoSuspended() throws Exception {
        when(resolver.resolveById(TARGET)).thenReturn(Optional.of(new TenantResolver.TenantInfo(
                TARGET, "acme", "Acme", "SUSPENDED", false, LocalDateTime.of(2026, 1, 1, 8, 30))));

        Outcome outcome = run("GET", "/api/v1/users", String.valueOf(TARGET));

        assertFalse(outcome.chained());
        assertEquals(403, outcome.response().getStatus());
        String body = outcome.response().getContentAsString();
        assertTrue(body.contains(String.valueOf(ErrorCode.TENANT_EXPIRED.getCode())),
                "到期会被定时任务自动置成 SUSPENDED，两个条件同时成立；先判状态的话，"
                        + "「把日期往后改就能进去」会退化成「寻求解除封禁」");
        assertTrue(body.contains("2026-01-01 08:30"),
                "要说清是哪一刻到的期，否则管理员得回列表里一列一列对");
    }

    @Test
    @DisplayName("非数字标识：400，不让它走到解析器")
    void malformedTenantIdIsBadRequest() throws Exception {
        Outcome outcome = run("GET", "/api/v1/users", "acme");

        assertFalse(outcome.chained());
        assertEquals(400, outcome.response().getStatus());
        verify(resolver, never()).resolveById(anyLong());
    }

    @Test
    @DisplayName("没带这个头：一个字段都不碰，连解析器都不必问")
    void absentHeaderIsANoOp() throws Exception {
        Outcome outcome = run("GET", "/api/v1/users", null);

        assertTrue(outcome.chained());
        assertNull(outcome.actingId());
        assertEquals(HOME.longValue(), outcome.effectiveTenantId());
        verify(resolver, never()).resolveById(anyLong());
    }

    @Test
    @DisplayName("非平台管理员：请求被解析成别人的租户 → 403（伪造 X-Tenant-Code 的直接后果）")
    void foreignTenantIsRejectedForNonPlatformAdmin() throws Exception {
        authenticate(false);
        declareTenant(TARGET);

        Outcome outcome = run("GET", "/api/v1/users", null);

        assertFalse(outcome.chained(),
                "解析出的租户与主体不一致时必须中断：服务层的每条过滤均以该值为准");
        assertEquals(403, outcome.response().getStatus());
        assertTrue(outcome.response().getContentAsString()
                        .contains(String.valueOf(ErrorCode.TENANT_FORBIDDEN.getCode())),
                "要回 TENANT_FORBIDDEN，前端才不会把它当会话过期踢到登录页");
        assertNull(TenantContext.actingTenantId(), "拒绝之后不能留下任何切换状态");
    }

    @Test
    @DisplayName("非平台管理员：声明租户与自身租户一致 → 放行（正常流量全都是这个形状）")
    void sameTenantPassesForNonPlatformAdmin() throws Exception {
        authenticate(false);

        Outcome outcome = run("GET", "/api/v1/users", null);

        assertTrue(outcome.chained());
        assertNull(outcome.actingId());
        assertEquals(HOME.longValue(), outcome.effectiveTenantId());
    }

    @Test
    @DisplayName("认证生命周期不受等值断言约束：同一浏览器登另一个租户是正常操作")
    void authLifecycleIsExemptFromTenantEquality() throws Exception {
        authenticate(false);
        declareTenant(TARGET);

        Outcome outcome = run("POST", "/api/v1/auth/login", null);

        assertTrue(outcome.chained(),
                "把登录挡成 403，等于禁止了「换一个租户登录」这个最基本的场景");
    }

    @Test
    @DisplayName("平台管理员不做等值断言：他们本来就跨租户，切换走 X-Act-As-Tenant")
    void platformAdminIsExemptFromTenantEquality() throws Exception {
        declareTenant(TARGET);

        Outcome outcome = run("GET", "/api/v1/users", null);

        assertTrue(outcome.chained());
        assertEquals(TARGET.longValue(), outcome.effectiveTenantId(),
                "没带切换头时生效租户就是解析出的租户");
    }

    @Test
    @DisplayName("切到自己所属的租户：按未切换处理，不产生 acting 状态")
    void actingAsOwnTenantIsNormalizedToNoSwitch() throws Exception {
        when(resolver.resolveById(HOME))
                .thenReturn(Optional.of(new TenantResolver.TenantInfo(
                        HOME, "default", "默认租户", "ACTIVE", false)));

        Outcome outcome = run("GET", "/api/v1/users", String.valueOf(HOME));

        assertTrue(outcome.chained());
        assertNull(outcome.actingId(),
                "留下一个「目标 == 自己」的切换态，审计会多出 acting 字段、/me 会回传、"
                        + "控制台会顶起一条「正在以自己操作」的横幅");
        assertEquals(HOME.longValue(), outcome.effectiveTenantId());
        assertEquals(HOME.longValue(), outcome.physicalTenantId());
    }

    @Test
    @DisplayName("路径写法不影响判定：矩阵参数与百分号编码绕不过等值断言")
    void equivalentPathSpellingsAreStillGuarded() throws Exception {
        authenticate(false);
        declareTenant(TARGET);

        for (String uri : new String[]{
                "/api/v1;x/users",
                "/api/v1/users;jsessionid=abc",
                "/%61pi/v1/users"}) {
            Outcome outcome = run("GET", uri, null);

            assertFalse(outcome.chained(),
                    () -> uri + " 会被 Spring 映射到 /api/v1/users，前缀判断认不出它，整道等值断言就失效了");
            assertEquals(403, outcome.response().getStatus());
        }
    }

    @Test
    @DisplayName("部署在 context-path 下时判定不变：前缀比较不能含 context-path")
    void contextPathIsStripped() throws Exception {
        authenticate(false);
        declareTenant(TARGET);

        // 模拟 getServletPath() 拿不到值时的回落分支：requestURI 含 context-path
        MockHttpServletRequest request = new MockHttpServletRequest("GET", "/iam/api/v1/users");
        request.setContextPath("/iam");
        request.setServletPath("");
        MockHttpServletResponse response = new MockHttpServletResponse();
        AtomicBoolean chained = new AtomicBoolean();

        filter.doFilter(request, response, (req, res) -> chained.set(true));

        assertFalse(chained.get(),
                "含 context-path 比较的话，所有 /api/v1/** 都会判不出来，而失效方向是「不拦」");
        assertEquals(403, response.getStatus());
    }

    @Test
    @DisplayName("前缀相邻不误伤：authz 不是 auth，仍受等值断言约束")
    void authzIsNotExemptedByAuthPrefix() throws Exception {
        authenticate(false);
        declareTenant(TARGET);

        Outcome outcome = run("GET", "/api/v1/authz/roles", null);

        assertFalse(outcome.chained(),
                "AUTH_PREFIX 带尾斜杠，/api/v1/authz 不该被当成认证生命周期而豁免");
        assertEquals(403, outcome.response().getStatus());
    }

    private Outcome run(String method, String uri, String header) throws ServletException, IOException {
        MockHttpServletRequest request = new MockHttpServletRequest(method, uri);
        if (header != null) {
            request.addHeader(ActAsTenantFilter.HEADER_ACT_AS_TENANT, header);
        }
        MockHttpServletResponse response = new MockHttpServletResponse();
        AtomicBoolean chained = new AtomicBoolean();
        Long[] acting = new Long[1];
        long[] effective = new long[1];
        long[] physical = new long[1];
        filter.doFilter(request, response, (req, res) -> {
            chained.set(true);
            // 必须在链内读：过滤器在 finally 里把上下文交还给外层，出了链就看不到当时的值
            acting[0] = TenantContext.actingTenantId();
            effective[0] = TenantContext.effectiveTenantId();
            physical[0] = TenantContext.tenantId();
        });
        return new Outcome(chained.get(), acting[0], effective[0], physical[0], response);
    }

    /**
     * 模拟 {@code TenantResolveFilter} 把请求解析成某个租户。
     *
     * <p>真实来源有四档：{@code X-Tenant-Code}、{@code X-Tenant-Id}、{@code /t/{code}} 前缀、
     * 以及域名/子域回落——它们都是客户端可控的，所以等值断言只看结果、不看来源。</p>
     */
    private void declareTenant(long tenantId) {
        TenantContext.set(TenantContext.Ctx.builder()
                .tenantId(tenantId)
                .tenantCode("acme")
                .userId(9L)
                .username("root")
                .build());
    }

    private void authenticate(boolean platformAdmin) {
        UserPrincipal principal = UserPrincipal.builder()
                .id(9L)
                .tenantId(HOME)
                .tenantCode("default")
                .username("root")
                .status("ACTIVE")
                .platformAdmin(platformAdmin)
                .build();
        SecurityContextHolder.getContext().setAuthentication(
                UsernamePasswordAuthenticationToken.authenticated(principal, null, principal.getAuthorities()));
    }
}
