package com.nexusiam.sso.proxy;

import com.nexusiam.app.entity.AppEntity;
import com.nexusiam.app.service.AppService;
import com.nexusiam.authz.support.AppAccessGuard;
import com.nexusiam.common.api.ErrorCode;
import com.nexusiam.identity.principal.UserPrincipal;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.util.List;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.ArgumentMatchers.isNull;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.verifyNoInteractions;
import static org.mockito.Mockito.when;

/**
 * Forward Auth 判定链上的「应用授权模式」这一步（纯 Mockito）。
 *
 * <p>只判会话、主体状态、路由白名单与角色 / scope 时，管理员在「应用」里把
 * {@code authorization_mode} 调成 EXPLICIT、在「应用授权」里一个人都不授，网关仍然放行：
 * 路由与授权模式之间没有任何代码把它们关联起来。</p>
 *
 * <p>固定三件事：① 路由没关联应用时不判（没有可授权的对象）；② 判了就必须与其它三条
 * 协议入口给出相同结论（同文案、同 reason code 家族）；③ 路由指向的应用已被删除时必须
 * <b>失败关闭</b>，放行会使这条路由退化成「登录即可访问」。</p>
 */
class ForwardAuthEvaluatorAppGrantTest {

    private static final Long TENANT = 7L;
    private static final Long ROUTE_ID = 5L;
    private static final Long APP_ID = 31L;
    private static final String APP_CODE = "crm";
    private static final String ROUTE_NAME = "crm-route";
    private static final String ORIGINAL_URL = "https://crm.example.com/crm/orders";
    private static final String GRANT_DENIED = "你没有访问应用 crm 的权限："
            + "该应用的授权模式为 EXPLICIT，需要在「应用授权」中把用户、用户组、角色或组织授予这个应用";

    private static final AppAccessGuard.Verdict ALLOW = new AppAccessGuard.Verdict(true, null, null);

    private ProxyRouteService proxyRouteService;
    private AppService appService;
    private AppAccessGuard appAccessGuard;
    private ForwardAuthEvaluator evaluator;

    @BeforeEach
    void setUp() {
        proxyRouteService = mock(ProxyRouteService.class);
        appService = mock(AppService.class);
        appAccessGuard = mock(AppAccessGuard.class);
        evaluator = new ForwardAuthEvaluator(proxyRouteService, appService, appAccessGuard);
    }

    @Test
    @DisplayName("路由未关联应用：不判授权模式，也不多查一次应用表")
    void aRouteWithoutAnAppSkipsTheVerdict() {
        stubRoute(null);

        ForwardAuthDecision decision = evaluator.evaluate(request(), principal(), ForwardAuthEvaluator.Mode.STRICT);

        assertTrue(decision.isAllowed());
        verifyNoInteractions(appAccessGuard, appService);
    }

    @Test
    @DisplayName("关联了应用：把应用自己的 tenantId / appId / code / 模式交给 guard，PEP 来源是 FORWARD_AUTH")
    void theAppIdentityIsHandedToTheGuard() {
        stubRoute(APP_ID);
        AppEntity app = app("EXPLICIT");
        when(appService.findById(APP_ID)).thenReturn(app);
        when(appAccessGuard.check(any(), any(), any(), any(), any(), any(), any())).thenReturn(ALLOW);

        ForwardAuthDecision decision = evaluator.evaluate(request(), principal(), ForwardAuthEvaluator.Mode.STRICT);

        assertTrue(decision.isAllowed());
        assertEquals(ForwardAuthDecision.ALLOWED, decision.getReasonCode());
        verify(appAccessGuard).check(eq(TENANT), eq(APP_ID), eq(APP_CODE), eq("EXPLICIT"),
                any(UserPrincipal.class), isNull(), eq(AppAccessGuard.PEP_FORWARD_AUTH));
        assertTrue(decision.getEvaluationPath().stream().anyMatch(line -> line.startsWith("应用授权: app=" + APP_CODE)),
                "判定明细里要能看出「是哪一步拒的 / 这一步判没判」，否则试算功能等于让人读代码: "
                        + decision.getEvaluationPath());
    }

    @Test
    @DisplayName("拒绝guard ：403 + APP_NOT_GRANTED，文案与其它三条协议入口一字不差，且不注入任何身份头")
    void aDeniedAppIsA403() {
        stubRoute(APP_ID);
        when(appService.findById(APP_ID)).thenReturn(app("EXPLICIT"));
        when(appAccessGuard.check(any(), any(), any(), any(), any(), any(), any()))
                .thenReturn(new AppAccessGuard.Verdict(false, ErrorCode.FORBIDDEN, GRANT_DENIED));

        ForwardAuthDecision decision = evaluator.evaluate(request(), principal(), ForwardAuthEvaluator.Mode.STRICT);

        assertFalse(decision.isAllowed());
        assertEquals(403, decision.getHttpStatus());
        assertEquals(ForwardAuthDecision.APP_NOT_GRANTED, decision.getReasonCode());
        assertEquals(GRANT_DENIED, decision.getReasonMessage(),
                "文案必须直接取自 guard：同一个 authorization_mode 在四条入口上给出四种说法，"
                        + "运维就只能靠猜才知道是同一件事");
        assertTrue(decision.getHeaders().isEmpty(),
                "被拒时绝不能留下半个身份头——这些头发给上游就是可信断言");
    }

    @Test
    @DisplayName("路由指向一个已不存在的应用：失败关闭，而不是退化成「登录即可访问」")
    void aRoutePointingAtAMissingAppFailsClosed() {
        stubRoute(APP_ID);
        when(appService.findById(APP_ID)).thenReturn(null);

        ForwardAuthDecision decision = evaluator.evaluate(request(), principal(), ForwardAuthEvaluator.Mode.STRICT);

        assertFalse(decision.isAllowed(),
                "没有应用行就没有授权模式可读；此时放行等于「删掉应用 = 这条路由对所有人开放」，"
                        + "而管理员删应用时不会想到网关流量还挂在上面");
        assertEquals(403, decision.getHttpStatus());
        assertEquals(ForwardAuthDecision.APP_NOT_GRANTED, decision.getReasonCode());
        assertTrue(decision.getReasonMessage().contains(String.valueOf(APP_ID)),
                "文案要指明是哪个 appId 不存在，否则管理员只能自行查阅路由配置: " + decision.getReasonMessage());
        verifyNoInteractions(appAccessGuard);
    }

    @Test
    @DisplayName("路由指向别的租户的应用：直接拒绝，不拿别家的授权模式判本租户的流量")
    void aRoutePointingAtAnotherTenantsAppIsRejected() {
        stubRoute(APP_ID);
        AppEntity foreign = app("ALL");
        foreign.setTenantId(TENANT + 1);
        when(appService.findById(APP_ID)).thenReturn(foreign);

        ForwardAuthDecision decision = evaluator.evaluate(request(), principal(), ForwardAuthEvaluator.Mode.STRICT);

        assertFalse(decision.isAllowed(),
                "ALL 模式会把「路由租户与应用租户不一致」这种配置错误变成最宽松的结论；"
                        + "而保存路由时 validateAppId 靠 requireSameTenant，平台管理员恰好是它唯一的豁免");
        assertEquals(403, decision.getHttpStatus());
        assertEquals(ForwardAuthDecision.APP_NOT_GRANTED, decision.getReasonCode());
        verifyNoInteractions(appAccessGuard);
    }

    @Test
    @DisplayName("授权模式那一步在角色校验之前：应用没授权时给出的是 APP_NOT_GRANTED 而不是 ROLE_REQUIRED")
    void theAppVerdictRunsBeforeTheRoleWhitelist() {
        ProxyRouteEntity route = stubRoute(APP_ID);
        route.setRequiredRoles("platform-admin");
        when(appService.findById(APP_ID)).thenReturn(app("EXPLICIT"));
        when(appAccessGuard.check(any(), any(), any(), any(), any(), any(), any()))
                .thenReturn(new AppAccessGuard.Verdict(false, ErrorCode.FORBIDDEN, GRANT_DENIED));

        ForwardAuthDecision decision = evaluator.evaluate(request(), principal(), ForwardAuthEvaluator.Mode.STRICT);

        assertEquals(ForwardAuthDecision.APP_NOT_GRANTED, decision.getReasonCode(),
                "两者都不通过时先报哪一个决定了运维首先修改的位置：改路由白名单对 EXPLICIT 拒绝无效");
    }

    @Test
    @DisplayName("guard 放行后角色白名单照常生效：新加的那一步不能把后面的判定短路掉")
    void theRoleWhitelistStillAppliesAfterTheVerdict() {
        ProxyRouteEntity route = stubRoute(APP_ID);
        route.setRequiredRoles("platform-admin");
        when(appService.findById(APP_ID)).thenReturn(app("ALL"));
        when(appAccessGuard.check(any(), any(), any(), any(), any(), any(), any())).thenReturn(ALLOW);

        ForwardAuthDecision decision = evaluator.evaluate(request(), principal(), ForwardAuthEvaluator.Mode.STRICT);

        assertFalse(decision.isAllowed());
        assertEquals(ForwardAuthDecision.ROLE_REQUIRED, decision.getReasonCode());
    }

    @Test
    @DisplayName("无会话时仍是 401：新加的那一步不改变「先认人、再判应用」的顺序")
    void noSessionIsStill401() {
        ForwardAuthDecision decision = evaluator.evaluate(request(), null, ForwardAuthEvaluator.Mode.STRICT);

        assertEquals(401, decision.getHttpStatus());
        assertEquals(ForwardAuthDecision.NO_SESSION, decision.getReasonCode());
        verifyNoInteractions(appAccessGuard, appService, proxyRouteService);
    }

    // ============================== 夹具 ==============================

    private ProxyRouteEntity stubRoute(Long appId) {
        ProxyRouteEntity route = new ProxyRouteEntity();
        route.setId(ROUTE_ID);
        route.setTenantId(TENANT);
        route.setName(ROUTE_NAME);
        route.setAppId(appId);
        route.setMatchHost("crm.example.com");
        route.setMatchPathPrefix("/crm");
        route.setStatus("ACTIVE");
        route.setPassUserHeaders(1);
        when(proxyRouteService.findMatches(any(), any(), any())).thenReturn(List.of(route));
        when(proxyRouteService.bestMatch(any(), any())).thenReturn(route);
        return route;
    }

    private static AppEntity app(String authorizationMode) {
        AppEntity app = new AppEntity();
        app.setId(APP_ID);
        app.setTenantId(TENANT);
        app.setCode(APP_CODE);
        app.setAuthorizationMode(authorizationMode);
        return app;
    }

    private static ForwardAuthRequestInfo request() {
        return ForwardAuthRequestInfo.builder()
                .method("GET")
                .matchHost("crm.example.com")
                .hostHeader("crm.example.com")
                .path("/crm/orders")
                .originalUrl(ORIGINAL_URL)
                .scheme("https")
                .build();
    }

    private static UserPrincipal principal() {
        return UserPrincipal.builder()
                .id(42L)
                .tenantId(TENANT)
                .username("zhangsan")
                .status("ACTIVE")
                .platformAdmin(false)
                .roleCodes(List.of())
                .build();
    }
}
