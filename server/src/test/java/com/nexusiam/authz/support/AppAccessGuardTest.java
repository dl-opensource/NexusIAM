package com.nexusiam.authz.support;

import com.nexusiam.authz.service.AppGrantService;
import com.nexusiam.authz.spi.AuthzDecision;
import com.nexusiam.authz.spi.AuthzRequest;
import com.nexusiam.authz.spi.PolicyDecisionPoint;
import com.nexusiam.common.api.ErrorCode;
import com.nexusiam.identity.principal.UserPrincipal;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.mockito.ArgumentCaptor;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyLong;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.times;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.verifyNoInteractions;
import static org.mockito.Mockito.when;

/**
 * 应用授权模式（{@code nxi_app.authorization_mode}）判定的单元测试。
 *
 * <p>本类保证各协议入口的判定一致。它的每条分支都会被 SAML / OIDC / CAS / Forward Auth 复用，
 * 因此一处判错就是<b>四条入口同时放错了人</b>。测试重点在三处：没关联应用时放行、
 * 空值按 DDL 默认走 EXPLICIT（而非当 ALL）、认不出的模式一律拒绝（而非静默放行）。</p>
 */
class AppAccessGuardTest {

    private static final Long TENANT = 9L;
    private static final Long APP_ID = 31L;
    private static final String APP_CODE = "crm";
    private static final Long USER_ID = 42L;

    private AppGrantService appGrantService;
    private PolicyDecisionPoint policyDecisionPoint;
    private AppAccessGuard guard;
    private UserPrincipal user;

    @BeforeEach
    void setUp() {
        appGrantService = mock(AppGrantService.class);
        policyDecisionPoint = mock(PolicyDecisionPoint.class);
        guard = new AppAccessGuard(appGrantService, policyDecisionPoint);
        user = UserPrincipal.builder()
                .id(USER_ID)
                .tenantId(TENANT)
                .username("zhangsan")
                .principalType(UserPrincipal.TYPE_USER)
                .status("ACTIVE")
                .build();
    }

    // ============================== 前置分支 ==============================

    @Test
    @DisplayName("appId 为空：放行，且一次授权查询都不做")
    void anUnlinkedAppIsAllowed() {
        AppAccessGuard.Verdict verdict = guard.check(TENANT, null, null, "EXPLICIT", user, "10.0.0.1", "SSO");

        assertTrue(verdict.allowed(),
                "appId 为空表示这条协议链路没有关联应用：没有可授权的对象，拒绝只会让未关联应用的"
                        + "合法链路整体不可用（老部署只登记了 SP / CAS 服务、没建应用）");
        assertNull(verdict.errorCode());
        verifyNoInteractions(appGrantService, policyDecisionPoint);
    }

    @Test
    @DisplayName("主体为空：拒绝而不是放行——「没认证」不等于「不需要授权」")
    void aMissingPrincipalIsDenied() {
        AppAccessGuard.Verdict verdict = guard.check(TENANT, APP_ID, APP_CODE, "ALL", null, null, "SSO");

        assertFalse(verdict.allowed());
        assertEquals(ErrorCode.UNAUTHENTICATED, verdict.errorCode());
        verifyNoInteractions(appGrantService, policyDecisionPoint);
    }

    // ============================== ALL ==============================

    @Test
    @DisplayName("ALL：直接放行，不查授权行也不问 PDP")
    void allModeAllowsWithoutAnyLookup() {
        AppAccessGuard.Verdict verdict = guard.check(TENANT, APP_ID, APP_CODE, "ALL", user, null, "CAS");

        assertTrue(verdict.allowed());
        verifyNoInteractions(appGrantService, policyDecisionPoint);
    }

    // ============================== EXPLICIT ==============================

    @Test
    @DisplayName("EXPLICIT + 有授权行：放行")
    void explicitWithAGrantIsAllowed() {
        when(appGrantService.isGranted(TENANT, UserPrincipal.TYPE_USER, USER_ID, APP_ID)).thenReturn(true);

        AppAccessGuard.Verdict verdict = guard.check(TENANT, APP_ID, APP_CODE, "EXPLICIT", user, null, "SSO");

        assertTrue(verdict.allowed());
        verifyNoInteractions(policyDecisionPoint);
    }

    @Test
    @DisplayName("EXPLICIT + 无授权行：拒绝，文案指向「应用授权」这个可操作的地方")
    void explicitWithoutAGrantIsDenied() {
        when(appGrantService.isGranted(any(), anyString(), anyLong(), anyLong())).thenReturn(false);

        AppAccessGuard.Verdict verdict = guard.check(TENANT, APP_ID, APP_CODE, "EXPLICIT", user, null, "OIDC");

        assertFalse(verdict.allowed());
        assertEquals(ErrorCode.FORBIDDEN, verdict.errorCode());
        assertTrue(verdict.message().contains("EXPLICIT") && verdict.message().contains(APP_CODE),
                "拒绝文案必须点明模式与实际应用：只说「无权访问」会让管理员去翻权限码表，"
                        + "而真正要动的是「应用授权」里那一行；实际文案: " + verdict.message());
    }

    @Test
    @DisplayName("授权模式为空：按 DDL 默认走 EXPLICIT，不能当成 ALL 放过")
    void aNullModeFallsBackToExplicit() {
        when(appGrantService.isGranted(any(), anyString(), anyLong(), anyLong())).thenReturn(false);

        assertFalse(guard.check(TENANT, APP_ID, APP_CODE, null, user, null, "SSO").allowed(),
                "空值当成 EXPLICIT 是唯一与 DDL 默认值一致的解释；当成 ALL 会让「配置没写」变成最宽松的档位");
        assertFalse(guard.check(TENANT, APP_ID, APP_CODE, "   ", user, null, "SSO").allowed());
        verify(appGrantService, times(2)).isGranted(TENANT, UserPrincipal.TYPE_USER, USER_ID, APP_ID);
    }

    @Test
    @DisplayName("平台管理员在 EXPLICIT 下不豁免：授权模式描述的是「谁能进来」，不是「谁能操作」")
    void aPlatformAdminIsNotExemptFromExplicit() {
        UserPrincipal admin = UserPrincipal.builder()
                .id(USER_ID)
                .tenantId(TENANT)
                .username("admin")
                .principalType(UserPrincipal.TYPE_USER)
                .platformAdmin(true)
                .status("ACTIVE")
                .build();
        when(appGrantService.isGranted(any(), anyString(), anyLong(), anyLong())).thenReturn(false);

        assertFalse(guard.check(TENANT, APP_ID, APP_CODE, "EXPLICIT", admin, null, "SSO").allowed(),
                "给平台管理员开洞等于「被提成平台管理员 = 自动获得全部下游应用」，"
                        + "而这一步在审计里与 SSO 毫无关联，事后无法解释");
    }

    @Test
    @DisplayName("主体类型为空时按 USER 上报，与 UserPrincipal 的缺省类型一致")
    void aBlankSubjectTypeIsReportedAsUser() {
        UserPrincipal anonymousType = UserPrincipal.builder()
                .id(USER_ID)
                .tenantId(TENANT)
                .username("zhangsan")
                .status("ACTIVE")
                .build();
        when(appGrantService.isGranted(any(), anyString(), anyLong(), anyLong())).thenReturn(true);

        assertTrue(guard.check(TENANT, APP_ID, APP_CODE, "EXPLICIT", anonymousType, null, "SSO").allowed());

        verify(appGrantService).isGranted(TENANT, UserPrincipal.TYPE_USER, USER_ID, APP_ID);
    }

    // ============================== POLICY ==============================

    @Test
    @DisplayName("POLICY + PDP 放行：放行，且请求里的资源 / 动作 / PEP 来源对齐内置策略")
    void policyAllowIsForwarded() {
        when(policyDecisionPoint.evaluate(any())).thenReturn(AuthzDecision.allow("命中 app:admin"));

        assertTrue(guard.check(TENANT, APP_ID, APP_CODE, "POLICY", user, "10.0.0.1",
                AppAccessGuard.PEP_FORWARD_AUTH).allowed());

        ArgumentCaptor<AuthzRequest> captor = ArgumentCaptor.forClass(AuthzRequest.class);
        verify(policyDecisionPoint).evaluate(captor.capture());
        AuthzRequest request = captor.getValue();
        assertEquals("app:" + APP_CODE, request.getResource(),
                "资源名必须是 app:<code>：内置策略 BUILTIN_RBAC_ADMIN_APP_ACCESS 就是按这个形状写的");
        assertEquals("login", request.getAction());
        assertEquals(AppAccessGuard.PEP_FORWARD_AUTH, request.getPepSource(),
                "PEP 来源要如实写：同一个授权模式在五条路上的拒绝会在审计里并排出现，"
                        + "少了这一列就分不清是哪条入口拒的");
        assertEquals(TENANT, request.getTenantId());
        assertEquals(String.valueOf(USER_ID), request.getSubjectId());
        verifyNoInteractions(appGrantService);
    }

    @Test
    @DisplayName("拒绝POLICY + PDP ：拒绝，文案带上 PDP 给的原因")
    void policyDenyIsReported() {
        when(policyDecisionPoint.evaluate(any())).thenReturn(AuthzDecision.deny("该角色不在允许列表内"));

        AppAccessGuard.Verdict verdict = guard.check(TENANT, APP_ID, APP_CODE, "POLICY", user, null, "OIDC");

        assertFalse(verdict.allowed());
        assertEquals(ErrorCode.POLICY_DENIED, verdict.errorCode());
        assertTrue(verdict.message().contains("该角色不在允许列表内"),
                "PDP 的 reason 是最有用的排障线索，丢弃它会使运维必须重放一次决策");
    }

    @Test
    @DisplayName("POLICY + PDP 没有返回判定：按拒绝处理，空结论不能当成放行")
    void aMissingDecisionIsADenial() {
        when(policyDecisionPoint.evaluate(any())).thenReturn(null);

        AppAccessGuard.Verdict verdict = guard.check(TENANT, APP_ID, APP_CODE, "POLICY", user, null, "OIDC");

        assertFalse(verdict.allowed());
        assertEquals(ErrorCode.POLICY_DENIED, verdict.errorCode());
    }

    @Test
    @DisplayName("POLICY + STEP_UP：按拒绝处理——协议端点上没有补认证的位置")
    void stepUpIsTreatedAsDenial() {
        when(policyDecisionPoint.evaluate(any()))
                .thenReturn(AuthzDecision.stepUp("风险分偏高", java.util.List.of("TOTP")));

        AppAccessGuard.Verdict verdict = guard.check(TENANT, APP_ID, APP_CODE, "POLICY", user, null, "OIDC");

        assertFalse(verdict.allowed(),
                "STEP_UP 的意思是「补一次认证后可以进」，但 SAML / OIDC / CAS / 网关都没有在协议中间"
                        + "插一次认证的位置；假装放行比如实拒绝更危险");
        assertEquals(ErrorCode.POLICY_DENIED, verdict.errorCode());
    }

    // ============================== 模式归一化 ==============================

    @Test
    @DisplayName("模式大小写与空白不影响判定")
    void theModeIsNormalized() {
        AppAccessGuard.Verdict verdict = guard.check(TENANT, APP_ID, APP_CODE, " all ", user, null, "CAS");

        assertTrue(verdict.allowed());
        verifyNoInteractions(appGrantService, policyDecisionPoint);
    }

    @Test
    @DisplayName("认不出来的模式：拒绝，不静默放行")
    void anUnknownModeIsDenied() {
        AppAccessGuard.Verdict verdict = guard.check(TENANT, APP_ID, APP_CODE, "RBAC", user, null, "SSO");

        assertFalse(verdict.allowed(),
                "写错一个值反而变得更宽松，是配置错误里最难被发现的一类；"
                        + "保存期校验拦下的只是新写入，历史数据与直接改库都绕过它");
        assertEquals(ErrorCode.OPERATION_NOT_ALLOWED, verdict.errorCode());
        assertTrue(verdict.message().contains("RBAC"), "文案要回显原值，管理员才知道自己填的是什么");
        verifyNoInteractions(appGrantService, policyDecisionPoint);
    }
}
