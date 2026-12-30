package com.nexusiam.authz.support;

import com.nexusiam.authz.service.AppGrantService;
import com.nexusiam.authz.spi.AuthzDecision;
import com.nexusiam.authz.spi.AuthzRequest;
import com.nexusiam.authz.spi.PolicyDecisionPoint;
import com.nexusiam.common.api.ErrorCode;
import com.nexusiam.common.api.TraceContext;
import com.nexusiam.identity.principal.UserPrincipal;
import lombok.RequiredArgsConstructor;
import org.springframework.stereotype.Component;

import java.util.Locale;

/**
 * 应用授权模式（{@code nxi_app.authorization_mode}）的唯一判定实现。
 *
 * <p>六个协议入口共用本判定：SAML SP-Initiated、SAML IdP-Initiated、OIDC 授权码、CAS、
 * Forward Auth、JWT 直发（另有只判定不签发的应用门户），避免同一授权模式在各入口下含义不同。</p>
 *
 * <p><b>返回判定而不抛异常</b>：各入口的错误载体由协议规范决定 —— SAML 回
 * {@code Status=Requester} 失败 Response、OIDC 抛
 * {@code OAuth2AuthorizationCodeRequestAuthenticationException}（令牌参数必须为 null）、
 * CAS 渲染 HTML 错误页（校验端点恒 200）、Forward Auth 翻译成 403。
 * 这里统一成「结论 + 固定文案」，由各入口自行翻译。</p>
 *
 * <p><b>三种模式都必须有真语义</b>：空值按 DDL 默认 {@code EXPLICIT}，认不出的值一律拒绝而非
 * 静默放行，避免配置写错反而更宽松。</p>
 */
@Component
@RequiredArgsConstructor
public class AppAccessGuard {

    /** PEP 来源：SAML 两条路径。 */
    public static final String PEP_SAML = "SSO";
    /** PEP 来源：OIDC 授权码。 */
    public static final String PEP_OIDC = "OIDC";
    /** PEP 来源：CAS。 */
    public static final String PEP_CAS = "CAS";
    /** PEP 来源：反向代理 Forward Auth。 */
    public static final String PEP_FORWARD_AUTH = "FORWARD_AUTH";
    /** PEP 来源：JWT 直发（{@code POST /api/v1/apps/{{code}}/jwt}）。 */
    public static final String PEP_JWT = "JWT";
    /** PEP 来源：终端用户的应用门户（{@code GET /api/v1/apps/mine}），只判定不签发。 */
    public static final String PEP_PORTAL = "PORTAL";

    /** {@code nxi_app.authorization_mode} 词表，与 {@code AppService.AUTHORIZATION_MODES} 同源。 */
    static final String MODE_EXPLICIT = "EXPLICIT";
    static final String MODE_POLICY = "POLICY";
    static final String MODE_ALL = "ALL";

    /**
     * PDP 里「登录某个应用」的资源与动作，对齐内置策略 BUILTIN_RBAC_ADMIN_APP_ACCESS 的
     * {@code app:*} / {@code login}。
     */
    private static final String APP_RESOURCE_PREFIX = "app:";
    private static final String APP_ACTION_LOGIN = "login";
    private static final String APP_RESOURCE_TYPE = "APP";

    private final AppGrantService appGrantService;
    private final PolicyDecisionPoint policyDecisionPoint;

    /**
     * 判定结论。{@code errorCode} 只在拒绝时非空，供需要映射错误码的入口
     * （SAML 的 SAML 状态码、CAS 的错误码）直接使用。
     */
    public record Verdict(boolean allowed, ErrorCode errorCode, String message) {

        static Verdict allow() {
            return new Verdict(true, null, null);
        }

        static Verdict deny(ErrorCode errorCode, String message) {
            return new Verdict(false, errorCode, message);
        }
    }

    /**
     * 判定该主体是否可登录该应用。
     *
     * @param tenantId          应用所属租户（不是主体租户）；{@link com.nexusiam.common.tenant.TenantContext#PLATFORM_TENANT_ID}
     *                          表示平台级应用，授权行可以落在平台链上
     * @param appId             应用 id；为 {@code null} 表示「这条协议链路没有关联任何应用」，
     *                          此时直接放行：没有应用就没有可授权的对象，拒绝会使
     *                          未关联应用的合法链路整体不可用
     * @param appCode           应用编码，仅用于 PDP 的资源名 {@code app:<code>}
     * @param authorizationMode {@code EXPLICIT} / {@code POLICY} / {@code ALL}，空值按 {@code EXPLICIT}
     * @param principal         当前已认证主体；为 {@code null} 时调用方应自行处理，这里按拒绝处理
     * @param clientIp          客户端 IP，仅传入 PDP；可以为空
     * @param pepSource         哪个入口发起的判定，写进 PDP 请求便于排障
     */
    public Verdict check(Long tenantId, Long appId, String appCode, String authorizationMode,
                         UserPrincipal principal, String clientIp, String pepSource) {
        if (appId == null) {
            return Verdict.allow();
        }
        if (principal == null) {
            return Verdict.deny(ErrorCode.UNAUTHENTICATED, "未认证，无法判定应用访问权限");
        }
        String mode = normalizeMode(authorizationMode);
        return switch (mode) {
            case MODE_ALL -> Verdict.allow();
            case MODE_EXPLICIT -> explicit(tenantId, appId, appCode, principal);
            case MODE_POLICY -> policy(tenantId, appId, appCode, principal, clientIp, pepSource);
            default -> Verdict.deny(ErrorCode.OPERATION_NOT_ALLOWED, "应用 " + label(appCode, appId)
                    + " 的授权模式无法识别: " + authorizationMode + "，可选 EXPLICIT / POLICY / ALL");
        };
    }

    /**
     * EXPLICIT：必须有 {@code nxi_app_grant} 里的一行；授权对象可以是用户、用户组、角色或组织，
     * 四种主体键由 {@link AppGrantService#isGranted} 展开。
     *
     * <p>平台管理员<b>不</b>豁免，与 {@code SecurityUtils.requirePermission} 的免检相反：
     * 授权模式描述「应用允许哪些主体访问」而非「谁有权限执行该操作」。豁免会使任何被提升为平台管理员的主体
     * 自动获得全部下游应用访问权，且审计中无法体现与 SSO 的关系。</p>
     */
    private Verdict explicit(Long tenantId, Long appId, String appCode, UserPrincipal principal) {
        String subjectType = subjectTypeOf(principal);
        if (principal.getId() != null
                && appGrantService.isGranted(tenantId, subjectType, principal.getId(), appId)) {
            return Verdict.allow();
        }
        return Verdict.deny(ErrorCode.FORBIDDEN, "你没有访问应用 " + label(appCode, appId) + " 的权限："
                + "该应用的授权模式为 EXPLICIT，需要在「应用授权」中把用户、用户组、角色或组织授予这个应用");
    }

    /**
     * POLICY：交给 PDP，资源 {@code app:<code>}、动作 {@code login}。
     *
     * <p>引擎在无策略命中时默认 DENY，故这里只认 ALLOW。STEP_UP 之类「需要再认证」的结论
     * 也按拒绝处理：协议端点上没有补认证的位置。</p>
     */
    private Verdict policy(Long tenantId, Long appId, String appCode, UserPrincipal principal,
                           String clientIp, String pepSource) {
        AuthzRequest request = AuthzRequest.builder()
                .tenantId(tenantId)
                .subjectType(subjectTypeOf(principal))
                .subjectId(principal.getId() == null ? null : String.valueOf(principal.getId()))
                .subjectName(principal.getUsername())
                .resource(APP_RESOURCE_PREFIX + appCode)
                .action(APP_ACTION_LOGIN)
                .riskScore(principal.getRiskScore())
                .pepSource(pepSource)
                .traceId(TraceContext.currentTraceId())
                .build();
        request.subjectAttr("status", principal.getStatus());
        request.subjectAttr("roles", principal.safeRoleCodes());
        request.subjectAttr("groups", principal.safeGroupCodes());
        request.subjectAttr("orgIds", principal.safeOrgIds());
        request.resourceAttr("type", APP_RESOURCE_TYPE);
        request.resourceAttr("appId", appId);
        request.env("ip", clientIp);

        AuthzDecision decision = policyDecisionPoint.evaluate(request);
        if (decision != null && decision.isAllowed()) {
            return Verdict.allow();
        }
        String effect = decision == null ? "无判定结果" : String.valueOf(decision.getEffect());
        String reason = decision == null ? null : decision.getReason();
        return Verdict.deny(ErrorCode.POLICY_DENIED, "策略拒绝登录应用 " + label(appCode, appId)
                + "（判定结果 " + effect + "）："
                + (reason == null || reason.isBlank() ? "请确认已为该租户配置一条 ALLOW 策略" : reason));
    }

    /** 空值按 DDL 默认 EXPLICIT；认不出来的值原样返回，交给 {@link #check} 的 default 分支拒绝。 */
    private static String normalizeMode(String raw) {
        return raw == null || raw.isBlank() ? MODE_EXPLICIT : raw.trim().toUpperCase(Locale.ROOT);
    }

    private static String subjectTypeOf(UserPrincipal principal) {
        String type = principal.getPrincipalType();
        return type == null || type.isBlank() ? UserPrincipal.TYPE_USER : type.trim();
    }

    /** 报错里的应用标识：编码比 id 可读，编码缺失时退回 id。 */
    private static String label(String appCode, Long appId) {
        return appCode == null || appCode.isBlank() ? String.valueOf(appId) : appCode;
    }
}
