package com.nexusiam.auth.oidc;

import com.nexusiam.authz.support.AppAccessGuard;
import com.nexusiam.common.security.SecurityUtils;
import com.nexusiam.common.tenant.AppTenantDirectory;
import com.nexusiam.common.tenant.TenantFederationDirectory;
import com.nexusiam.identity.principal.UserPrincipal;
import lombok.extern.slf4j.Slf4j;
import org.springframework.beans.factory.ObjectProvider;
import org.springframework.security.authentication.AuthenticationProvider;
import org.springframework.security.core.Authentication;
import org.springframework.security.core.AuthenticationException;
import org.springframework.security.oauth2.core.OAuth2Error;
import org.springframework.security.oauth2.server.authorization.authentication.OAuth2AuthorizationCodeRequestAuthenticationException;
import org.springframework.security.oauth2.server.authorization.authentication.OAuth2AuthorizationCodeRequestAuthenticationProvider;
import org.springframework.security.oauth2.server.authorization.authentication.OAuth2AuthorizationCodeRequestAuthenticationToken;

/**
 * 授权端点上的租户等值断言：已认证主体的租户必须等于 {@code client_id} 所属应用的租户。
 *
 * <p>装饰 {@link OAuth2AuthorizationCodeRequestAuthenticationProvider}，在委派<b>之前</b>断言：
 * 该 provider 成功即 {@code authorizationService.save(...)} 写库并签发授权码。做成 servlet 过滤器
 * 则需自行解析 {@code client_id}（GET 在查询串、同意页 POST 在表单体），而 SAS 已把它放在
 * {@code getClientId()} 上，两腿共用同一 provider，也不依赖 {@code TenantResolveFilter} 的覆盖范围。</p>
 *
 * <p><b>失败语义由 SAS 1.3.3 的实现决定</b>：必须抛
 * {@link OAuth2AuthorizationCodeRequestAuthenticationException}（错误码 {@code access_denied}），
 * 且<b>令牌参数传 {@code null}</b>。</p>
 * <ul>
 * <li>{@code OAuth2AuthorizationEndpointFilter} 捕获基类 {@code OAuth2AuthenticationException}，
 * 但默认失败处理器 {@code sendErrorResponse} 首条指令即
 * {@code checkcast OAuth2AuthorizationCodeRequestAuthenticationException}；抛基类必然
 * {@code ClassCastException}，返回 500 而非协议错误。</li>
 * <li>该处理器拿到非空令牌且 {@code redirect_uri} 有文本时，直接拼上 {@code error} /
 * {@code error_description} / {@code error_uri} / {@code state} 后 302，<b>不校验注册客户端</b>。
 * 此时 {@code redirect_uri} 未经 SAS 校验，交出去即开放重定向。传 {@code null} 使其走
 * {@code sendError(400, error.toString())}，消息只含固定字面量，不含请求内容。</li>
 * </ul>
 *
 * <p><b>两道判定顺序不可颠倒</b>：先租户等值，再 {@link AppAccessGuard} 判 {@code authorization_mode}。
 * 颠倒会让跨租户请求先收到「你在本应用没有授权」，泄露其他租户的应用配置。</p>
 *
 * <p><b>唯一例外是跨租户联邦</b>：{@code nxi_tenant_federation} 里一条 ACTIVE 授权可让 home 租户主体
 * 登录 guest 租户应用，需同时满足平台管理员已建该授权、guest 租户开着 {@code federation_enabled}、
 * 且该应用在 {@code allowed_app_ids} 里；缺一即拒，见 {@link #authorizeFederated}。</p>
 *
 * <p><b>刻意不覆盖设备码流程</b>：其用户验证走 {@code /oauth2/device_verification} 上的
 * {@code OAuth2DeviceVerificationAuthenticationProvider}，自行签发授权码、不经过授权端点 provider，
 * 本装饰器拦不到，该路径的授权模式判定<b>不在</b>覆盖范围内。</p>
 */
@Slf4j
public class OidcTenantIsolationProvider implements AuthenticationProvider {

    private static final String ERROR_CODE = "access_denied";

    private final AuthenticationProvider delegate;
    private final ObjectProvider<AppTenantDirectory> appTenantDirectory;
    private final AppAccessGuard appAccessGuard;
    /** 租户等值断言唯一的例外来源；缺席时行为与没有联邦功能完全一致（跨租户一律拒绝）。 */
    private final ObjectProvider<TenantFederationDirectory> federationDirectory;

    public OidcTenantIsolationProvider(AuthenticationProvider delegate,
                                       ObjectProvider<AppTenantDirectory> appTenantDirectory,
                                       AppAccessGuard appAccessGuard,
                                       ObjectProvider<TenantFederationDirectory> federationDirectory) {
        this.delegate = delegate;
        this.appTenantDirectory = appTenantDirectory;
        this.appAccessGuard = appAccessGuard;
        this.federationDirectory = federationDirectory;
    }

    @Override
    public Authentication authenticate(Authentication authentication) throws AuthenticationException {
        if (authentication instanceof OAuth2AuthorizationCodeRequestAuthenticationToken request) {
            authorizeApp(request.getClientId());
        }
        return delegate.authenticate(authentication);
    }

    @Override
    public boolean supports(Class<?> authentication) {
        return delegate.supports(authentication);
    }

    /**
     * 授权端点上的两道判定：租户等值（硬断言）+ 应用授权模式（委托 {@link AppAccessGuard}）。
     *
     * <p>缺此断言时租户 A 的用户登录后即可拿到租户 B 应用的令牌：{@code tenant_id} 取<b>主体的</b>
     * 租户、issuer 是单一全局值，B 的应用收到自称属于 A 的主体而协议层无异常。</p>
     *
     * <p><b>取主体身上的租户，而非 {@code TenantContext.tenantId()}</b>：后者在协议端点上是
     * {@code TenantResolveFilter} 按 client_id 解析出的应用租户，比较恒等、断言失效。
     * {@code SecurityUtils.currentTenantId()} 在主体缺失或非 {@code UserPrincipal} 时会静默回落到
     * {@code TenantContext}，使「无法断言」表现为「断言通过」；直取主体则该路径显式走成带 WARN 的跳过。</p>
     *
     * <p><b>一次查询同时取租户与授权模式</b>：{@code appOfClient} 返回同一行快照，
     * 拆成两次查询会让两道判定读到不同时刻的行。</p>
     */
    private void authorizeApp(String clientId) {
        UserPrincipal principal = SecurityUtils.currentPrincipal().orElse(null);
        Long userTenant = principal == null ? null : principal.getTenantId();
        if (userTenant == null) {
            if (principal == null && !SecurityUtils.isAuthenticated()) {
                /*
                 * 无登录主体是 SSO 的正常第一跳：OAuth2AuthorizationEndpointFilter 是认证过滤器，
                 * 排在 ExceptionTranslationFilter 的入口点之前，未登录浏览器也会先到这里。
                 * 两道判定都需要主体，「该去登录」由入口点回答；判未登录复用
                 * SecurityUtils.isAuthenticated()（它已把匿名认证算作未登录）。
                 * 刻意不打 WARN：每次 SSO 都产生一行，会淹没下面「已认证但不是租户用户」的告警。
                 */
                return;
            }
            // 取不到租户说明出现了未预料的主体类型。放行而非拒绝：等值断言防的是
            // 「A 租户的人拿到 B 租户应用的令牌」，无租户主体不构成该攻击，
            // 拒绝会把未知但可能合法的主体类型挡在门外。
            log.warn("授权端点上的主体没有可用的租户归属，跳过租户等值断言与应用授权判定: principalType={}",
                    principal == null ? null : principal.getPrincipalType());
            return;
        }
        AppTenantDirectory directory = appTenantDirectory.getIfAvailable();
        if (directory == null) {
            log.warn("AppTenantDirectory 未就绪，跳过租户等值断言与应用授权判定: clientId={}", clientId);
            return;
        }
        AppTenantDirectory.AppRef app = directory.appOfClient(clientId).orElse(null);
        if (app == null) {
            // client_id 查不到归属应用：非法客户端由 SAS 自行拒绝，此处不抢先下结论
            return;
        }
        if (app.tenantId() != null && !app.tenantId().equals(userTenant)) {
            authorizeFederated(userTenant, app);
            return;
        }
        AppAccessGuard.Verdict verdict = appAccessGuard.check(app.tenantId(), app.appId(), app.code(),
                app.authorizationMode(), principal, null, AppAccessGuard.PEP_OIDC);
        if (!verdict.allowed()) {
            /*
             * 带上 authorizationMode：下一步核查对象是该应用的授权模式配置，不带则只能按 errorCode
             * 反推（FORBIDDEN 在 AppAccessGuard 里只有 EXPLICIT 缺授权行一种出口，该约定在别的文件）。
             * 应用编码与 id 是租户自己的数据，同租户日志无泄露面。
             */
            log.warn("拒绝应用授权模式判定: appId={} tenantId={} authorizationMode={} errorCode={}",
                    app.appId(), app.tenantId(), app.authorizationMode(), verdict.errorCode());
            throw deny(OidcAuthorizeDenyReason.of(verdict.errorCode()), verdict.message());
        }
    }

    /**
     * 跨租户的唯一放行口：一条平台管理员签发、且 guest 租户自己也开着联邦开关的授权。
     *
     * <p><b>放行后不再走 {@link AppAccessGuard}</b>：联邦授权本身即那次授权判定。guest 租户的
     * {@code EXPLICIT} 要求 {@code nxi_app_grant} 里有该主体的行，而跨租户主体不可能有行，
     * 再判一次会拒绝刚放行的请求。角色收紧在 {@code TokenClaimService}，
     * 它按同一条授权的 {@code allowedRoleCodes} 过滤令牌角色。</p>
     *
     * <p><b>{@code tenant_id} 仍是主体的租户，这是有意的</b>：联邦不伪造归属。
     * {@code TokenClaimService} 在此情形额外下发 {@code federated} 与 {@code home_tenant_id} 供 RP 区分。</p>
     */
    private void authorizeFederated(Long userTenant, AppTenantDirectory.AppRef app) {
        TenantFederationDirectory directory = federationDirectory.getIfAvailable();
        TenantFederationDirectory.FederationRef federation = directory == null
                ? null : directory.active(userTenant, app.tenantId()).orElse(null);
        if (federation == null) {
            // 拒绝日志只写两个租户 id：不写用户名（PII 会进日志文件），也不写 client_id ——
            // 这条日志要回答的是「哪两个租户对不上」
            log.warn("拒绝跨租户授权: 主体租户={} 应用租户={}", userTenant, app.tenantId());
            throw deny(OidcAuthorizeDenyReason.CROSS_TENANT, "登录账号与应用不属于同一个租户");
        }
        if (!federation.allowsApp(app.appId())) {
            log.warn("拒绝联邦清单外的应用: 主体租户={} 应用租户={} appId={}",
                    userTenant, app.tenantId(), app.appId());
            throw deny(OidcAuthorizeDenyReason.FEDERATION_APP_DENIED, "该应用不在跨租户联邦授权的可访问清单里");
        }
        log.info("放行跨租户联邦授权: 主体租户={} 应用租户={} appId={}", userTenant, app.tenantId(), app.appId());
    }

    /**
     * 统一的拒绝出口。{@code description} 必须是本文件或 {@link AppAccessGuard} 产出的固定文案，
     * 不能夹带任何请求内容——它会原样进 400 的响应体。
     *
     * <p>第二个参数恒为 {@code null}，不得换成 authentication：SAS 的 sendErrorResponse
     * 拿到带 redirect_uri 的令牌即 302，且不复核该地址是否注册过。理由见类注释「失败语义」。</p>
     */
    private static OAuth2AuthorizationCodeRequestAuthenticationException deny(OidcAuthorizeDenyReason reason,
                                                                             String description) {
        return new OAuth2AuthorizationCodeRequestAuthenticationException(
                new OAuth2Error(ERROR_CODE, description, reason == null ? null : reason.uri()), null);
    }
}
