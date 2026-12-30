package com.nexusiam.sso.federation.service;

import com.nexusiam.audit.AuditCategory;
import com.nexusiam.audit.AuditEvent;
import com.nexusiam.audit.AuditResult;
import com.nexusiam.audit.AuditService;
import com.nexusiam.audit.AuditSeverity;
import com.nexusiam.auth.LoginOrchestrator;
import com.nexusiam.auth.support.ContactChannels;
import com.nexusiam.authz.spi.AuthorizationQueryPort;
import com.nexusiam.authz.support.SubjectTypes;
import com.nexusiam.common.api.BizException;
import com.nexusiam.common.api.ErrorCode;
import com.nexusiam.common.event.IdentityEvent;
import com.nexusiam.common.event.IdentityEventPublisher;
import com.nexusiam.common.event.IdentityEvents;
import com.nexusiam.common.tenant.TenantContext;
import com.nexusiam.common.tenant.TenantResolver;
import com.nexusiam.common.util.CodecUtils;
import com.nexusiam.common.util.IpUtils;
import com.nexusiam.device.DeviceService;
import com.nexusiam.identity.dto.UserCreateRequest;
import com.nexusiam.identity.entity.UserEntity;
import com.nexusiam.identity.principal.UserPrincipal;
import com.nexusiam.identity.service.OrgService;
import com.nexusiam.identity.service.PasswordService;
import com.nexusiam.identity.service.UserService;
import com.nexusiam.identity.spi.UserDirectoryPort;
import com.nexusiam.identity.spi.UserWritePort;
import com.nexusiam.identity.support.UserStatusFlow;
import com.nexusiam.sso.federation.dto.LinkAccountRequest;
import com.nexusiam.sso.federation.entity.UpstreamIdpEntity;
import com.nexusiam.sso.federation.provider.AbstractProviderAdapter;
import com.nexusiam.sso.federation.provider.AuthorizePlan;
import com.nexusiam.sso.federation.provider.ProviderAdapter;
import com.nexusiam.sso.federation.provider.ProviderCallbackContext;
import com.nexusiam.sso.federation.provider.ProviderException;
import com.nexusiam.sso.federation.provider.ProviderRegistry;
import com.nexusiam.sso.federation.provider.ProviderUserInfo;
import com.nexusiam.sso.federation.service.FederationStateService.LinkTicket;
import com.nexusiam.sso.federation.service.FederationStateService.StateRecord;
import com.nexusiam.sso.federation.vo.PublicProviderVO;
import com.nexusiam.sso.saml.SamlUpstreamEndpoints;
import com.nexusiam.sync.entity.UserLinkEntity;
import jakarta.servlet.http.Cookie;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.http.HttpHeaders;
import org.springframework.http.ResponseCookie;
import org.springframework.stereotype.Service;

import java.time.Duration;
import java.time.LocalDateTime;
import java.util.ArrayList;
import java.util.Collection;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Optional;

/**
 * 上游联邦登录（OIDC / OAuth2 / 各厂商扫码）的登录链路。
 *
 * <p>三段：{@code authorize} 把浏览器重定向到上游，{@code callback} 用授权码换回身份并落到本地账号，
 * {@code FIRST_LOGIN_MANUAL} 策略下多一段 {@code link} 让用户用平台口令认领账号。</p>
 *
 * <p>链路上有五处安全边界，代码里逐个对应：</p>
 * <ol>
 *   <li><b>state 必须校验且一次性</b>（{@link FederationStateService#consumeState}），否则是 CSRF 登录；</li>
 *   <li><b>state 绑定发起方的 IP/UA 摘要</b>，窃取到的 state 换浏览器无法通过；</li>
 *   <li><b>回跳地址过白名单</b>（{@link FederationRedirectGuard}），否则登录成功即钓鱼跳转；</li>
 *   <li><b>只有 {@code emailVerified=true} 的邮箱才能自动关联</b>——任何人都能在任意上游注册别人的邮箱，
 *       未验证邮箱自动关联会导致账号接管；属性映射改写过邮箱时同样要把这个标记降回 false；</li>
 *   <li><b>被停用的关联一律拒绝</b>，不能因为 {@code findActive} 返回 null 就当成「没关联过」
 *       转去走自动关联，否则管理员的停用操作不生效。</li>
 * </ol>
 *
 * <p>这些端点在 SecurityConfig 里是 PUBLIC_PATHS，但<b>不在</b> {@code TenantResolveFilter.isInternalPath}
 * 的 bypass 清单里（那份清单是 /actuator、/oauth2/、/userinfo、/.well-known/、/saml2/、/cas/、/forward-auth），
 * 所以 {@code TenantContext} 对 {@code /sso/**} 是按请求头 / {@code /t/{code}} 路径 / 域名解析出来的。
 * 回调端仍然不信它：上游授权页跳回来是浏览器整页导航，带不了 {@code X-Tenant-Code}，
 * 那一跳的上下文只能是 Host 兜底的结果。因此回调一律以 state 记录里的 {@code tenantId} 为准，
 * 而写操作与 {@code completeExternalLogin} 一律包在 {@link TenantContext#runAs} 里——
 * 否则审计记录会被归属到默认租户。出站端点的租户解析见 {@link #resolveTenant}。</p>
 *
 * <p>失败一律渲染 HTML，不冒泡成 R&lt;T&gt; 封套：整页导航无法渲染 JSON 响应。</p>
 */
@Slf4j
@Service
@RequiredArgsConstructor
public class FederationLoginService {

    /** 认领表单的口令尝试上限。超出后令牌不再放回 Redis，用户必须重新从上游发起登录。 */
    private static final int MAX_CLAIM_ATTEMPTS = 5;

    /** 自动建号时用户名冲突的重试次数。 */
    private static final int MAX_USERNAME_TRIES = 5;

    /** 承载一次性绑定令牌的 Cookie 名。用 Cookie 而不是 query，避免令牌落进访问日志与 Referer。 */
    private static final String LINK_TOKEN_COOKIE = "NXI_LINK_TOKEN";

    /** 认领令牌 Cookie 的作用路径，与联邦端点基路径同源。 */
    private static final String COOKIE_PATH = SamlUpstreamEndpoints.BASE_PATH;

    private static final String LINK_PATH = SamlUpstreamEndpoints.BASE_PATH + "/link";

    /**
     * JIT 刷新时允许被上游覆盖的字段。
     *
     * <p>刻意不含 {@code status}：上游说这个人还在职，不代表本平台没有因为别的原因停用它，
     * 一次登录把 SUSPENDED 刷回 ACTIVE 就是绕过处置。也不含 {@code primaryOrgId}/{@code orgIds}/
     * {@code userType}——组织归属是本地管理数据，上游 claim 里通常根本没有，误映射会把人挪走。</p>
     *
     * <p>{@code realName} 与 {@code avatar} 必须在这一份白名单里：控制台的「真实姓名」列读的是
     * {@code nxi_user.real_name}，头像读的是 {@code nxi_user.avatar}。只写
     * {@code nickname}/{@code displayName} 时，上游改名后列表页不会有任何变化。</p>
     */
    private static final List<String> JIT_MERGE_FIELDS =
            List.of("email", "mobile", "nickname", "displayName", "realName", "avatar");

    /**
     * {@link #applyAttributeMapping} 真正会写进归一化身份的目标字段，顺序即控制台下拉框的顺序。
     *
     * <p>{@code mobile} 与 {@code phone} 是同一个目标的两种拼法：上游 claim 里两种写法都常见，
     * 于是两个名字都认，落点都是 {@code ProviderUserInfo.phone}。两个都列进下拉框，
     * 便于管理员按 IAM 用户表的列名找到 {@code mobile}。</p>
     *
     * <p>{@code externalId}/{@code unionId}/{@code emailVerified} 不在其中，保存时会被明确拒绝，
     * 理由写在 {@link #applyAttributeMapping} 的注释里：前两个是关联主键，
     * 第三个是自动关联的唯一信任来源。运行时对它们只记一条 debug 日志，
     * 这类「配置看着生效、登录时不起作用」的静默失效由保存期校验拦住。</p>
     */
    public static final List<String> MAPPABLE_TARGETS = List.of(
            "username", "email", "mobile", "phone", "displayName", "avatar");

    /**
     * 一次登录最多从部门 claim 里取多少个标识。
     *
     * <p>上限用于防御把整棵部门树写进一个 claim 的上游：每个标识都要查一次 {@code nxi_org}，
     * 不封顶时一次登录会产生几千次查询，而登录同步执行在回调里。</p>
     */
    private static final int MAX_CLAIM_VALUES = 64;

    private final UpstreamIdpService idpService;
    private final UserLinkService userLinkService;
    private final FederationStateService stateService;
    private final FederationRedirectGuard redirectGuard;
    private final ProviderRegistry providerRegistry;
    private final TenantResolver tenantResolver;
    private final UserDirectoryPort userDirectory;
    private final UserService userService;
    private final OrgService orgService;
    private final PasswordService passwordService;
    private final DeviceService deviceService;
    private final LoginOrchestrator loginOrchestrator;
    private final AuthorizationQueryPort authorizationQueryPort;
    private final AuditService auditService;
    private final IdentityEventPublisher eventPublisher;
    private final FederationAnonymousRateLimiter anonymousRateLimiter;

    // ============================== 登录页 ==============================

    /** 登录页要渲染的上游按钮。匿名可访问，只返回展示字段。 */
    public List<PublicProviderVO> providers(String tenantCode) {
        return idpService.publicProviders(resolveTenant(tenantCode).code());
    }

    // ============================== authorize ==============================

    /** 发起上游登录：签发一次性 state 并 302 到上游授权页。 */
    public FederationOutcome authorize(String tenantCode, String idpCode, String redirect,
                                       HttpServletRequest http) {
        String ip = IpUtils.clientIp(http);
        String userAgent = http.getHeader("User-Agent");
        // 计数放在下面那个 try 之前：限流异常是 BizException 的子类，写在同一个 try 里会被业务分支覆盖状态码
        try {
            anonymousRateLimiter.acquireAuthorize(ip);
        } catch (FederationRateLimitedException e) {
            log.warn("[federation] 发起上游登录被限流(idpCode={}): limit={}/min", idpCode, e.limit());
            return FederationOutcome.html(429, FederationHtmlPages.error("发起登录得过于频繁",
                    "同一个来源在短时间内发起了太多次上游登录，已临时拦下。"
                            + "请稍等一分钟再从登录页重新发起。", null));
        }
        try {
            TenantResolver.TenantInfo tenant = resolveTenant(tenantCode);
            UpstreamIdpEntity idp = idpService.requireActiveByCode(tenant.id(), idpCode);
            ProviderAdapter adapter = providerRegistry.require(idp.getType());
            String safeRedirect = redirectGuard.validate(redirect, http.getHeader("Host"));

            String state = CodecUtils.randomToken(32);
            String nonce = CodecUtils.randomToken(32);
            AuthorizePlan plan = adapter.planAuthorize(idpService.decryptedConfig(idp),
                    callbackUriFor(tenant, idp, idp.getType()), state, nonce);
            if (plan == null || !hasText(plan.getUrl())) {
                throw new BizException(ErrorCode.UPSTREAM_IDP_FAILED,
                        "上游类型 " + idp.getType() + " 的适配器没有生成授权地址");
            }
            Map<String, String> extra = plan.getExtraState() == null
                    ? new LinkedHashMap<>() : new LinkedHashMap<>(plan.getExtraState());
            stateService.issueState(state, StateRecord.builder()
                    .tenantId(tenant.id())
                    .idpId(idp.getId())
                    .idpCode(idp.getCode())
                    .idpType(idp.getType())
                    .redirect(safeRedirect)
                    .nonce(nonce)
                    .codeVerifier(extra.get("codeVerifier"))
                    .extraState(extra)
                    .ipDigest(sha256(ip))
                    .userAgentDigest(sha256(userAgent))
                    .issuedAt(LocalDateTime.now())
                    .build());
            // 事件类型用词汇表里的 sso.initiated，不自造 "sso.upstream_authorize"：
            // 词汇表是平台对外的事件清单（Webhook 可订阅清单按它生成），自造名字订阅方订不到。
            audit(tenant.id(), IdentityEvents.SSO_INITIATED, AuditResult.SUCCESS, AuditSeverity.INFO,
                    idp, null, null, ip, userAgent,
                    detail("redirect", safeRedirect, "type", idp.getType()), null, null);
            eventPublisher.publish(IdentityEvent.of(IdentityEvents.SSO_INITIATED, tenant.id())
                    .with("idpCode", idp.getCode())
                    .with("idpName", idp.getName())
                    .with("idpType", idp.getType()));
            if (plan.isPost()) {
                /*
                 * SAML 的 HTTP-POST 绑定：AuthnRequest 的体量可以轻松超出浏览器 URL 上限，
                 * 而规范对这条绑定的定义就是「自动提交一个带隐藏字段的表单」，不是 302。
                 * 报文本身已由适配器完成转义，这里只负责按 HTML 返回。
                 */
                return FederationOutcome.html(200, plan.getPostBody());
            }
            return FederationOutcome.redirect(plan.getUrl());
        } catch (BizException e) {
            log.warn("[federation] 发起上游登录失败(idpCode={}): {}", idpCode, e.getMessage());
            return FederationOutcome.html(400, FederationHtmlPages.error(
                    "无法发起上游登录", e.getMessage(), null));
        } catch (RuntimeException e) {
            log.error("[federation] 发起上游登录异常(idpCode={})", idpCode, e);
            return FederationOutcome.html(500, FederationHtmlPages.error(
                    "无法发起上游登录", "系统在处理登录请求时出错，请稍后重试；若持续出现请联系管理员。",
                    FederationHtmlPages.safeMessage(e)));
        }
    }

    // ============================== callback ==============================

    /**
     * 上游回调。
     *
     * @param idpCode         路径里的上游编码
     * @param pathTenantCode  路径里的租户段，只有 SAML 的 ACS 形状（{@code /{tenantCode}/{code}/callback}）
     *                        会送值进来；其余回调传 null。非空时必须与 state 记录里的租户一致，
     *                        少了这一步，断言的租户归属只由 state 单一因子决定
     * @param authorizationCode OAuth2/OIDC 授权码
     * @param ticket            CAS 服务票据（{@code type=CAS} 的上游用它代替授权码）
     * @param samlResponse      SAML 上游经 HTTP-POST 绑定提交的 {@code SAMLResponse}（Base64，未解码）
     * @param upstreamError     上游直接回传的错误码，典型是用户点了「取消授权」
     */
    public FederationOutcome callback(String idpCode, String pathTenantCode,
                                      String authorizationCode, String state, String ticket,
                                      String samlResponse,
                                      String upstreamError, String upstreamErrorDescription,
                                      HttpServletRequest http, HttpServletResponse response) {
        String ip = IpUtils.clientIp(http);
        String userAgent = http.getHeader("User-Agent");

        // 匿名 POST 的 ACS 先按 IP 拦一道：验签是这条链路上最贵的一步，
        // 放在计数之后会让攻击者用一次递增计数换取一次 RSA 验签
        if (hasText(samlResponse)) {
            try {
                anonymousRateLimiter.acquireAssertionConsumer(ip);
            } catch (FederationRateLimitedException e) {
                return tooOften(e, idpCode);
            }
        }

        StateRecord record = stateService.consumeState(state);
        if (record == null) {
            log.warn("[federation] 回调 state 无效或已被消费: idpCode={}", idpCode);
            return FederationOutcome.html(400, FederationHtmlPages.error("登录状态已失效",
                    "本次上游回调携带的 state 不存在、已过期，或已经被使用过一次。"
                            + "请回到登录页重新发起，不要重复使用同一个回调链接。", null));
        }
        if (!digestMatches(record.getIpDigest(), ip) || !digestMatches(record.getUserAgentDigest(), userAgent)) {
            log.warn("[federation] 回调请求来源与发起时不一致: idpCode={} tenantId={}",
                    record.getIdpCode(), record.getTenantId());
            audit(record.getTenantId(), "sso.upstream_callback", AuditResult.FAILURE, AuditSeverity.WARN,
                    null, null, null, ip, userAgent, null,
                    "STATE_BINDING_MISMATCH", "回调请求的 IP/UA 与发起登录时不一致");
            return FederationOutcome.html(400, FederationHtmlPages.error("登录来源不匹配",
                    "本次回调的请求来源与发起登录时的浏览器不一致，已拒绝。"
                            + "常见原因是登录链接被转发给了另一个人，或在另一台设备上打开了回调地址。", null));
        }
        if (hasText(idpCode) && !idpCode.trim().equals(record.getIdpCode())) {
            log.warn("[federation] 回调路径与 state 记录的上游不一致: path={} state={}", idpCode, record.getIdpCode());
            return FederationOutcome.html(400, FederationHtmlPages.error("回调地址不匹配",
                    "本次回调落在「" + idpCode + "」的地址上，但 state 是在「" + record.getIdpCode()
                            + "」发起的。请回到登录页重新发起。", null));
        }
        if (hasText(pathTenantCode)) {
            // 同一 code 可以在不同租户下各有一条记录，而两边登记的 ACS 只差一个租户段。
            // 此处校验路径上的租户与 state 记录的租户一致，投递到错误租户的断言在这一步被拒。
            // 整段包在自己的 try 里：租户解析失败报的是 BizException，而这一族的约定是
            // 「失败必须渲染 HTML」，让它冒到外层就会变成 GlobalExceptionHandler 的 JSON 信封
            try {
                TenantResolver.TenantInfo pathTenant = resolveTenant(pathTenantCode);
                if (!java.util.Objects.equals(pathTenant.id(), record.getTenantId())) {
                    log.warn("[federation] 回调地址的租户与 state 记录的租户不一致: path={} state={} idpCode={}",
                            pathTenant.code(), record.getTenantId(), record.getIdpCode());
                    audit(record.getTenantId(), "sso.upstream_callback", AuditResult.FAILURE, AuditSeverity.WARN,
                            null, null, null, ip, userAgent, null,
                            "TENANT_MISMATCH", "回调地址的租户与 state 不是同一个租户");
                    return FederationOutcome.html(400, FederationHtmlPages.error("回调地址不属于发起登录的租户",
                            "本次回调落在租户「" + pathTenant.code() + "」的地址上，"
                                    + "但这次登录是在另一个租户里发起的。请回到对应租户的登录页重新发起。", null));
                }
            } catch (BizException e) {
                log.warn("[federation] 回调地址里的租户无法使用: path={} err={}", pathTenantCode, e.getMessage());
                return FederationOutcome.html(400, FederationHtmlPages.error("回调地址里的租户不可用",
                        e.getMessage(), null));
            }
        }

        try {
            TenantResolver.TenantInfo tenant = tenantResolver.resolveById(record.getTenantId())
                    .orElseThrow(() -> new BizException(ErrorCode.TENANT_NOT_FOUND,
                            "state 指向的租户不存在: " + record.getTenantId()));
            if (!tenant.isActive()) {
                return FederationOutcome.html(403, FederationHtmlPages.error("租户已停用",
                        "该租户已停用，无法通过上游登录。", null));
            }
            // 写操作与 completeExternalLogin 都要在正确的租户上下文里跑，否则审计会归属到默认租户
            return TenantContext.runAs(tenant.id(), false, () -> finishCallback(tenant, record, state,
                    authorizationCode, ticket, samlResponse, upstreamError, upstreamErrorDescription,
                    ip, userAgent, http, response));
        } catch (BizException e) {
            log.warn("[federation] 上游登录失败(idpCode={}): {}", idpCode, e.getMessage());
            return FederationOutcome.html(400, FederationHtmlPages.error(
                    "上游登录失败", e.getMessage(), null));
        } catch (ProviderException e) {
            log.warn("[federation] 上游交互失败(idpCode={}): {} / {}", idpCode, e.getMessage(), e.upstreamDetail());
            return FederationOutcome.html(502, FederationHtmlPages.error("上游身份提供方返回错误",
                    "无法从上游获取你的身份信息。可能是你取消了授权、上游凭据已过期，或上游服务暂时不可用。",
                    firstNonBlank(e.upstreamDetail(), FederationHtmlPages.safeMessage(e))));
        } catch (RuntimeException e) {
            log.error("[federation] 上游登录异常(idpCode={})", idpCode, e);
            return FederationOutcome.html(500, FederationHtmlPages.error("上游登录失败",
                    "系统在处理上游回调时出错，请稍后重试；若持续出现请联系管理员。",
                    FederationHtmlPages.safeMessage(e)));
        }
    }

    private FederationOutcome finishCallback(TenantResolver.TenantInfo tenant, StateRecord record, String state,
                                             String authorizationCode, String ticket, String samlResponse,
                                             String upstreamError, String upstreamErrorDescription,
                                             String ip, String userAgent,
                                             HttpServletRequest http, HttpServletResponse response) {
        UpstreamIdpEntity idp = idpService.requireActiveByCode(tenant.id(), record.getIdpCode());
        ProviderAdapter adapter = providerRegistry.require(
                hasText(record.getIdpType()) ? record.getIdpType() : idp.getType());

        if (hasText(upstreamError)) {
            audit(tenant.id(), "sso.upstream_callback", AuditResult.FAILURE, AuditSeverity.INFO,
                    idp, null, null, ip, userAgent,
                    detail("error", upstreamError, "errorDescription", upstreamErrorDescription),
                    "UPSTREAM_DENIED", upstreamError);
            return FederationOutcome.html(400, FederationHtmlPages.error("上游未完成授权",
                    "上游身份提供方返回了错误，本次登录已取消。如果这是你主动点了「拒绝授权」，"
                            + "重新发起并同意授权即可。",
                    firstNonBlank(upstreamErrorDescription, upstreamError)));
        }
        if (!hasText(authorizationCode) && !hasText(ticket) && !hasText(samlResponse)) {
            return FederationOutcome.html(400, FederationHtmlPages.error("回调参数缺失",
                    "上游回调既没有携带授权码、服务票据，也没有携带 SAMLResponse，无法完成登录。", null));
        }

        ProviderUserInfo info = adapter.authenticate(idpService.decryptedConfig(idp),
                ProviderCallbackContext.builder()
                        .authorizationCode(authorizationCode)
                        .ticket(ticket)
                        .samlResponse(samlResponse)
                        .state(state)
                        .nonce(record.getNonce())
                        // 必须与 authorize 阶段逐字一致，否则上游换 token 直接失败；
                        // SAML 那边它还是断言 Destination/Recipient/Audience 的比对值，差一个字符所有登录都失败
                        .redirectUri(callbackUriFor(tenant, idp,
                                hasText(record.getIdpType()) ? record.getIdpType() : idp.getType()))
                        .codeVerifier(record.getCodeVerifier())
                        .extraState(record.getExtraState() == null
                                ? new LinkedHashMap<>() : new LinkedHashMap<>(record.getExtraState()))
                        .build());
        if (info == null || !hasText(info.linkKey())) {
            throw new BizException(ErrorCode.UPSTREAM_IDP_FAILED, "上游没有返回可用的用户标识");
        }
        info = applyAttributeMapping(info, idpService.attributeMappingOf(idp));

        String policy = normalizePolicy(idp.getAccountLinkPolicy());
        if (UpstreamIdpService.POLICY_FORBIDDEN.equals(policy)) {
            // 即便历史上存在关联也拒绝：FORBIDDEN 的字面意思就是这个上游不允许用于登录
            audit(tenant.id(), "sso.upstream_callback", AuditResult.FAILURE, AuditSeverity.WARN,
                    idp, null, null, ip, userAgent, detail("policy", policy, "linkKey", info.linkKey()),
                    "ACCOUNT_LINK_FORBIDDEN", "关联策略为 FORBIDDEN");
            throw new BizException(ErrorCode.ACCOUNT_LINK_FORBIDDEN,
                    "上游「" + idp.getName() + "」的账号关联策略是 FORBIDDEN，当前不允许用它登录");
        }

        UserLinkEntity anyLink = userLinkService.findAnyStatus(tenant.id(), idp.getId(), info.linkKey());
        if (anyLink != null && !UserLinkService.STATUS_ACTIVE.equals(anyLink.getStatus())) {
            audit(tenant.id(), "sso.upstream_callback", AuditResult.FAILURE, AuditSeverity.WARN,
                    idp, anyLink.getUserId(), null, ip, userAgent,
                    detail("policy", policy, "linkKey", info.linkKey(), "linkStatus", anyLink.getStatus()),
                    "ACCOUNT_LINK_DISABLED", "关联已被管理员停用");
            throw new BizException(ErrorCode.ACCOUNT_LINK_FORBIDDEN,
                    "这个上游身份与平台账号的关联已被管理员停用，请联系管理员处理");
        }

        Long userId = anyLink == null ? null : anyLink.getUserId();
        boolean newLink = false;
        boolean provisioned = false;

        if (userId == null) {
            if (UpstreamIdpService.POLICY_ADMIN_ONLY.equals(policy)) {
                audit(tenant.id(), "sso.upstream_callback", AuditResult.FAILURE, AuditSeverity.INFO,
                        idp, null, null, ip, userAgent,
                        detail("policy", policy, "linkKey", info.linkKey()),
                        "ACCOUNT_LINK_FORBIDDEN", "策略要求管理员预先关联");
                throw new BizException(ErrorCode.ACCOUNT_LINK_FORBIDDEN,
                        "上游「" + idp.getName() + "」只允许管理员预先关联过的账号登录，"
                                + "请联系管理员在「账号关联」中为你建立关联");
            }
            if (UpstreamIdpService.POLICY_AUTO_BY_EMAIL.equals(policy)) {
                userId = matchByVerifiedEmail(tenant.id(), idp, info);
                if (userId == null) {
                    userId = matchByVerifiedMobile(tenant.id(), info);
                }
                if (userId == null && !isTrue(idp.getAutoProvision())) {
                    audit(tenant.id(), "sso.upstream_callback", AuditResult.FAILURE, AuditSeverity.INFO,
                            idp, null, null, ip, userAgent,
                            detail("policy", policy, "linkKey", info.linkKey(),
                                    "emailVerified", info.isEmailVerified(),
                                    "autoProvision", isTrue(idp.getAutoProvision())),
                            "NO_MATCHING_ACCOUNT", "没有匹配到本地账号且未开启自动建号");
                    throw new BizException(ErrorCode.ACCOUNT_LINK_FORBIDDEN,
                            "没有找到与该上游邮箱对应的平台账号，且上游「" + idp.getName()
                                    + "」没有开启首次登录自动建号，请联系管理员");
                }
                if (userId == null) {
                    // 联系方式已属于某个本地账号、但上游没断言它已验证：既不能自动关联（防接管），
                    // 也不能自动建号（联系方式冲突）。改走口令认领，让用户自行证明账号归属。
                    if (contactOwnedByAnotherAccount(tenant.id(), info)) {
                        return claimFlow(tenant.id(), record, idp, info, ip, userAgent, http, response,
                                policy, "CONTACT_UNVERIFIED");
                    }
                    userId = provision(tenant.id(), idp, info, ip, userAgent);
                    provisioned = true;
                }
                newLink = true;
            } else {
                // FIRST_LOGIN_MANUAL：让用户用平台口令证明账号归属，不猜
                return claimFlow(tenant.id(), record, idp, info, ip, userAgent, http, response,
                        UpstreamIdpService.POLICY_FIRST_LOGIN_MANUAL, null);
            }
        }

        // 关联落库前必须确认账号可用：给已停用/已注销的账号建关联会留下一条无法登录、
        // 但下次登录仍会直接命中的记录
        assertUsable(tenant.id(), userId, ip, userAgent);

        // 新建关联，或刷新已有关联的资料与 last_login_at
        userLinkService.bind(tenant.id(), userId, idp.getId(), idp.getType(), info.getExternalId(),
                info.getUnionId(), info.getDisplayName(), info.getEmail(), info.getAvatar(),
                info.getRawClaims(),
                anyLink == null ? UserLinkService.BIND_AUTO : anyLink.getBindMode());
        if (isTrue(idp.getJitEnabled()) && !provisioned) {
            refreshFromUpstream(tenant.id(), idp, userId, info);
        }
        if (newLink) {
            grantDefaultRoles(tenant.id(), userId, idp.getDefaultRoles());
        }
        applyOrgLanding(tenant.id(), userId, idp, info, provisioned, ip, userAgent);

        DeviceService.DeviceSnapshot device = deviceService.observe(tenant.id(), userId, null, userAgent, ip, null);
        if (device.isBlocked()) {
            audit(tenant.id(), "sso.upstream_callback", AuditResult.FAILURE, AuditSeverity.WARN,
                    idp, userId, null, ip, userAgent, null, "DEVICE_BLOCKED", "设备已被管理员封禁");
            throw new BizException(ErrorCode.FORBIDDEN, "当前设备已被管理员封禁，无法登录");
        }
        idpService.touchLastUsed(idp.getId());

        String fingerprint = DeviceService.deriveFingerprint(null, userAgent, ip);
        String authMethod = "UPSTREAM_" + idp.getType().trim().toUpperCase(Locale.ROOT);
        Long loginUserId = userId;
        TenantContext.runAs(tenant.id(), false, () -> loginOrchestrator.completeExternalLogin(
                tenant.id(), loginUserId, authMethod, null, ip, userAgent, fingerprint, http, response));

        audit(tenant.id(), "sso.upstream_login", AuditResult.SUCCESS, AuditSeverity.INFO,
                idp, userId, usernameOf(tenant.id(), userId), ip, userAgent,
                detail("policy", policy, "linkKey", info.linkKey(), "provisioned", provisioned,
                        "newLink", newLink, "authMethod", authMethod),
                null, null);

        String target = hasText(record.getRedirect()) ? record.getRedirect() : FederationRedirectGuard.DEFAULT_REDIRECT;
        // 认领令牌已失效，从浏览器清除
        clearLinkTokenCookie(response, http.isSecure());
        return FederationOutcome.redirect(target);
    }

    // ============================== FIRST_LOGIN_MANUAL 认领 ==============================

    private FederationOutcome claimFlow(long tenantId, StateRecord record, UpstreamIdpEntity idp,
                                        ProviderUserInfo info, String ip, String userAgent,
                                        HttpServletRequest request, HttpServletResponse response,
                                        String policy, String reason) {
        String token = CodecUtils.randomToken(32);
        stateService.issueLinkToken(token, LinkTicket.builder()
                .tenantId(record.getTenantId())
                .idpId(idp.getId())
                .idpCode(idp.getCode())
                .idpName(idp.getName())
                .providerType(idp.getType())
                .externalId(info.getExternalId())
                .unionId(info.getUnionId())
                .displayName(info.getDisplayName())
                .email(info.getEmail())
                .avatar(info.getAvatar())
                .redirect(record.getRedirect())
                .attempts(0)
                .ipDigest(record.getIpDigest())
                .userAgentDigest(record.getUserAgentDigest())
                .issuedAt(LocalDateTime.now())
                .build());
        writeLinkTokenCookie(response, token, request);
        audit(tenantId, "sso.upstream_link_required", AuditResult.SUCCESS, AuditSeverity.INFO,
                idp, null, info.getDisplayName(), ip, userAgent,
                // policy 记的是这个上游配置的策略，不是「本次走了认领」：
                // AUTO_BY_EMAIL 下也会因联系方式未验证而落到认领，写成 FIRST_LOGIN_MANUAL 会与配置不符
                detail("policy", policy, "linkKey", info.linkKey(), "reason", reason),
                null, null);
        return FederationOutcome.redirect(LINK_PATH);
    }

    /** 渲染账号认领表单。只读取令牌、不消费，否则用户刷新一次页面就得重新扫码。 */
    public FederationOutcome claimPage(String cookieToken, HttpServletRequest http) {
        String ip = IpUtils.clientIp(http);
        String userAgent = http.getHeader("User-Agent");
        LinkTicket ticket = stateService.peekLinkToken(cookieToken);
        if (ticket == null) {
            return FederationOutcome.html(400, FederationHtmlPages.error("认领链接已失效",
                    "账号认领令牌不存在或已过期（有效期 10 分钟，且只能使用一次）。"
                            + "请回到登录页重新发起上游登录。", null));
        }
        if (!digestMatches(ticket.getIpDigest(), ip) || !digestMatches(ticket.getUserAgentDigest(), userAgent)) {
            log.warn("[federation] 认领页请求来源与发起时不一致: idpCode={}", ticket.getIdpCode());
            return FederationOutcome.html(400, FederationHtmlPages.error("认领链接已失效",
                    "这个认领链接是在另一个浏览器或设备上发起的，出于安全考虑不能在此使用。"
                            + "请回到原来的浏览器继续，或重新发起上游登录。", null));
        }
        return FederationOutcome.html(FederationHtmlPages.claimPage(ticket.getIdpName(), ticket.getProviderType(),
                ticket.getDisplayName(), ticket.getEmail(), cookieToken, null,
                remainingAttempts(ticket)));
    }

    /** 提交认领：校验平台口令 → 建立关联 → 完成登录。 */
    public FederationOutcome claim(LinkAccountRequest request, String cookieToken,
                                   HttpServletRequest http, HttpServletResponse response) {
        String token = firstNonBlank(request.getLinkToken(), cookieToken);
        String ip = IpUtils.clientIp(http);
        String userAgent = http.getHeader("User-Agent");
        if (!hasText(token)) {
            return FederationOutcome.html(400, FederationHtmlPages.error("认领链接已失效",
                    "缺少账号认领令牌，请回到登录页重新发起上游登录。", null));
        }
        if (!hasText(request.getUsername()) || !hasText(request.getPassword())) {
            // 表单字段缺失（浏览器自动填充失败、直接 POST 空表单）：重渲染表单而不是报错
            return claimPage(token, http);
        }

        LinkTicket ticket = stateService.consumeLinkToken(token);
        if (ticket == null) {
            return FederationOutcome.html(400, FederationHtmlPages.error("认领链接已失效",
                    "账号认领令牌不存在、已过期，或已经被使用过一次。请回到登录页重新发起上游登录。", null));
        }
        if (!digestMatches(ticket.getIpDigest(), ip) || !digestMatches(ticket.getUserAgentDigest(), userAgent)) {
            log.warn("[federation] 认领提交来源与发起时不一致: idpCode={} tenantId={}",
                    ticket.getIdpCode(), ticket.getTenantId());
            clearLinkTokenCookie(response, http.isSecure());
            return FederationOutcome.html(400, FederationHtmlPages.error("认领链接已失效",
                    "本次提交的请求来源与发起登录时的浏览器不一致，已拒绝。", null));
        }

        int attempts = ticket.getAttempts() == null ? 0 : ticket.getAttempts();
        Duration remaining = remainingTtl(ticket);
        if (remaining == null) {
            return FederationOutcome.html(400, FederationHtmlPages.error("认领链接已过期",
                    "账号认领令牌已超过有效期，请回到登录页重新发起上游登录。", null));
        }
        if (attempts >= MAX_CLAIM_ATTEMPTS) {
            // 令牌已消费且不再放回，避免成为不限次的口令爆破入口
            audit(ticket.getTenantId(), "sso.upstream_link", AuditResult.FAILURE, AuditSeverity.WARN,
                    null, null, request.getUsername(), ip, userAgent,
                    detail("idpCode", ticket.getIdpCode(), "attempts", attempts),
                    "BAD_CREDENTIALS", "口令连续错误次数达到上限");
            return FederationOutcome.html(429, FederationHtmlPages.error("尝试次数已用尽",
                    "口令连续输错 " + MAX_CLAIM_ATTEMPTS + " 次，本次认领已终止。"
                            + "请回到登录页重新发起上游登录。", null));
        }

        try {
            FederationOutcome outcome = TenantContext.runAs(ticket.getTenantId(), false,
                    () -> finishClaim(ticket, request, ip, userAgent, http, response));
            clearLinkTokenCookie(response, http.isSecure());
            return outcome;
        } catch (BizException e) {
            log.info("[federation] 账号认领失败(idpCode={}): {}", ticket.getIdpCode(), e.getMessage());
            ticket.setAttempts(attempts + 1);
            stateService.restoreLinkToken(token, ticket, remaining);
            audit(ticket.getTenantId(), "sso.upstream_link", AuditResult.FAILURE,
                    ErrorCode.BAD_CREDENTIALS.equals(e.getErrorCode()) ? AuditSeverity.INFO : AuditSeverity.WARN,
                    null, null, request.getUsername(), ip, userAgent,
                    detail("idpCode", ticket.getIdpCode(), "attempts", attempts + 1),
                    e.getErrorCode().name(), e.getMessage());
            return FederationOutcome.html(200, FederationHtmlPages.claimPage(ticket.getIdpName(),
                    ticket.getProviderType(), ticket.getDisplayName(), ticket.getEmail(), token,
                    e.getMessage(), MAX_CLAIM_ATTEMPTS - attempts - 1));
        } catch (RuntimeException e) {
            log.error("[federation] 账号认领异常(idpCode={})", ticket.getIdpCode(), e);
            clearLinkTokenCookie(response, http.isSecure());
            return FederationOutcome.html(500, FederationHtmlPages.error("账号认领失败",
                    "系统在处理认领请求时出错，请稍后重试；若持续出现请联系管理员。",
                    FederationHtmlPages.safeMessage(e)));
        }
    }

    private FederationOutcome finishClaim(LinkTicket ticket, LinkAccountRequest request,
                                          String ip, String userAgent,
                                          HttpServletRequest http, HttpServletResponse response) {
        TenantResolver.TenantInfo tenant = tenantResolver.resolveById(ticket.getTenantId())
                .orElseThrow(() -> new BizException(ErrorCode.TENANT_NOT_FOUND, "租户不存在"));
        if (!tenant.isActive()) {
            throw new BizException(ErrorCode.OPERATION_NOT_ALLOWED, "租户已停用，无法登录");
        }
        UpstreamIdpEntity idp = idpService.requireActiveByCode(tenant.id(), ticket.getIdpCode());

        Optional<UserPrincipal> found = userDirectory.findByLoginId(tenant.id(), request.getUsername().trim());
        if (found.isEmpty()) {
            throw new BizException(ErrorCode.BAD_CREDENTIALS, "用户名或口令不正确");
        }
        UserPrincipal principal = found.get();
        Long userId = principal.getId();
        // 口令错误与账号不存在返回相同文案：认领页匿名可达，任何差异都是账号枚举信号
        if (!passwordService.verifyPassword(tenant.id(), userId, request.getPassword())) {
            throw new BizException(ErrorCode.BAD_CREDENTIALS, "用户名或口令不正确");
        }
        assertUsable(tenant.id(), userId, ip, userAgent);

        // 该上游身份可能已关联到其它账号
        String linkKey = hasText(ticket.getUnionId()) ? ticket.getUnionId().trim()
                : ticket.getExternalId() == null ? null : ticket.getExternalId().trim();
        UserLinkEntity clash = userLinkService.findAnyStatus(tenant.id(), idp.getId(), linkKey);
        if (clash != null && !userId.equals(clash.getUserId())) {
            throw new BizException(ErrorCode.ACCOUNT_LINK_FORBIDDEN,
                    "这个上游身份已经关联到另一个平台账号，不能重复认领；如需变更请联系管理员");
        }

        userLinkService.bind(tenant.id(), userId, idp.getId(), idp.getType(), ticket.getExternalId(),
                ticket.getUnionId(), ticket.getDisplayName(), ticket.getEmail(), ticket.getAvatar(),
                null, UserLinkService.BIND_MANUAL);
        if (clash == null) {
            grantDefaultRoles(tenant.id(), userId, idp.getDefaultRoles());
        }
        DeviceService.DeviceSnapshot device = deviceService.observe(tenant.id(), userId, null, userAgent, ip, null);
        if (device.isBlocked()) {
            throw new BizException(ErrorCode.FORBIDDEN, "当前设备已被管理员封禁，无法登录");
        }
        idpService.touchLastUsed(idp.getId());

        String fingerprint = DeviceService.deriveFingerprint(null, userAgent, ip);
        TenantContext.runAs(tenant.id(), false, () -> loginOrchestrator.completeExternalLogin(
                tenant.id(), userId, "UPSTREAM_" + idp.getType().trim().toUpperCase(Locale.ROOT),
                null, ip, userAgent, fingerprint, http, response));
        audit(tenant.id(), "sso.upstream_link", AuditResult.SUCCESS, AuditSeverity.INFO,
                idp, userId, principal.getUsername(), ip, userAgent,
                detail("linkKey", linkKey, "bindMode", UserLinkService.BIND_MANUAL), null, null);
        return FederationOutcome.redirect(hasText(ticket.getRedirect())
                ? ticket.getRedirect() : FederationRedirectGuard.DEFAULT_REDIRECT);
    }

    // ============================== 账号解析与落地 ==============================

    /**
     * 按已验证邮箱匹配本地账号。
     *
     * <p>{@code emailVerified=false} 时一律返回 null：任何人都能在任意上游注册别人的邮箱，
     * 用未验证邮箱做自动关联会开放账号接管路径。</p>
     */
    private Long matchByVerifiedEmail(long tenantId, UpstreamIdpEntity idp, ProviderUserInfo info) {
        if (!hasText(info.getEmail())) {
            return null;
        }
        String email = info.getEmail().trim();
        // 上游断言已验证 → 信任
        // 未断言，但邮箱域名在管理员显式登记的可信域内（如企业自有域）→ 也信任
        if (!info.isEmailVerified() && !isTrustedEmailDomain(idp, email)) {
            return null;
        }
        return userDirectory.findByEmail(tenantId, email)
                .map(UserPrincipal::getId)
                .orElse(null);
    }

    /**
     * 按上游断言已验证的手机号匹配本地账号。邮箱匹配不上时的第二条路径。
     *
     * <p><b>只认上游自己断言的 {@code phone_number_verified}（OIDC 标准声明）。</b>
     * 没有这个断言就一律返回 null，与 {@link #matchByVerifiedEmail} 对 {@code emailVerified}
     * 的口径完全一致：任何人都能在上游填别人的手机号，用未验证手机号做自动关联会开放账号接管路径，
     * 手机号还额外受 SIM 换卡与号码回收影响。</p>
     *
     * <p>刻意<b>不</b>提供「可信手机号段」这类管理员白名单：邮箱域名是组织自有资产，
     * 登记 {@code .company.com} 即信任整个域；手机号段不属于任何组织，
     * 登记号段等于信任运营商分配给陌生人的号码。</p>
     *
     * <p>比对用 {@link ContactChannels#normalizeOrNull} 归一后精确相等，与同步引擎
     * {@code MatchKeyResolver} 的 mobile 匹配键同一口径。上游给 E.164（{@code +86138...}）
     * 而本地存的是国内号码时会匹配不上：这属于<b>漏配</b>，会落到认领或建号，不会误配。
     * 不做去国家码的推断，推断错误会把两个人的账号关联起来。</p>
     *
     * <p>包可见同 {@link #applyOrgLanding}：信任判据是账号接管的边界，必须能被同包测试直接穷举，
     * 而不必构造整条回调链路（state、nonce、适配器、设备、会话）。</p>
     */
    Long matchByVerifiedMobile(long tenantId, ProviderUserInfo info) {
        if (!hasText(info.getPhone()) || !isPhoneVerified(info)) {
            return null;
        }
        String mobile = ContactChannels.normalizeOrNull(ContactChannels.MOBILE, info.getPhone());
        if (mobile == null) {
            return null;
        }
        return userDirectory.findByMobile(tenantId, mobile)
                .map(UserPrincipal::getId)
                .orElse(null);
    }

    /**
     * 上游是否断言手机号已验证。读 {@code rawClaims} 而不是给 {@link ProviderUserInfo} 加字段：
     * 这个声明只有 OIDC 系上游会发，其余适配器的返回体里没有它，加一个恒为 false 的字段
     * 会误示所有上游都支持手机号匹配。
     *
     * <p>布尔与字符串 {@code "true"} 都认：JSON 反序列化后可能是 Boolean，
     * 也可能因为上游把它写成字符串而是 String。其余形状（{@code "1"}、{@code 1}、null）一律不认 ——
     * 这是账号关联的信任判据，只接受明确的真。</p>
     */
    private static boolean isPhoneVerified(ProviderUserInfo info) {
        Map<String, Object> claims = info.getRawClaims();
        if (claims == null) {
            return false;
        }
        Object raw = claims.get("phone_number_verified");
        if (raw instanceof Boolean flag) {
            return flag;
        }
        return raw instanceof String text && "true".equalsIgnoreCase(text.trim());
    }

    /**
     * 上游带来的联系方式是否已经属于本租户的某个本地账号。
     *
     * <p>为真时既不能自动关联（上游没断言已验证），也不能自动建号（{@code UserService.checkContactUnique}
     * 会拒），于是改走口令认领让用户自己证明归属。邮箱与手机号都查：只查邮箱时，
     * 「邮箱是新的、手机号是别人的」的上游身份仍会在建号时被「手机号已被占用」拒绝。</p>
     *
     * <p>包可见同 {@link #matchByVerifiedMobile}。</p>
     */
    boolean contactOwnedByAnotherAccount(long tenantId, ProviderUserInfo info) {
        if (hasText(info.getEmail())
                && userDirectory.findByEmail(tenantId, info.getEmail().trim()).isPresent()) {
            return true;
        }
        if (!hasText(info.getPhone())) {
            return false;
        }
        String mobile = ContactChannels.normalizeOrNull(ContactChannels.MOBILE, info.getPhone());
        return mobile != null && userDirectory.findByMobile(tenantId, mobile).isPresent();
    }

    /**
     * 上游邮箱的域名是否落在管理员为这个 IDP 显式登记的可信域里。
     *
     * <p>匹配规则（大小写不敏感）：</p>
     * <ul>
     *   <li>配置项以 {@code .} 开头（如 {@code .company.com}）→ 匹配该域本身及其所有子域；</li>
     *   <li>否则（如 {@code company.com}）→ 只精确匹配该域本身。</li>
     * </ul>
     *
     * <p>白名单为空、邮箱非法（无 {@code @} 或域名为空）一律返回 false，即维持「不信任」的安全默认。</p>
     */
    private boolean isTrustedEmailDomain(UpstreamIdpEntity idp, String email) {
        String configured = idp.getTrustedEmailDomains();
        if (!hasText(configured) || !hasText(email)) {
            return false;
        }
        int at = email.lastIndexOf('@');
        if (at < 0 || at == email.length() - 1) {
            return false;
        }
        String host = email.substring(at + 1).trim().toLowerCase(Locale.ROOT);
        if (host.isEmpty()) {
            return false;
        }
        for (String raw : configured.split(",")) {
            String domain = raw == null ? "" : raw.trim().toLowerCase(Locale.ROOT);
            if (domain.isEmpty()) {
                continue;
            }
            boolean includeSubdomains = domain.charAt(0) == '.';
            if (includeSubdomains) {
                domain = domain.substring(1);
            }
            if (domain.isEmpty()) {
                continue;
            }
            if (host.equals(domain) || (includeSubdomains && host.endsWith("." + domain))) {
                return true;
            }
        }
        return false;
    }

    /** 首次登录自动建号。不设口令：这个账号的唯一登录方式就是刚建立的这条上游关联。 */
    private Long provision(long tenantId, UpstreamIdpEntity idp, ProviderUserInfo info,
                           String ip, String userAgent) {
        // 上游给的邮箱若已属于某个本地账号，建号会被 checkContactUnique 拒；换用户名重试没有意义。
        // 正常路径已在 callback 里改走口令认领，此处只覆盖预检与建号之间的竞态。
        assertProvisionable(tenantId, idp, info);
        // 建号时直接把人挂到他在上游所属的组织：先以人工域落一个落地根、再补一行 FEDERATION，
        // 那行的人工来源会永久保留，同一上游后续按域移出部门时删不掉它
        OrgLanding landing = provisionLanding(tenantId, idp, info);
        String base = sanitizeUsername(firstNonBlank(info.getUsername(), localPartOf(info.getEmail()),
                idp.getType().trim().toLowerCase(Locale.ROOT) + "." + info.linkKey()));
        for (int attempt = 0; attempt < MAX_USERNAME_TRIES; attempt++) {
            String candidate = attempt == 0 ? base : withSuffix(base, attempt);
            if (userService.findByUsername(tenantId, candidate) != null) {
                continue;
            }
            UserCreateRequest create = new UserCreateRequest();
            create.setUsername(candidate);
            create.setEmail(emptyToNull(info.getEmail()));
            create.setMobile(emptyToNull(info.getPhone()));
            create.setNickname(emptyToNull(info.getDisplayName()));
            create.setDisplayName(emptyToNull(info.getDisplayName()));
            // 与 JIT 刷新的口径对齐：上游只有一个姓名来源，三列都写，否则控制台的
            // 「真实姓名」列在自动建号后一直是空的
            create.setRealName(emptyToNull(info.getDisplayName()));
            create.setAvatar(emptyToNull(info.getAvatar()));
            create.setPrimaryOrgId(landing.resolved() ? landing.orgIds().get(0) : idp.getTargetOrgId());
            if (landing.resolved()) {
                create.setOrgIds(landing.orgIds());
            }
            // 必须是 ACTIVE：PENDING_ACTIVATION 会被紧接着的 assertUsable 拒绝，建出无法登录的账号
            create.setStatus(UserStatusFlow.ACTIVE);
            create.setUserType("EMPLOYEE");
            create.setMustChangePassword(false);
            create.setRemark("由上游「" + idp.getName() + "」首次登录自动创建");
            try {
                Long userId = landing.resolved()
                        ? userService.createWithOrgOrigin(tenantId, create,
                                UserWritePort.originOfFederation(idp.getId()))
                        : userService.create(tenantId, create);
                log.info("[federation] 上游首次登录自动建号: tenantId={} userId={} username={} idp={}",
                        tenantId, userId, candidate, idp.getCode());
                if (!UpstreamIdpService.LANDING_OFF.equals(landingModeOf(idp))) {
                    // 建号时把部门写进了那一行本身（而不是建完再对齐），所以这里得自己记一次结论：
                    // 解出来了才算 landedFromClaim，否则真正生效的只是 targetOrgId 那个默认值
                    boolean landedFromClaim = landing.resolved();
                    auditOrgLanding(tenantId, userId, idp, landingModeOf(idp), landing,
                            landedFromClaim ? null : idp.getTargetOrgId(), landedFromClaim, ip, userAgent);
                }
                return userId;
            } catch (BizException e) {
                // 邮箱/手机号/用户名冲突都报 USER_EXISTS；用户名冲突可换候选重试，联系方式冲突换名无效
                if (ErrorCode.USER_EXISTS.equals(e.getErrorCode()) && attempt + 1 < MAX_USERNAME_TRIES) {
                    continue;
                }
                throw e;
            }
        }
        throw new BizException(ErrorCode.CONFLICT,
                "自动建号失败：无法为该上游身份生成一个未被占用的用户名，请联系管理员手工建号后再关联");
    }

    /**
     * 建号阶段是否写落地组织：只有 {@code FIRST_ONLY}（本次写完）与 {@code FOLLOW}
     * （建号时一并写，比建完再对齐少一轮写入）会去解析；其余模式不碰。
     * 解析失败不打断建号：先落在落地根，下一轮登录再纠正。
     */
    private OrgLanding provisionLanding(long tenantId, UpstreamIdpEntity idp, ProviderUserInfo info) {
        String mode = landingModeOf(idp);
        if (!UpstreamIdpService.LANDING_FIRST_ONLY.equals(mode)
                && !UpstreamIdpService.LANDING_FOLLOW.equals(mode)) {
            return OrgLanding.NONE;
        }
        try {
            return resolveLandingOrgIds(tenantId, idp, info);
        } catch (RuntimeException e) {
            log.warn("[federation] 建号阶段组织落地解析失败(不影响建号): idp={} err={}",
                    idp.getCode(), e.toString());
            return OrgLanding.NONE;
        }
    }

    /**
     * 自动建号的最后一道预检：上游返回的联系方式已经属于某个本地账号。
     *
     * <p>正常路径上这一条已经被 {@link #contactOwnedByAnotherAccount} 提前拦下并改走口令认领，
     * 所以这里只剩竞态：预检与建号之间有人用同一个联系方式注册了账号。保留这道检查是为了
     * 给出可操作的提示，而不是 {@code UserService.checkContactUnique} 的「邮箱已被占用」。</p>
     *
     * <p>拦下来的真实原因是 {@code UserService.checkContactUnique} 的应用层唯一性校验，
     * <b>不是</b>数据库唯一键 —— {@code nxi_user} 上 email / mobile 只有普通索引
     * （{@code idx_user_email} / {@code idx_user_mobile}），没有唯一键。</p>
     */
    private void assertProvisionable(long tenantId, UpstreamIdpEntity idp, ProviderUserInfo info) {
        if (!hasText(info.getEmail())) {
            return;
        }
        Optional<UserPrincipal> existing = userDirectory.findByEmail(tenantId, info.getEmail().trim());
        if (existing.isEmpty()) {
            return;
        }
        throw new BizException(ErrorCode.ACCOUNT_LINK_FORBIDDEN,
                "上游返回的邮箱 " + info.getEmail().trim() + " 已对应平台账号「"
                        + existing.get().getUsername() + "」，但上游「" + idp.getName()
                        + "」没有声明该邮箱已验证，出于防止账号接管的考虑既不能自动关联、也不能自动建号。"
                        + "请回到登录页重新发起上游登录，在账号认领页用该账号的平台口令证明归属，"
                        + "或让管理员在「账号关联」中手动建立关联。");
    }

    /**
     * 每次登录用上游属性刷新本地资料。
     *
     * <p><b>刻意不传 {@code governedFields}</b>，于是这条路径永远不会清空任何本地列 —— 与身份源同步相反。</p>
     *
     * <p>两者的证据强度不同。身份源同步有字段映射规则：规则声明了 {@code mobile}，
     * 连接器就去源库取了那一列，取回空值才能断定「源侧已删除」。JIT 刷新没有这层结构：
     * 断言里少了 {@code phone_number} 可能是上游没申请该 scope、换了 claim 名，或该 IdP 从不返回电话。
     * 用这种缺失覆盖本地已验证的手机号，会导致用户收不到找回口令与登录验证码，
     * 且难以定位到上游 IdP 的 scope 配置。</p>
     *
     * <p>{@code UserService.clearableFromSource} 见到 {@code governedFields} 为空就返回空集合，
     * 于是一律按「源没提」处理。下面那几个 {@code emptyToNull} 因此只有「有值才覆盖」的语义，
     * 没有「空值就清空」的语义。</p>
     */
    private void refreshFromUpstream(long tenantId, UpstreamIdpEntity idp, Long userId, ProviderUserInfo info) {
        // 上游只有一个姓名来源，落三列：控制台列表/详情读 realName，
        // nickname/displayName 用于导航头像与下拉展示。
        String displayName = emptyToNull(info.getDisplayName());
        // 邮箱是找回口令的收件地址，只有「上游断言已验证」或「域名在管理员显式登记的可信域里」
        // 才覆盖，与 matchByVerifiedEmail 同一口径。两处分叉会出现
        // 「能用该邮箱关联账号、却不能把它刷到账号上」的不一致。
        String email = canTrustUpstreamEmail(idp, info) ? emptyToNull(info.getEmail()) : null;
        String mobile = emptyToNull(info.getPhone());
        String avatar = emptyToNull(info.getAvatar());
        try {
            UserEntity current = userService.requireUser(tenantId, userId);
            // 只提交真正变了的列，全都没变就整条跳过：否则每次登录都产生一次 UPDATE、
            // 一条「资料已被同步更新」审计和一个 USER_UPDATED 事件，
            // 审计里全是重复的 user.sync_updated，看不出哪次登录真的改了什么。
            UserWritePort.UserUpsertRequest request = UserWritePort.UserUpsertRequest.builder()
                    .tenantId(tenantId)
                    .existingUserId(userId)
                    .email(isChanged(email, current.getEmail()) ? email : null)
                    .mobile(isChanged(mobile, current.getMobile()) ? mobile : null)
                    .nickname(isChanged(displayName, current.getNickname()) ? displayName : null)
                    .displayName(isChanged(displayName, current.getDisplayName()) ? displayName : null)
                    .realName(isChanged(displayName, current.getRealName()) ? displayName : null)
                    .avatar(isChanged(avatar, current.getAvatar()) ? avatar : null)
                    .conflictStrategy("FIELD_MERGE")
                    .mergeFields(JIT_MERGE_FIELDS)
                    .operator("federation")
                    .build();
            if (request.getEmail() == null && request.getMobile() == null
                    && request.getNickname() == null && request.getDisplayName() == null
                    && request.getRealName() == null && request.getAvatar() == null) {
                log.debug("[federation] JIT 资料无变化，跳过写入 tenantId={} userId={}", tenantId, userId);
                return;
            }
            userService.upsertFromSource(request);
        } catch (RuntimeException e) {
            // 刷新失败不阻断登录：身份已在上游验过，资料同步失败只是数据陈旧
            log.warn("[federation] JIT 属性刷新失败(不影响本次登录): tenantId={} userId={} err={}",
                    tenantId, userId, e.getMessage());
        }
    }

    /**
     * 上游值是否需要写库。上游为 null 一律不写（见上面 governedFields 的说明），
     * 所以它永远不算「变化」，否则从不返回手机号的 IdP 每次登录都会被当成改动。
     */
    private static boolean isChanged(String upstream, String local) {
        if (upstream == null) {
            return false;
        }
        String left = upstream.trim();
        String right = local == null ? null : local.trim();
        return !left.equals(right);
    }

    /**
     * 上游给的邮箱能不能拿来覆盖本地邮箱。
     *
     * <p>两个可信来源，缺一不可：上游断言 {@code email_verified=true}，或邮箱域名命中管理员
     * 为这个 IdP 登记的 {@code trustedEmailDomains}。这与 {@link #matchByVerifiedEmail}
     * 的判定完全一致 —— 那里拿它决定「能不能自动关联到已有账号」，这里拿它决定
     * 「能不能改写这个账号的找回口令收件地址」，性质相同，不另设一套判定。</p>
     */
    private boolean canTrustUpstreamEmail(UpstreamIdpEntity idp, ProviderUserInfo info) {
        return info.isEmailVerified() || isTrustedEmailDomain(idp, info.getEmail());
    }

    /** 自动建号或首次关联时授予上游配置的默认角色。 */
    private void grantDefaultRoles(long tenantId, Long userId, String defaultRoles) {
        for (String token : SubjectTypes.splitTokens(defaultRoles)) {
            Long roleId = SubjectTypes.parseId(token);
            if (roleId == null) {
                roleId = authorizationQueryPort.findRoleId(tenantId, token).orElse(null);
            }
            if (roleId == null) {
                log.warn("[federation] 默认角色不存在，已跳过: tenantId={} role={}", tenantId, token);
                continue;
            }
            try {
                authorizationQueryPort.grantRole(tenantId, SubjectTypes.USER, userId, roleId, null,
                        "FEDERATION_JIT", "federation");
            } catch (BizException e) {
                // 互斥角色冲突不打断登录：认证已完成，缺一个角色的影响小于登录失败
                log.warn("[federation] 默认角色授予失败，已跳过: tenantId={} userId={} role={} err={}",
                        tenantId, userId, token, e.getMessage());
            }
        }
    }

    /**
     * 属性映射：把上游 claim 按管理员配置的点路径覆盖到归一化身份上。
     *
     * <p>{@code externalId}/{@code unionId}/{@code emailVerified} 三个键刻意不可映射——
     * 前两个是关联主键，改动会把上游身份指向另一个人；
     * {@code emailVerified} 是自动关联的唯一信任来源，让映射能把它设成 true，
     * 一次配置失误就能打开账号接管。</p>
     *
     * <p>同理，一旦映射改写了 {@code email}，就把 {@code emailVerified} 降回 false：
     * 适配器验证过的是它自己取到的那个邮箱，不是映射换上的这个。</p>
     */
    private ProviderUserInfo applyAttributeMapping(ProviderUserInfo info, Map<String, String> mapping) {
        if (mapping == null || mapping.isEmpty() || info.getRawClaims() == null || info.getRawClaims().isEmpty()) {
            return info;
        }
        ProviderUserInfo.ProviderUserInfoBuilder builder = ProviderUserInfo.builder()
                .externalId(info.getExternalId())
                .unionId(info.getUnionId())
                .username(info.getUsername())
                .email(info.getEmail())
                .emailVerified(info.isEmailVerified())
                .phone(info.getPhone())
                .displayName(info.getDisplayName())
                .avatar(info.getAvatar())
                .rawClaims(info.getRawClaims());
        boolean changed = false;
        boolean emailRemapped = false;
        for (Map.Entry<String, String> entry : mapping.entrySet()) {
            String field = entry.getKey() == null ? "" : entry.getKey().trim();
            String text = scalarText(AbstractProviderAdapter.resolvePath(info.getRawClaims(), entry.getValue()));
            if (text == null || text.isEmpty()) {
                continue;
            }
            switch (field) {
                case "username" -> {
                    builder.username(text);
                    changed = true;
                }
                case "email" -> {
                    builder.email(text);
                    emailRemapped = true;
                    changed = true;
                }
                case "mobile", "phone" -> {
                    builder.phone(text);
                    changed = true;
                }
                case "displayName" -> {
                    builder.displayName(text);
                    changed = true;
                }
                case "avatar" -> {
                    builder.avatar(text);
                    changed = true;
                }
                case "externalId", "unionId", "emailVerified" -> log.debug(
                        "[federation] 属性映射忽略不可映射字段 {}: 它是关联主键或信任标记，改配置不会生效", field);
                default -> log.debug("[federation] 属性映射忽略未知 IAM 字段: {}", field);
            }
        }
        if (!changed) {
            return info;
        }
        if (emailRemapped && info.isEmailVerified()) {
            builder.emailVerified(false);
        }
        return builder.build();
    }

    // ============================== 组织落地 ==============================

    /**
     * 部门 claim 的解析结果。
     *
     * @param orgIds         解析出的本地组织，顺序即 claim 里的顺序（第一个当主组织候选）
     * @param unresolvedKeys 上游给了标识但本地查不到的那些 —— 只进审计，不参与写入
     */
    private record OrgLanding(List<Long> orgIds, List<String> unresolvedKeys) {

        private static final OrgLanding NONE = new OrgLanding(List.of(), List.of());

        boolean resolved() {
            return !orgIds.isEmpty();
        }

        /** 本轮上游确实给出了部门 claim（哪怕本地一个都没解出来），与「没带这个 claim」不同。 */
        boolean hasEvidence() {
            return !orgIds.isEmpty() || !unresolvedKeys.isEmpty();
        }
    }

    /**
     * 按上游 IdP 配置的落地模式，把这个人的部门归属对齐到他在上游所属的组织。
     *
     * <p><b>任何异常都不打断登录</b>：身份已在上游验过，部门挂错或没挂上属于数据问题，
     * 影响小于登录失败。因此不把异常冒到回调链路，只记日志与审计。</p>
     *
     * <p>四种模式在这里各停在哪儿（建号阶段的那一半在 {@link #provision}）：</p>
     * <ul>
     *   <li>{@code OFF}（存量默认）—— 一行归属都不动；</li>
     *   <li>{@code FIRST_ONLY} —— 只在首次建号时写入，此后不再改这个人的归属，
     *       管理员可能已在控制台调整过，上游不覆盖；</li>
     *   <li>{@code FOLLOW} —— 每次登录都在 {@code FEDERATION:{idpId}} 这个来源域内对齐，
     *       但<b>不主张主组织</b>：主组织是本地管理数据，上游只提供部门成员关系，
     *       主张主组织会覆盖管理员手工指定的值；</li>
     *   <li>{@code PRIMARY_ONLY} —— 只改主指针，而且只有当解析出的组织已经是这个人的归属时才改；
     *       它无权新增归属。</li>
     * </ul>
     *
     * <p>解析不出时的回落：本轮没有任何证据（claim 缺失）就不动任何行；
     * 上游给了标识但本地解不出时回落到 {@code targetOrgId}，并把解不出的标识记进审计，
     * 否则只能观察到「配了落地但人还在根部门」，细节只在日志里。</p>
     *
     * <p>包可见是刻意的：让同包测试能直接跑这一个方法，而不必把整条回调链路（state、令牌、
     * 设备、登录编排）都搭起来（先例 {@code UserService.CLEARABLE_FIELD_BY_HEADER}）。</p>
     */
    void applyOrgLanding(long tenantId, Long userId, UpstreamIdpEntity idp, ProviderUserInfo info,
                         boolean provisioned, String ip, String userAgent) {
        String mode = landingModeOf(idp);
        if (UpstreamIdpService.LANDING_OFF.equals(mode)
                || UpstreamIdpService.LANDING_FIRST_ONLY.equals(mode)
                || (provisioned && !UpstreamIdpService.LANDING_PRIMARY_ONLY.equals(mode))) {
            // FIRST_ONLY 已经在建号那一趟写完了；刚建的号再对齐一次只是把同一批行删了重插
            return;
        }
        OrgLanding landing;
        try {
            landing = resolveLandingOrgIds(tenantId, idp, info);
        } catch (RuntimeException e) {
            log.warn("[federation] 组织落地解析失败(不影响本次登录): idp={} userId={} err={}",
                    idp.getCode(), userId, e.toString());
            return;
        }
        try {
            if (UpstreamIdpService.LANDING_PRIMARY_ONLY.equals(mode)) {
                applyPrimaryOrgLanding(tenantId, userId, idp, landing);
                return;
            }
            if (!landing.resolved()) {
                if (landing.unresolvedKeys().isEmpty() || idp.getTargetOrgId() == null) {
                    // 要么本轮没有证据，要么回落目标也没配，两种都不碰现有归属
                    auditOrgLanding(tenantId, userId, idp, mode, landing, null, false, ip, userAgent);
                    return;
                }
                boolean changed = userService.alignOrgsOfOrigin(tenantId, userId, List.of(idp.getTargetOrgId()),
                        idp.getTargetOrgId(), UserWritePort.originOfFederation(idp.getId()), false);
                publishOrgLanding(tenantId, userId, idp, List.of(idp.getTargetOrgId()), changed);
                auditOrgLanding(tenantId, userId, idp, mode, landing, idp.getTargetOrgId(), false, ip, userAgent);
                return;
            }
            boolean changed = userService.alignOrgsOfOrigin(tenantId, userId, landing.orgIds(), landing.orgIds().get(0),
                    UserWritePort.originOfFederation(idp.getId()), false);
            publishOrgLanding(tenantId, userId, idp, landing.orgIds(), changed);
            auditOrgLanding(tenantId, userId, idp, mode, landing, null, true, ip, userAgent);
        } catch (RuntimeException e) {
            // 写入失败同样不打断登录：保留原部门归属优于登录失败
            log.warn("[federation] 组织落地写入失败(不影响本次登录): idp={} userId={} err={}",
                    idp.getCode(), userId, e.toString());
        }
    }

    /**
     * 归属真的变了才发事件。
     *
     * <p>组织也是授权主体，换部门等于换了一组有效角色，下游（Webhook / SCIM 出站 / 应用开通）
     * 必须知道。但这条路径每次上游登录都会走一遍，无条件发 {@code user.updated} 相当于
     * 每次登录给所有下游推一遍全量，所以以 {@code alignOrgsOfOrigin} 的增删结果为准。</p>
     *
     * <p>沿用 {@code user.updated} 而不新造事件类型：订阅方按事件名筛选，
     * 新类型对所有存量订阅不可见。</p>
     */
    private void publishOrgLanding(Long tenantId, Long userId, UpstreamIdpEntity idp,
                                   List<Long> orgIds, boolean changed) {
        if (!changed) {
            return;
        }
        eventPublisher.publish(IdentityEvent.of(IdentityEvents.USER_UPDATED, tenantId)
                .with("userId", userId)
                .with("orgIds", orgIds)
                .with("source", "federation")
                .with("idp", idp.getCode()));
    }

    /** {@code PRIMARY_ONLY}：只在这个人已经属于那个组织时，把主指针改指过去。 */
    private void applyPrimaryOrgLanding(long tenantId, Long userId, UpstreamIdpEntity idp, OrgLanding landing) {
        String mode = landingModeOf(idp);
        for (Long orgId : landing.orgIds()) {
            if (userService.setPrimaryOrgIfMember(tenantId, userId, orgId)) {
                auditOrgLanding(tenantId, userId, idp, mode, landing, orgId, true, null, null);
                return;
            }
        }
        // 主指针留在原处，只记录「没落地成功」
        auditOrgLanding(tenantId, userId, idp, mode, landing, null, false, null, null);
    }

    /**
     * 把上游声明的部门标识解析成本地组织 ID。
     *
     * <p>只走一条路：按 {@code orgSourceId} 那一跳身份源的 {@code external_id} 反查
     * （走 {@code idx_org_external}，因此不需要任何新索引）。这是唯一有权威来源的匹配 ——
     * 那些组织本来就是同步建立的，{@code external_id} 就是上游给的那个部门号。</p>
     *
     * <p>名称匹配默认不做：真实企业里同名部门很常见，猜错会把人挂进其它部门且难以察觉。
     * 两种 id 不同源由配置里的 {@code orgSourceId} 解决。</p>
     */
    private OrgLanding resolveLandingOrgIds(long tenantId, UpstreamIdpEntity idp, ProviderUserInfo info) {
        String path = idp.getOrgClaimPath();
        if (path == null || path.isBlank() || info.getRawClaims() == null || info.getRawClaims().isEmpty()) {
            return OrgLanding.NONE;
        }
        List<String> keys = claimValues(AbstractProviderAdapter.resolvePath(info.getRawClaims(), path));
        if (keys.isEmpty()) {
            return OrgLanding.NONE;
        }
        List<Long> orgIds = new ArrayList<>();
        List<String> missed = new ArrayList<>();
        for (String key : keys) {
            Optional<Long> orgId = orgService.findIdByExternal(tenantId, idp.getOrgSourceId(), key);
            if (orgId.isPresent() && !orgIds.contains(orgId.get())) {
                orgIds.add(orgId.get());
            } else if (orgId.isEmpty()) {
                missed.add(key);
            }
        }
        return new OrgLanding(List.copyOf(orgIds), List.copyOf(missed));
    }

    /** 落地模式取值，空一律按 {@code OFF}，保证未配置落地模式的存量上游行为不变。 */
    private static String landingModeOf(UpstreamIdpEntity idp) {
        String mode = idp.getOrgLandingMode();
        return mode == null || mode.isBlank() ? UpstreamIdpService.LANDING_OFF : mode.trim().toUpperCase(Locale.ROOT);
    }

    /**
     * 组织落地只记结论，不记 claim 原文（部门号可能是敏感编码，而审计是全租户可查的）。
     *
     * <p>severity 的判据是「上游给出了 claim，而本轮没按它写进任何一个组织」（WARN）：
     * {@code landedFromClaim} 必须由调用方给出，不能在这里反推——回落分支也写了组织，
     * 但写的是 {@code targetOrgId} 默认值，属于「配置生效、数据没动」的静默失效；
     * 正常对齐即使只解出一个组织也是成功，只看 landing 无法区分两者。
     * 本轮没带这个 claim（没有证据）记 INFO，不算错。</p>
     */
    private void auditOrgLanding(long tenantId, Long userId, UpstreamIdpEntity idp, String mode,
                                 OrgLanding landing, Long appliedOrgId, boolean landedFromClaim,
                                 String ip, String userAgent) {
        boolean silentMiss = landing.hasEvidence() && !landedFromClaim;
        audit(tenantId, "sso.upstream_org_landing", AuditResult.SUCCESS,
                silentMiss ? AuditSeverity.WARN : AuditSeverity.INFO,
                idp, userId, usernameOf(tenantId, userId), ip, userAgent,
                detail("mode", mode,
                        "claimPath", idp.getOrgClaimPath(),
                        "orgSourceId", idp.getOrgSourceId(),
                        "landedOrgIds", landing.orgIds().isEmpty() ? null : landing.orgIds(),
                        "unresolvedKeys", landing.unresolvedKeys().isEmpty() ? null : landing.unresolvedKeys(),
                        "appliedOrgId", appliedOrgId,
                        "silentMiss", silentMiss ? Boolean.TRUE : null),
                null, null);
    }

    /**
     * 把一个 claim 值读成标量文本。
     *
     * <p>避免数组被拍平：上游常把部门号、多邮箱写成 {@code ["a","b"]}，
     * 直接 {@code String.valueOf(value)} 会把 {@code List} 拍成 {@code "[a, b]"} 单个字符串。
     * 拍平到 {@code email} 会把非法邮箱写进找回口令的收件地址，
     * 拍平到 {@code username} 会建出带方括号的用户名。</p>
     *
     * <p>数组只取第一个非空标量：属性映射的目标字段全部是单值列，取多个没有存放位置。
     * 多值语义只在 {@link #claimValues} 那条组织落地路径上需要（一个人可以属多个部门）。
     * Map 返回 {@code null}：对象不是一个标识，把它拍成 {@code "{a=1}"} 写进任何列都是脏数据。</p>
     *
     * <p>包可见同 {@link #applyOrgLanding}：使同包测试能直接覆盖这两份读值规则。</p>
     */
    static String scalarText(Object value) {
        if (value == null || value instanceof Map<?, ?>) {
            return null;
        }
        if (value instanceof Collection<?> || value instanceof Object[]) {
            List<String> values = claimValues(value);
            return values.isEmpty() ? null : values.get(0);
        }
        String text = String.valueOf(value).trim();
        return text.isEmpty() ? null : text;
    }

    /**
     * 把一个 claim 值读成多个标识：数组、嵌套数组、{@code Object[]}，以及 {@code "1,2,3"}
     * 这种把多个部门写进一个字符串的形态都接受；去空去重，上限 {@value #MAX_CLAIM_VALUES}。
     *
     * <p>接受逗号分隔串是权衡：部门号内含逗号在真实目录里几乎不存在，
     * 而用单个字符串字段承载多个部门很常见，因此优先兼容后者。</p>
     */
    static List<String> claimValues(Object value) {
        List<String> out = new ArrayList<>();
        collectClaimValues(value, out);
        return out;
    }

    private static void collectClaimValues(Object value, List<String> out) {
        if (out.size() >= MAX_CLAIM_VALUES) {
            return;
        }
        if (value instanceof Collection<?> collection) {
            for (Object item : collection) {
                collectClaimValues(item, out);
            }
        } else if (value instanceof Object[] array) {
            for (Object item : array) {
                collectClaimValues(item, out);
            }
        } else if (value instanceof String || value instanceof Number || value instanceof Boolean) {
            for (String part : String.valueOf(value).split(",")) {
                String token = part.trim();
                if (!token.isEmpty() && !out.contains(token)) {
                    out.add(token);
                }
            }
        }
        // Map 与其它类型不是标识，直接跳过
    }

    private void assertUsable(long tenantId, Long userId, String ip, String userAgent) {
        UserEntity entity;
        try {
            entity = userService.requireUser(tenantId, userId);
        } catch (BizException e) {
            throw new BizException(ErrorCode.USER_NOT_FOUND, "关联的平台账号已不存在，请联系管理员");
        }
        ErrorCode error = switch (entity.getStatus() == null ? "" : entity.getStatus()) {
            case UserStatusFlow.ACTIVE -> null;
            // 与口令登录同一条规则：LOCKED 交给下面的 isLocked() 判。有时限的自动锁定到点要放行，
            // 否则联邦登录会永久拒绝锁定期已过的账号
            case UserStatusFlow.LOCKED -> null;
            case UserStatusFlow.SUSPENDED -> ErrorCode.ACCOUNT_SUSPENDED;
            case "PENDING_ACTIVATION", "PENDING" -> ErrorCode.ACCOUNT_NOT_ACTIVATED;
            case UserStatusFlow.OFFBOARDED -> ErrorCode.ACCOUNT_OFFBOARDED;
            default -> ErrorCode.ACCOUNT_SUSPENDED;
        };
        if (error == null && userService.isLocked(entity)) {
            error = ErrorCode.ACCOUNT_LOCKED;
        }
        if (error != null) {
            audit(tenantId, "sso.upstream_callback", AuditResult.FAILURE, AuditSeverity.WARN,
                    null, userId, entity.getUsername(), ip, userAgent, null, error.name(), error.getMessage());
            throw new BizException(error);
        }
    }

    private String usernameOf(long tenantId, Long userId) {
        try {
            return userService.requireUser(tenantId, userId).getUsername();
        } catch (BizException e) {
            return null;
        }
    }

    // ============================== 租户与令牌 ==============================

    /**
     * 出站端点（登录页按钮列表、发起授权）的租户解析。
     *
     * <p>优先用显式的 {@code tenant} 查询参数：前端从品牌快照里读出租户编码后带上它，
     * 而查询参数是唯一能在上游授权页那一跳整页跳转里活下来的载体。参数缺失时回落
     * {@code TenantContext}——{@code /sso/**} <b>不在</b> {@code TenantResolveFilter.isInternalPath}
     * 的 bypass 清单里，上下文里的租户是按 {@code X-Tenant-Code} 请求头、{@code /t/{code}} 路径
     * 或域名正经解析出来的，不是兜底值。两者都拿不到才用默认租户。</p>
     *
     * <p>回落必要：登录页发出 {@code GET /sso/upstream/providers} 时品牌快照还没回来，
     * 无从得知租户编码，地址栏里的 {@code /t/{code}} 前缀也不会自动变成查询参数。
     * 少了这一层，路径式租户入口会渲染出<b>默认租户</b>的第三方登录按钮，
     * 用户点击后被 state 记录钉进错误的租户，且界面上不报错。</p>
     */
    private TenantResolver.TenantInfo resolveTenant(String tenantCode) {
        Optional<TenantResolver.TenantInfo> found = hasText(tenantCode)
                ? tenantResolver.resolveByCode(tenantCode.trim())
                : contextTenant().or(tenantResolver::resolveDefault);
        TenantResolver.TenantInfo tenant = found.orElseThrow(() -> new BizException(ErrorCode.TENANT_NOT_FOUND,
                hasText(tenantCode) ? "租户不存在: " + tenantCode.trim() : "尚未初始化默认租户"));
        if (!tenant.isActive()) {
            throw new BizException(ErrorCode.OPERATION_NOT_ALLOWED, "租户已停用，无法登录");
        }
        return tenant;
    }

    /**
     * 供 SP 元数据端点复用的租户解析，规则与 {@link #authorize} <b>完全一致</b>。
     *
     * <p>必须共用同一套规则：SP 的 entityID 是从 ACS 地址反推出来的，而 ACS 又是登录链路
     * 实际使用的回调地址。如果元数据端点自行实现一份租户解析，一旦两条链路的租户判定结果
     * 不同，管理员从元数据取得的 entityID 就与上游收到的 {@code AudienceRestriction} 不一致，
     * 表现为配置看似正确、登录时持续报 audience 不匹配。</p>
     */
    public TenantResolver.TenantInfo resolvePublicTenant(String tenantCode) {
        return resolveTenant(tenantCode);
    }

    /** 上下文里的租户；平台级（{@code id <= 0}）时返回 empty，交给调用方回落默认租户。 */
    private Optional<TenantResolver.TenantInfo> contextTenant() {
        long tenantId = TenantContext.tenantId();
        if (tenantId <= 0) {
            return Optional.empty();
        }
        return tenantResolver.resolveById(tenantId);
    }

    private void writeLinkTokenCookie(HttpServletResponse response, String token, HttpServletRequest request) {
        ResponseCookie cookie = ResponseCookie.from(LINK_TOKEN_COOKIE, token)
                .httpOnly(true)
                .secure(request.isSecure())
                // 只在认领端点上可见，别把它带到控制台与业务应用的请求里
                .path(COOKIE_PATH)
                .maxAge(stateService.linkTokenTtl())
                .sameSite("Lax")
                .build();
        response.addHeader(HttpHeaders.SET_COOKIE, cookie.toString());
    }

    private void clearLinkTokenCookie(HttpServletResponse response, boolean secure) {
        ResponseCookie cookie = ResponseCookie.from(LINK_TOKEN_COOKIE, "")
                .httpOnly(true)
                .secure(secure)
                .path(COOKIE_PATH)
                .maxAge(0)
                .sameSite("Lax")
                .build();
        response.addHeader(HttpHeaders.SET_COOKIE, cookie.toString());
    }

    /** 从请求里读认领令牌；控制器负责把 Cookie 值取出来传进来。 */
    public static String linkTokenFrom(HttpServletRequest request) {
        if (request == null || request.getCookies() == null) {
            return null;
        }
        for (Cookie cookie : request.getCookies()) {
            if (LINK_TOKEN_COOKIE.equals(cookie.getName())) {
                String value = cookie.getValue();
                return value == null || value.isBlank() ? null : value.trim();
            }
        }
        return null;
    }

    /**
     * 令牌的剩余有效期，按签发时刻算而不是重新给满。
     *
     * <p>如果每次失败都续满 TTL，攻击者就能靠反复提交把窗口无限拉长。</p>
     *
     * @return 剩余时长；已过期返回 null
     */
    private Duration remainingTtl(LinkTicket ticket) {
        if (ticket.getIssuedAt() == null) {
            return stateService.linkTokenTtl();
        }
        Duration remaining = stateService.linkTokenTtl().minus(Duration.between(ticket.getIssuedAt(), LocalDateTime.now()));
        return remaining.isNegative() || remaining.isZero() ? null : remaining;
    }

    private int remainingAttempts(LinkTicket ticket) {
        int attempts = ticket.getAttempts() == null ? 0 : ticket.getAttempts();
        return Math.max(0, MAX_CLAIM_ATTEMPTS - attempts);
    }

    // ============================== 工具 ==============================

    /**
     * 本次环节实际使用的回调地址。
     *
     * <p>SAML 与其余类型在这里分路：断言的 Destination/Recipient/Audience 是<b>签名覆盖</b>的
     * 精确字符串，必须与发布给上游的 ACS 逐字相同，而 ACS 带租户段，所以只有 SAML
     * 需要用租户编码去拼。OIDC/OAuth2/CAS 的 {@code redirect_uri} 仍是按 code 推导的旧形状，
     * 那边不存在「同 code 跨租户共享同一个被签名值」的问题——它们的受众由按租户各配的
     * client 凭据决定，而不是由路径推导。</p>
     */
    private String callbackUriFor(TenantResolver.TenantInfo tenant, UpstreamIdpEntity idp, String type) {
        return UpstreamIdpService.TYPE_SAML.equalsIgnoreCase(type)
                ? idpService.samlAcsUri(tenant.code(), idp.getCode())
                : idpService.callbackUri(idp.getCode());
    }

    /** 匿名 ACS 被限流：429 + 可读的等待提示，不暴露计数细节。 */
    private FederationOutcome tooOften(FederationRateLimitedException e, String idpCode) {
        log.warn("[federation] 匿名 ACS 限流命中: idpCode={} limit={}/min", idpCode, e.limit());
        return FederationOutcome.html(429, FederationHtmlPages.error("断言提交得过于频繁",
                "同一个来源在短时间内向断言消费地址提交了太多次请求，已临时拦下。"
                        + "请回到登录页重新发起一次登录，不要重复提交同一个回调页面。", null));
    }

    private void audit(Long tenantId, String eventType, AuditResult result, AuditSeverity severity,
                       UpstreamIdpEntity idp, Long targetUserId, String targetName,
                       String ip, String userAgent, Map<String, Object> detail,
                       String errorCode, String errorMessage) {
        try {
            auditService.record(AuditEvent.builder()
                    .tenantId(tenantId)
                    .category(AuditCategory.AUTHENTICATION)
                    .eventType(eventType)
                    .action(eventType.substring(eventType.lastIndexOf('.') + 1))
                    .result(result)
                    .severity(severity)
                    .actorType(UserPrincipal.TYPE_USER)
                    .actorId(targetUserId == null ? null : String.valueOf(targetUserId))
                    .actorName(targetName)
                    .actorIp(ip)
                    .actorUserAgent(userAgent)
                    .targetType("UPSTREAM_IDP")
                    .targetId(idp == null || idp.getId() == null ? null : String.valueOf(idp.getId()))
                    .targetName(idp == null ? null : idp.getName())
                    .resource("upstream-federation")
                    .detail(detail)
                    .errorCode(errorCode)
                    .errorMessage(errorMessage)
                    .build());
        } catch (RuntimeException e) {
            // 审计是 @Async 的旁路，写不进去不能把登录打断
            log.warn("[federation] 审计写入失败: eventType={} err={}", eventType, e.getMessage());
        }
    }

    private static Map<String, Object> detail(Object... keyValues) {
        Map<String, Object> map = new LinkedHashMap<>();
        for (int i = 0; i + 1 < keyValues.length; i += 2) {
            Object value = keyValues[i + 1];
            if (value != null) {
                map.put(String.valueOf(keyValues[i]), value);
            }
        }
        return map.isEmpty() ? null : map;
    }

    private static boolean digestMatches(String expected, String actual) {
        if (!hasText(expected)) {
            // 发起时没记摘要（例如拿不到 UA）就不做这层校验，避免把正常用户挡在门外
            return true;
        }
        return CodecUtils.constantTimeEquals(expected, sha256(actual));
    }

    private static String sha256(String value) {
        return IpUtils.sha256(value == null ? "" : value);
    }

    private static String normalizePolicy(String policy) {
        if (!hasText(policy)) {
            // 缺省取最严策略：未配置不等于允许自动关联
            return UpstreamIdpService.POLICY_ADMIN_ONLY;
        }
        return policy.trim().toUpperCase(Locale.ROOT);
    }

    /** 用户名只允许 {@code [A-Za-z0-9._@-]}，长度 2-64；上游给的昵称常常是中文，必须净化。 */
    private static String sanitizeUsername(String raw) {
        String cleaned = raw == null ? "" : raw.trim();
        StringBuilder sb = new StringBuilder(cleaned.length());
        for (int i = 0; i < cleaned.length(); i++) {
            char c = cleaned.charAt(i);
            boolean allowed = (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9')
                    || c == '.' || c == '_' || c == '@' || c == '-';
            sb.append(allowed ? c : '_');
        }
        while (sb.length() > 0 && (sb.charAt(0) == '.' || sb.charAt(0) == '-')) {
            sb.deleteCharAt(0);
        }
        String result = sb.toString();
        if (result.length() > 56) {
            result = result.substring(0, 56);
        }
        if (result.length() < 2) {
            result = "u." + (result.isEmpty() ? "upstream" : result);
        }
        return result;
    }

    /** 冲突时追加「尝试序号 + 短随机串」；先按最终长度截短基础名，保证总长不超过 64。 */
    private static String withSuffix(String base, int attempt) {
        String suffix = "-" + attempt + CodecUtils.randomAlphanumeric(3).toLowerCase(Locale.ROOT);
        String head = base.length() + suffix.length() > 64
                ? base.substring(0, 64 - suffix.length()) : base;
        return head + suffix;
    }

    private static String localPartOf(String email) {
        if (!hasText(email)) {
            return null;
        }
        int at = email.indexOf('@');
        return at > 0 ? email.substring(0, at) : email;
    }

    private static boolean isTrue(Integer flag) {
        return flag != null && flag != 0;
    }

    private static String firstNonBlank(String... values) {
        for (String value : values) {
            if (hasText(value)) {
                return value.trim();
            }
        }
        return null;
    }

    private static String emptyToNull(String value) {
        return hasText(value) ? value.trim() : null;
    }

    private static boolean hasText(String value) {
        return value != null && !value.isBlank();
    }
}
