package com.nexusiam.sso.cas.service;

import com.baomidou.mybatisplus.core.conditions.query.LambdaQueryWrapper;
import com.nexusiam.app.entity.AppEntity;
import com.nexusiam.app.mapper.AppMapper;
import com.nexusiam.app.service.AppService;
import com.nexusiam.audit.AuditCategory;
import com.nexusiam.audit.AuditEvent;
import com.nexusiam.audit.AuditResult;
import com.nexusiam.audit.AuditSeverity;
import com.nexusiam.audit.AuditService;
import com.nexusiam.auth.LoginOrchestrator;
import com.nexusiam.authz.support.AppAccessGuard;
import com.nexusiam.common.security.SecurityUtils;
import com.nexusiam.common.tenant.TenantContext;
import com.nexusiam.common.util.CodecUtils;
import com.nexusiam.common.util.IpUtils;
import com.nexusiam.identity.principal.UserPrincipal;
import com.nexusiam.identity.spi.UserDirectoryPort;
import com.nexusiam.session.spi.SessionPort;
import com.nexusiam.sso.cas.entity.CasServiceRecord;
import com.nexusiam.sso.cas.support.CasErrorCodes;
import com.nexusiam.sso.cas.support.CasHtmlPages;
import com.nexusiam.sso.cas.support.CasProtocolVersion;
import com.nexusiam.sso.cas.support.CasTicketPayload;
import com.nexusiam.sso.cas.support.CasXml;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import jakarta.servlet.http.HttpSession;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.http.MediaType;
import org.springframework.stereotype.Service;
import org.springframework.web.util.UriComponentsBuilder;

import java.net.URLEncoder;
import java.nio.charset.StandardCharsets;
import java.time.OffsetDateTime;
import java.time.format.DateTimeFormatter;
import java.util.ArrayList;
import java.util.Collection;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Objects;
import java.util.Optional;
import java.util.Set;

/**
 * CAS 1.0 / 2.0 / 3.0 协议流程编排：登录、票据签发、票据校验、代理认证、单点登出。
 *
 * <p>几条不可动摇的约束：</p>
 * <ul>
 *   <li>任何重定向目标都必须先命中当前租户的 CAS 服务注册表；未命中一律渲染错误页，
 *       绝不 302 到未注册的 URL（开放重定向）</li>
 *   <li>ST/PT 一次性消费由 Redis 原子脚本保证，校验时必须逐字比对签票时绑定的 service</li>
 *   <li>校验失败的 HTTP 状态仍是 200，错误码放在报文里——老 CAS 客户端拿到 4xx 会直接崩</li>
 *   <li>会话的建立与销毁只走 {@link LoginOrchestrator}，不自行操作 SecurityContext</li>
 *   <li>审计里只出现票据前缀 + 哈希，票据明文落审计等于泄露</li>
 * </ul>
 */
@Slf4j
@Service
@RequiredArgsConstructor
public class CasProtocolService {

    /** renew 强制重认证时使用的一次性令牌参数名，避免「登录后回到同一个 renew URL」死循环 */
    public static final String RENEW_NONCE_PARAM = "x-nxi-renew";

    /**
     * {@link #principalAttributes} 会放进可释放属性表的基础属性名，顺序即控制台下拉框的顺序。
     *
     * <p>{@code releaseAttributes} 拿服务白名单里的源名去这张表里取值，取不到就 {@code continue} ——
     * 不报错、不记日志，SP 侧只是永远收不到那个属性。拼错一个字母的故障现象是「对方说没收到」，
     * 而我方日志一片干净，所以这份词表既喂下拉框也喂保存期校验。</p>
     *
     * <p>本租户的扩展属性（{@code principal.getAttributes()}）会被并进同一张表，键名就是扩展字段键，
     * 所以真正可释放的集合是这 13 个名字加上各租户自己的扩展字段；另外协议桥接还能把 claim
     * 改名成任意目标名，那部分名字由 {@code ProtocolBridgeService.bridgedClaimNames} 单独给出。</p>
     *
     * <p>不用 {@code Set.of}：它会打乱顺序，下拉框里的字段顺序就变成每次启动都不一样。</p>
     */
    public static final Set<String> RELEASABLE_FIELDS = Collections.unmodifiableSet(new LinkedHashSet<>(List.of(
            "username", "displayName", "email", "mobile", "locale", "tenantCode", "principalType",
            "primaryOrgId", "primaryOrgName", "orgIds", "groupCodes", "roleCodes", "scopes")));

    private static final String LOGIN_PAGE = "/login";
    private static final String REDIRECT_PARAM = "redirect";
    private static final String AUTH_METHOD = "CAS";
    /**
     * CAS {@code /logout}：先向所有已登记的 CAS 服务投递后端通道登出请求，再销毁本地会话。
     * 语义就是单点登出，因此取 {@link SessionPort#REASON_SLO}——自造的 {@code "CAS_LOGOUT"}
     * 会被 {@code SessionService.normalizeReason} 回落成 {@code USER}。
     */
    private static final String LOGOUT_REASON = SessionPort.REASON_SLO;
    /** {@code renew=true} 要求重新认证而销毁旧会话。 */
    private static final String RENEW_REASON = SessionPort.REASON_FORCE_AUTHN;
    /** 会话所属租户与服务所属租户不一致，销毁会话要求在正确租户下重新认证。 */
    private static final String TENANT_SWITCH_REASON = SessionPort.REASON_TENANT_SWITCH;
    private static final String ST_PREFIX = "ST-";
    private static final String PT_PREFIX = "PT-";
    /** 代理链最大跳数。链每发放一次 PGT 增长一跳，不设上限会让下游服务面对无界长的 proxies 列表。 */
    private static final int MAX_PROXY_CHAIN_DEPTH = 5;

    private final CasServiceRegistry registry;
    private final CasTicketStore ticketStore;
    private final CasBackChannelClient backChannelClient;
    private final ProtocolBridgeService bridgeService;
    private final LoginOrchestrator loginOrchestrator;
    private final UserDirectoryPort userDirectory;
    private final AppMapper appMapper;
    private final AuditService auditService;
    private final AppAccessGuard appAccessGuard;

    /** 协议端点的响应形态：302、HTML、XML 或 CAS 1.0 纯文本。 */
    public record Response(Kind kind, String location, String contentType, String body) {

        public enum Kind {REDIRECT, HTML, XML, TEXT}

        public static Response redirect(String location) {
            return new Response(Kind.REDIRECT, location, null, null);
        }

        public static Response html(String body) {
            return new Response(Kind.HTML, null, MediaType.TEXT_HTML_VALUE, body);
        }

        public static Response xml(String body) {
            return new Response(Kind.XML, null, MediaType.APPLICATION_XML_VALUE, body);
        }

        public static Response text(String body) {
            return new Response(Kind.TEXT, null, MediaType.TEXT_PLAIN_VALUE, body);
        }
    }

    /** 校验端点形态：决定响应格式与可接受的票据类型。 */
    public enum ValidateMode {
        /** /cas/validate —— CAS 1.0，纯文本，只接受 ST */
        V1_TEXT(false, false),
        /** /cas/serviceValidate —— CAS 2.0，XML，只接受 ST */
        V2_XML(false, false),
        /** /cas/p3/serviceValidate —— CAS 3.0，XML + 属性块，只接受 ST */
        V3_XML(true, false),
        /** /cas/proxyValidate —— XML，ST 与 PT 都接受，输出代理链 */
        PROXY_XML(true, true);

        private final boolean attributes;
        private final boolean acceptProxyTicket;

        ValidateMode(boolean attributes, boolean acceptProxyTicket) {
            this.attributes = attributes;
            this.acceptProxyTicket = acceptProxyTicket;
        }

        public boolean emitsAttributes() {
            return attributes;
        }

        public boolean acceptsProxyTicket() {
            return acceptProxyTicket;
        }
    }

    /**
     * CAS 服务记录与下游应用的关联结果。
     *
     * <p>{@code app} 为 {@code null} 有两种：未关联任何应用（放行，不判授权模式），
     * 以及关联的应用全部停用（{@code allowed=false}，拒绝登录）。两者用 {@code allowed} 区分——
     * 只看 {@code app == null} 会把「没关联」和「关联的都停用了」混为一谈。</p>
     */
    private record LinkedApp(boolean allowed, AppEntity app) {

        Long appId() {
            return app == null ? null : app.getId();
        }
    }

    /** pgtUrl 回调结果。errorCode 非空表示准入失败，必须按 INVALID_PROXY_CALLBACK 响应。 */
    private record ProxyCallback(String pgtIou, String errorCode, String reason) {
    }

    // ==================================================================== /cas/login

    /**
     * CAS 登录入口。
     *
     * @param request  原始请求，用于还原完整回跳 URL 与读取会话
     * @param response 仅在强制重认证销毁会话时被 {@link LoginOrchestrator#logout} 使用
     */
    public Response login(HttpServletRequest request, HttpServletResponse response) {
        long tenantId = TenantContext.tenantId();
        String ip = IpUtils.clientIp(request);
        String service = trimOrNull(request.getParameter("service"));
        String pgtUrl = trimOrNull(request.getParameter("pgtUrl"));
        boolean renew = isTrue(request.getParameter("renew"));
        boolean gateway = isTrue(request.getParameter("gateway"));
        String originalUrl = originalRequestUrl(request);

        if (service == null) {
            audit("cas.login_denied", tenantId, null, null, null, ip, AuditResult.FAILURE,
                    CasErrorCodes.INVALID_REQUEST, "缺少 service 参数", null, null, null, null, null);
            return Response.html(CasHtmlPages.missingService());
        }

        CasServiceRegistry.Match match = registry.match(tenantId, service);
        if (!match.matched()) {
            audit("cas.login_denied", tenantId, null, null, service, ip, AuditResult.DENIED,
                    CasErrorCodes.UNAUTHORIZED_SERVICE, match.reason(), null, null, null, null, null);
            return Response.html(CasHtmlPages.unauthorizedService(service, match.reason()));
        }
        CasServiceRecord record = match.record();

        LinkedApp linked = linkedApp(tenantId, record.getId());
        if (!linked.allowed()) {
            String reason = "关联的下游应用已全部停用，CAS 登录被拒绝";
            audit("cas.login_denied", tenantId, record.getId(), record.getName(), service, ip,
                    AuditResult.DENIED, CasErrorCodes.UNAUTHORIZED_SERVICE, reason, null,
                    null, null, null, null);
            return Response.html(CasHtmlPages.unauthorizedService(service, reason));
        }
        AppEntity app = linked.app();
        Long appId = linked.appId();

        HttpSession session = request.getSession(false);
        Optional<UserPrincipal> current = SecurityUtils.currentPrincipal();
        if (session == null || current.isEmpty()) {
            if (gateway) {
                // gateway=true：没有现成会话就不打扰用户，直接空手回去
                audit("cas.login_gateway", tenantId, record.getId(), record.getName(), service, ip,
                        AuditResult.SUCCESS, null, "无会话且 gateway=true，未签发票据", appId,
                        null, null, null, null);
                return Response.redirect(service);
            }
            String target = renew ? withRenewNonce(originalUrl) : originalUrl;
            return Response.redirect(loginPageRedirect(target));
        }

        UserPrincipal principal = current.get();
        // 租户由域名/请求头解析，会话由 Cookie 携带：两者可能不一致。
        // 拿 A 租户的会话给 B 租户的服务签票等于跨租户身份泄露，必须销毁会话重新认证。
        boolean crossTenant = principal.getTenantId() != null
                && tenantId != TenantContext.PLATFORM_TENANT_ID
                && !principal.getTenantId().equals(tenantId);
        boolean renewSatisfied = !renew
                || ticketStore.consumeRenewNonce(request.getParameter(RENEW_NONCE_PARAM));
        if (crossTenant || !renewSatisfied) {
            String reason = crossTenant
                    ? "会话所属租户(" + principal.getTenantId() + ")与服务所属租户(" + tenantId
                            + ")不一致，已销毁会话要求在正确租户下重新认证"
                    : "renew=true，已销毁旧会话要求重新认证";
            String staleTgt = ticketStore.tgtOfSession(session.getId());
            ticketStore.destroyTgt(staleTgt, session.getId());
            loginOrchestrator.logout(request, response,
                    crossTenant ? TENANT_SWITCH_REASON : RENEW_REASON);
            audit("cas.login_renew", tenantId, record.getId(), record.getName(), service, ip,
                    AuditResult.SUCCESS, null, reason, appId,
                    principal.getId(), principal.getUsername(), principal.getPrincipalType(), null);
            return Response.redirect(loginPageRedirect(withRenewNonce(originalUrl)));
        }

        // 授权模式判定放在 TGT 之前：给一个进不了本应用的账号发 TGT，等于把一个只有
        // 别的应用才有用的单点登录凭证先交出去；顺序反过来后，拒绝也不会在票据存储里留下痕迹。
        AppAccessGuard.Verdict verdict = appAccessGuard.check(
                app == null ? tenantId : app.getTenantId(),
                app == null ? null : app.getId(),
                app == null ? null : app.getCode(),
                app == null ? null : app.getAuthorizationMode(),
                principal, ip, AppAccessGuard.PEP_CAS);
        if (!verdict.allowed()) {
            Map<String, Object> denied = new LinkedHashMap<>();
            denied.put("authorizationMode", app == null ? null : app.getAuthorizationMode());
            denied.put("reasonCode", verdict.errorCode());
            audit("cas.login_denied", tenantId, record.getId(), record.getName(), service, ip,
                    AuditResult.DENIED, CasErrorCodes.ACCESS_DENIED, verdict.message(), appId,
                    principal.getId(), principal.getUsername(), principal.getPrincipalType(), denied);
            return Response.html(CasHtmlPages.appAccessDenied(service, verdict.message()));
        }

        String tgt = ensureTgt(principal, session.getId(), tenantId);

        String boundPgtIou = null;
        if (pgtUrl != null) {
            ProxyCallback callback = handleProxyCallback(record, principal, tgt, service, appId,
                    pgtUrl, List.of(), tenantId, ip, principal.getSessionId());
            boundPgtIou = callback.pgtIou();
        }

        String ticket = ticketStore.newSt();
        ticketStore.saveSt(CasTicketPayload.builder()
                .type(CasTicketPayload.TYPE_ST)
                .ticket(ticket)
                .tenantId(tenantId)
                .userId(principal.getId())
                .username(principal.getUsername())
                .principalType(principal.getPrincipalType())
                .authMethod(AUTH_METHOD)
                .service(service)
                .serviceRecordId(record.getId())
                .appId(appId)
                .sessionId(session.getId())
                .parent(tgt)
                .pgtIou(boundPgtIou)
                .build());
        ticketStore.rememberService(tgt, record.getId(), service);

        Map<String, Object> detail = new LinkedHashMap<>();
        detail.put("ticket", mask(ticket));
        detail.put("ticketType", CasTicketPayload.TYPE_ST);
        detail.put("tgt", mask(tgt));
        detail.put("protocolVersion", record.getProtocolVersion());
        detail.put("renew", renew);
        detail.put("gateway", gateway);
        detail.put("pgtUrlPresent", pgtUrl != null);
        detail.put("pgtIssued", boundPgtIou != null);
        audit("cas.ticket_issued", tenantId, record.getId(), record.getName(), service, ip,
                AuditResult.SUCCESS, null, null, appId,
                principal.getId(), principal.getUsername(), principal.getPrincipalType(), detail);

        return Response.redirect(appendTicket(service, ticket));
    }

    /**
     * 找到与该 CAS 服务记录关联的下游应用。
     *
     * <p>未关联任何应用时返回 {@code allowed=true, app=null}（老部署可能只登记了 CAS 服务、
     * 没有建应用，直接拒绝会让它们整体不可用）；关联了但全部非 ACTIVE 时返回
     * {@code allowed=false}，拒绝登录。多条命中时取 id 最小的启用行，与「应用授权」判定的对象一致。</p>
     */
    private LinkedApp linkedApp(long tenantId, Long serviceRecordId) {
        List<AppEntity> apps = appMapper.selectList(new LambdaQueryWrapper<AppEntity>()
                .eq(AppEntity::getTenantId, tenantId)
                .eq(AppEntity::getCasServiceId, serviceRecordId)
                .orderByAsc(AppEntity::getId));
        if (apps.isEmpty()) {
            return new LinkedApp(true, null);
        }
        for (AppEntity app : apps) {
            if (AppService.STATUS_ACTIVE.equalsIgnoreCase(app.getStatus())) {
                return new LinkedApp(true, app);
            }
        }
        return new LinkedApp(false, null);
    }

    private String ensureTgt(UserPrincipal principal, String sessionId, long tenantId) {
        String existing = ticketStore.tgtOfSession(sessionId);
        if (existing != null && ticketStore.findTgt(existing) != null) {
            return existing;
        }
        String tgt = ticketStore.newTgt();
        ticketStore.saveTgt(CasTicketPayload.builder()
                .type(CasTicketPayload.TYPE_TGT)
                .ticket(tgt)
                .tenantId(tenantId)
                .userId(principal.getId())
                .username(principal.getUsername())
                .principalType(principal.getPrincipalType())
                .authMethod(AUTH_METHOD)
                .sessionId(sessionId)
                .build(), sessionId);
        return tgt;
    }

    /**
     * pgtUrl 回调：准入校验失败或回调失败都<b>不</b>影响 ST 签发（规范行为），
     * 只是不发放 PGT。成功时返回需要在校验响应里回显的 PGTIOU。
     *
     * <p>{@code upstreamProxies} 是被校验票据已有的代理链。代理 B 校验 A 转来的 PT 时，
     * 新 PGT 的链必须是「A 的链 + B 自己的 pgtUrl」；只写 pgtUrl 会把上游代理丢掉，
     * 再下一跳的服务看到的 proxies 就缺跳。初次登录签发 ST 时没有上游，传空列表。
     */
    private ProxyCallback handleProxyCallback(CasServiceRecord record, UserPrincipal principal, String tgt,
                                              String service, Long appId, String pgtUrl,
                                              List<String> upstreamProxies,
                                              long tenantId, String ip, String sessionId) {
        CasBackChannelClient.Decision decision = backChannelClient.checkProxyCallbackUrl(record, pgtUrl);
        if (!decision.acceptable()) {
            Map<String, Object> detail = new LinkedHashMap<>();
            detail.put("pgtUrl", pgtUrl);
            detail.put("reason", decision.reason());
            audit("cas.proxy_callback_rejected", tenantId, record.getId(), record.getName(), service, ip,
                    AuditResult.DENIED, CasErrorCodes.INVALID_PROXY_CALLBACK, decision.reason(), appId,
                    principal.getId(), principal.getUsername(), principal.getPrincipalType(), detail);
            return new ProxyCallback(null, CasErrorCodes.INVALID_PROXY_CALLBACK, decision.reason());
        }
        List<String> chain = new ArrayList<>();
        if (upstreamProxies != null) {
            chain.addAll(upstreamProxies);
        }
        chain.add(pgtUrl);
        if (chain.size() > MAX_PROXY_CHAIN_DEPTH) {
            Map<String, Object> detail = new LinkedHashMap<>();
            detail.put("pgtUrl", pgtUrl);
            detail.put("proxyChainDepth", chain.size());
            audit("cas.proxy_callback_rejected", tenantId, record.getId(), record.getName(), service, ip,
                    AuditResult.DENIED, CasErrorCodes.INVALID_PROXY_CALLBACK,
                    "代理链跳数超过上限 " + MAX_PROXY_CHAIN_DEPTH, appId,
                    principal.getId(), principal.getUsername(), principal.getPrincipalType(), detail);
            return new ProxyCallback(null, CasErrorCodes.INVALID_PROXY_CALLBACK,
                    "代理链跳数超过上限 " + MAX_PROXY_CHAIN_DEPTH);
        }
        String pgt = ticketStore.newPgt();
        String pgtIou = ticketStore.newPgtIou();
        ticketStore.savePgt(CasTicketPayload.builder()
                .type(CasTicketPayload.TYPE_PGT)
                .ticket(pgt)
                .tenantId(tenantId)
                .userId(principal.getId())
                .username(principal.getUsername())
                .principalType(principal.getPrincipalType())
                .authMethod(AUTH_METHOD)
                .service(service)
                .serviceRecordId(record.getId())
                .appId(appId)
                .sessionId(sessionId)
                .parent(tgt)
                .pgtIou(pgtIou)
                .proxies(List.copyOf(chain))
                .build());
        if (!backChannelClient.deliverProxyGrantingTicket(pgtUrl, pgt, pgtIou)) {
            // 回调没送达，代理端拿不到 pgtIou->pgt 的对应关系，留着只会变成孤儿票据
            ticketStore.destroyPgt(pgt);
            Map<String, Object> detail = new LinkedHashMap<>();
            detail.put("pgtUrl", pgtUrl);
            detail.put("pgt", mask(pgt));
            detail.put("outcome", "callback_failed_pgt_withheld");
            audit("cas.proxy_callback_failed", tenantId, record.getId(), record.getName(), service, ip,
                    AuditResult.FAILURE, CasErrorCodes.INVALID_PROXY_CALLBACK,
                    "pgtUrl 回调失败，仍按规范签发 ST 但不发放 PGT", appId,
                    principal.getId(), principal.getUsername(), principal.getPrincipalType(), detail);
            return new ProxyCallback(null, null, "pgtUrl 回调失败");
        }
        Map<String, Object> detail = new LinkedHashMap<>();
        detail.put("pgtUrl", pgtUrl);
        detail.put("pgt", mask(pgt));
        detail.put("pgtIou", mask(pgtIou));
        audit("cas.proxy_granting_ticket_issued", tenantId, record.getId(), record.getName(), service, ip,
                AuditResult.SUCCESS, null, null, appId,
                principal.getId(), principal.getUsername(), principal.getPrincipalType(), detail);
        return new ProxyCallback(pgtIou, null, null);
    }

    // ==================================================================== 票据校验

    /**
     * 统一校验入口，服务 /cas/validate、/cas/serviceValidate、/cas/p3/serviceValidate、/cas/proxyValidate。
     * 响应格式完全由 {@code mode} 决定，与注册表里配置的 protocol_version 无关；
     * 版本不匹配只作为审计标记，避免老客户端因为端点用错而直接崩掉。
     */
    public Response validate(HttpServletRequest request, ValidateMode mode) {
        long tenantId = TenantContext.tenantId();
        String ip = IpUtils.clientIp(request);
        String service = trimOrNull(request.getParameter("service"));
        String ticket = trimOrNull(request.getParameter("ticket"));
        String pgtUrl = trimOrNull(request.getParameter("pgtUrl"));

        if (service == null || ticket == null) {
            String missing = service == null && ticket == null ? "service 与 ticket"
                    : (service == null ? "service" : "ticket");
            auditValidation(mode, tenantId, null, null, service, ip, AuditResult.FAILURE,
                    CasErrorCodes.INVALID_REQUEST, "缺少必填参数 " + missing, null, ticket, null, null);
            return failure(mode, CasErrorCodes.INVALID_REQUEST, "缺少必填参数 " + missing);
        }

        CasTicketPayload payload = consumeTicket(ticket, mode);
        if (payload == null) {
            auditValidation(mode, tenantId, null, null, service, ip, AuditResult.FAILURE,
                    CasErrorCodes.INVALID_TICKET,
                    "票据不存在、已过期、已被消费或类型与端点不符: " + mask(ticket), null, ticket, null, null);
            return failure(mode, CasErrorCodes.INVALID_TICKET, "票据 " + mask(ticket) + " 不被识别");
        }

        if (payload.getTenantId() == null || payload.getServiceRecordId() == null
                || payload.getUserId() == null || payload.getUsername() == null) {
            // 载荷字段缺失说明 Redis 里的数据已损坏或结构漂移，按不可识别票据处理，
            // 否则下面 findById(long, ...) 的拆箱会直接把校验端点打成 500
            auditValidation(mode, tenantId, payload.getServiceRecordId(), null, service, ip,
                    AuditResult.FAILURE, CasErrorCodes.INVALID_TICKET,
                    "票据载荷不完整，已按无效票据处理: " + mask(ticket), payload.getAppId(), ticket, null, null);
            return failure(mode, CasErrorCodes.INVALID_TICKET, "票据载荷无效");
        }

        /*
         * 票据的归属租户才是权威，请求租户只用来记「谁发起的这次校验」。跨租户校验是刻意放行的
         * （下面 :536 会留痕），而服务注册表、主体、属性桥接规则、PGT 全都挂在票据那一侧：
         * 拿请求租户去 mapClaimsForApp，按 tenant_id + app_id 找不到桥接规则就原样返回 claims，
         * 服务白名单里配的是改名后的名字，一个都对不上 —— 「配了属性释放却一个属性都不出来」；
         * PGT 存到请求租户下，回头 /cas/proxy 拿它换 PT 时 findById(payload.tenantId, serviceRecordId)
         * 必然查不到那张服务配置，刚发出去的 PGT 当场作废。
         */
        long ticketTenantId = payload.getTenantId();
        CasServiceRecord record = registry.findById(payload.getTenantId(), payload.getServiceRecordId());
        if (record == null) {
            auditValidation(mode, tenantId, payload.getServiceRecordId(), null, service, ip,
                    AuditResult.FAILURE, CasErrorCodes.UNAUTHORIZED_SERVICE,
                    "票据关联的 CAS 服务配置已被删除", payload.getAppId(), ticket, null, null);
            return failure(mode, CasErrorCodes.UNAUTHORIZED_SERVICE, "该服务已从注册表中移除");
        }
        if (!CasServiceRegistry.STATUS_ACTIVE.equals(record.getStatus())) {
            auditValidation(mode, tenantId, record.getId(), record.getName(), service, ip,
                    AuditResult.DENIED, CasErrorCodes.UNAUTHORIZED_SERVICE,
                    "CAS 服务配置状态为 " + record.getStatus(), payload.getAppId(), ticket, null, null);
            return failure(mode, CasErrorCodes.UNAUTHORIZED_SERVICE, "该服务当前未启用");
        }
        if (!service.equals(payload.getService())) {
            // 逐字比对签发时绑定的 service，防止一张 ST 被搬到另一个服务上使用
            auditValidation(mode, tenantId, record.getId(), record.getName(), service, ip,
                    AuditResult.FAILURE, CasErrorCodes.INVALID_SERVICE,
                    "校验请求的 service 与签票时绑定的不一致: bound=" + payload.getService(),
                    payload.getAppId(), ticket, null, null);
            return failure(mode, CasErrorCodes.INVALID_SERVICE, "service 与票据绑定的地址不一致");
        }

        CasProtocolVersion configured = registry.protocolVersion(record);
        boolean versionMismatch = switch (mode) {
            case V1_TEXT -> configured != CasProtocolVersion.V1_0;
            case V2_XML -> configured != CasProtocolVersion.V2_0;
            case V3_XML -> configured != CasProtocolVersion.V3_0;
            case PROXY_XML -> configured == CasProtocolVersion.V1_0;
        };

        // 属性释放需要完整主体；票据里的用户名只用于 <cas:user>
        UserPrincipal principal = userDirectory.loadFullPrincipal(payload.getTenantId(), payload.getUserId());
        if (principal == null) {
            auditValidation(mode, tenantId, record.getId(), record.getName(), service, ip,
                    AuditResult.FAILURE, CasErrorCodes.INVALID_TICKET,
                    "票据对应的用户已不存在或不可用: userId=" + payload.getUserId(),
                    payload.getAppId(), ticket, null, null);
            return failure(mode, CasErrorCodes.INVALID_TICKET, "票据对应的用户不可用");
        }

        String echoedPgtIou = payload.getPgtIou();
        if (pgtUrl != null && mode != ValidateMode.V1_TEXT) {
            ProxyCallback callback = handleProxyCallback(record, principal, payload.getParent(),
                    payload.getService(), payload.getAppId(), pgtUrl, payload.getProxies(),
                    ticketTenantId, ip, payload.getSessionId());
            if (callback.errorCode() != null) {
                // 准入不通过是硬失败：pgtUrl 不满足规范要求的条件
                auditValidation(mode, tenantId, record.getId(), record.getName(), service, ip,
                        AuditResult.DENIED, callback.errorCode(), callback.reason(),
                        payload.getAppId(), ticket, principal, null);
                return failure(mode, callback.errorCode(), callback.reason());
            }
            echoedPgtIou = callback.pgtIou();
        }

        Map<String, List<String>> attributes = mode.emitsAttributes()
                ? releaseAttributes(record, principal, ticketTenantId, payload.getAppId())
                : Map.of();

        Map<String, Object> detail = new LinkedHashMap<>();
        detail.put("ticketType", payload.getType());
        detail.put("configuredVersion", configured.code());
        detail.put("versionMismatch", versionMismatch);
        detail.put("attributeCount", attributes.size());
        detail.put("pgtIouEchoed", echoedPgtIou != null);
        if (registry.signAssertionRequested(record)) {
            // CAS 1.0/2.0/3.0 没有定义校验响应的签名机制，历史数据里残留的 sign_assertion=1 不产生任何签名。
            // 配置层已禁止再次开启（CasServiceRegistry.rejectUnsupportedSigning），这里把残留标记写进审计，
            // 让「配了却没签」在审计里可见，而不是继续静默失效。
            detail.put("signAssertionRequested", true);
            detail.put("signAssertionNote",
                    "CAS 协议无校验响应签名机制，该标记不产生签名；请编辑该服务关闭它，或改用 SAML 2.0 签名断言");
        }
        if (!Objects.equals(payload.getTenantId(), tenantId)) {
            // 票据本身是不可猜测的一次性凭证，跨租户校验放行但必须留痕
            detail.put("ticketTenantId", payload.getTenantId());
        }
        auditValidation(mode, tenantId, record.getId(), record.getName(), service, ip,
                AuditResult.SUCCESS, null, null, payload.getAppId(), ticket, principal, detail);

        if (mode == ValidateMode.V1_TEXT) {
            return Response.text(CasXml.validateV1(payload.getUsername()));
        }
        return Response.xml(CasXml.success(payload.getUsername(), echoedPgtIou,
                CasTicketPayload.TYPE_PT.equals(payload.getType()) ? payload.getProxies() : null,
                mode.emitsAttributes(), attributes));
    }

    private CasTicketPayload consumeTicket(String ticket, ValidateMode mode) {
        if (ticket.startsWith(PT_PREFIX)) {
            // 代理票据只能走 /cas/proxyValidate，这是规范对两个端点的分工
            return mode.acceptsProxyTicket() ? ticketStore.consumePt(ticket) : null;
        }
        if (ticket.startsWith(ST_PREFIX)) {
            return ticketStore.consumeSt(ticket);
        }
        return null;
    }

    // ==================================================================== /cas/proxy

    /** 用 PGT 换取指定 targetService 的代理票据 PT。 */
    public Response proxy(HttpServletRequest request) {
        long tenantId = TenantContext.tenantId();
        String ip = IpUtils.clientIp(request);
        String pgt = trimOrNull(request.getParameter("pgt"));
        String targetService = trimOrNull(request.getParameter("targetService"));

        if (pgt == null || targetService == null) {
            String missing = pgt == null && targetService == null ? "pgt 与 targetService"
                    : (pgt == null ? "pgt" : "targetService");
            audit("cas.proxy_denied", tenantId, null, null, targetService, ip, AuditResult.FAILURE,
                    CasErrorCodes.INVALID_REQUEST, "缺少必填参数 " + missing, null, null, null, null, null);
            return Response.xml(CasXml.failure(CasErrorCodes.INVALID_REQUEST, "缺少必填参数 " + missing));
        }

        CasTicketPayload granting = ticketStore.findPgt(pgt);
        if (granting == null || granting.getTenantId() == null || granting.getUserId() == null) {
            audit("cas.proxy_denied", tenantId, null, null, targetService, ip, AuditResult.FAILURE,
                    CasErrorCodes.INVALID_TICKET, "PGT 不存在、已过期或载荷不完整: " + mask(pgt), null,
                    null, null, null, null);
            return Response.xml(CasXml.failure(CasErrorCodes.INVALID_TICKET,
                    "代理授权票据 " + mask(pgt) + " 不被识别"));
        }

        CasServiceRegistry.Match match = registry.match(granting.getTenantId(), targetService);
        if (!match.matched()) {
            audit("cas.proxy_denied", granting.getTenantId(), granting.getServiceRecordId(), null,
                    targetService, ip, AuditResult.DENIED, CasErrorCodes.UNAUTHORIZED_SERVICE,
                    match.reason(), granting.getAppId(),
                    granting.getUserId(), granting.getUsername(), granting.getPrincipalType(), null);
            return Response.xml(CasXml.failure(CasErrorCodes.UNAUTHORIZED_SERVICE,
                    "targetService 未通过服务注册表白名单校验"));
        }

        String pt = ticketStore.newPt();
        List<String> proxies = granting.getProxies() == null
                ? new ArrayList<>() : new ArrayList<>(granting.getProxies());
        ticketStore.savePt(CasTicketPayload.builder()
                .type(CasTicketPayload.TYPE_PT)
                .ticket(pt)
                .tenantId(granting.getTenantId())
                .userId(granting.getUserId())
                .username(granting.getUsername())
                .principalType(granting.getPrincipalType())
                .authMethod(AUTH_METHOD)
                .service(targetService)
                .serviceRecordId(match.record().getId())
                .appId(granting.getAppId())
                .sessionId(granting.getSessionId())
                .parent(pgt)
                .proxies(proxies)
                .build());

        Map<String, Object> detail = new LinkedHashMap<>();
        detail.put("ticket", mask(pt));
        detail.put("ticketType", CasTicketPayload.TYPE_PT);
        detail.put("pgt", mask(pgt));
        detail.put("proxyChain", proxies);
        audit("cas.ticket_issued", granting.getTenantId(), match.record().getId(), match.record().getName(),
                targetService, ip, AuditResult.SUCCESS, null, null, granting.getAppId(),
                granting.getUserId(), granting.getUsername(), granting.getPrincipalType(), detail);
        return Response.xml(CasXml.proxySuccess(pt));
    }

    // ==================================================================== /cas/logout

    /**
     * CAS 登出：销毁 TGT 与会话，并向本会话签发过 ST 且配置了 logout_url 的服务
     * 发送 back-channel SLO 通知。通知失败不阻塞登出，只记 warn 与审计。
     */
    public Response logout(HttpServletRequest request, HttpServletResponse response) {
        long tenantId = TenantContext.tenantId();
        String ip = IpUtils.clientIp(request);
        String service = trimOrNull(request.getParameter("service"));

        HttpSession session = request.getSession(false);
        UserPrincipal principal = SecurityUtils.currentPrincipal().orElse(null);
        String sessionId = session == null ? null : session.getId();
        String tgt = ticketStore.tgtOfSession(sessionId);

        int notified = 0;
        int failed = 0;
        List<String> targets = new ArrayList<>();
        if (tgt != null) {
            Map<String, String> visited = ticketStore.visitedServices(tgt);
            String logoutRequest = CasXml.logoutRequest(
                    sessionId == null ? tgt : sessionId,
                    OffsetDateTime.now().format(DateTimeFormatter.ISO_OFFSET_DATE_TIME));
            for (Map.Entry<String, String> entry : visited.entrySet()) {
                Long recordId = parseLong(entry.getKey());
                if (recordId == null) {
                    continue;
                }
                CasServiceRecord record = registry.findById(tenantId, recordId);
                if (record == null || record.getLogoutUrl() == null || record.getLogoutUrl().isBlank()) {
                    continue;
                }
                targets.add(record.getName());
                if (backChannelClient.deliverLogoutRequest(record.getLogoutUrl(), logoutRequest)) {
                    notified++;
                } else {
                    failed++;
                    log.warn("CAS 单点登出通知失败，继续登出流程: service={}, logoutUrl={}",
                            record.getName(), record.getLogoutUrl());
                }
            }
        }

        if (tgt != null) {
            ticketStore.destroyTgt(tgt, sessionId);
        }
        loginOrchestrator.logout(request, response, LOGOUT_REASON);

        Map<String, Object> detail = new LinkedHashMap<>();
        detail.put("tgt", tgt == null ? null : mask(tgt));
        detail.put("sessionId", sessionId);
        detail.put("sloTargets", targets);
        detail.put("sloNotified", notified);
        detail.put("sloFailed", failed);
        audit("cas.logout", tenantId, null, null, service, ip, AuditResult.SUCCESS, null, null, null,
                principal == null ? null : principal.getId(),
                principal == null ? null : principal.getUsername(),
                principal == null ? null : principal.getPrincipalType(), detail);

        if (service != null) {
            CasServiceRegistry.Match match = registry.match(tenantId, service);
            if (match.matched()) {
                // 命中白名单才允许跳回；否则渲染登出页，绝不重定向到未注册 URL
                return Response.redirect(service);
            }
            log.info("CAS 登出携带的 service 未命中白名单，仅渲染登出页: service={}", service);
        }
        return Response.html(CasHtmlPages.logoutSuccess(notified, failed));
    }

    // ==================================================================== 属性释放

    /**
     * CAS 3.0 属性释放：主体属性 -> 协议桥接改名 -> 服务白名单过滤。
     * 白名单为空表示不释放任何属性（默认拒绝，不默认全放）。
     */
    private Map<String, List<String>> releaseAttributes(CasServiceRecord record, UserPrincipal principal,
                                                        long tenantId, Long appId) {
        Map<String, String> whitelist = registry.attributeWhitelist(record);
        if (whitelist.isEmpty()) {
            return Map.of();
        }
        Map<String, Object> bridged =
                bridgeService.mapClaimsForApp(tenantId, appId, principalAttributes(principal));
        Map<String, List<String>> released = new LinkedHashMap<>();
        for (Map.Entry<String, String> entry : whitelist.entrySet()) {
            Object value = bridged.get(entry.getValue());
            if (value == null) {
                continue;
            }
            List<String> values = stringify(value);
            if (!values.isEmpty()) {
                released.put(entry.getKey(), values);
            }
        }
        return released;
    }

    /** 主体可释放的候选属性集合，扩展属性（含上游 IdP 带来的 claim）可覆盖同名基础属性。 */
    private Map<String, Object> principalAttributes(UserPrincipal principal) {
        Map<String, Object> all = new LinkedHashMap<>();
        putIfPresent(all, "username", principal.getUsername());
        putIfPresent(all, "displayName", principal.getDisplayName());
        putIfPresent(all, "email", principal.getEmail());
        putIfPresent(all, "mobile", principal.getMobile());
        putIfPresent(all, "locale", principal.getLocale());
        putIfPresent(all, "tenantCode", principal.getTenantCode());
        putIfPresent(all, "principalType", principal.getPrincipalType());
        putIfPresent(all, "primaryOrgId", principal.getPrimaryOrgId());
        putIfPresent(all, "primaryOrgName", principal.getPrimaryOrgName());
        putIfPresent(all, "orgIds", principal.getOrgIds());
        putIfPresent(all, "groupCodes", principal.getGroupCodes());
        putIfPresent(all, "roleCodes", principal.getRoleCodes());
        putIfPresent(all, "scopes", principal.getScopes());
        if (principal.getAttributes() != null) {
            principal.getAttributes().forEach((key, value) -> {
                if (key != null && value != null) {
                    all.put(key, value);
                }
            });
        }
        return all;
    }

    private static void putIfPresent(Map<String, Object> target, String key, Object value) {
        if (value == null) {
            return;
        }
        if (value instanceof Collection<?> collection && collection.isEmpty()) {
            return;
        }
        if (value instanceof String s && s.isBlank()) {
            return;
        }
        target.put(key, value);
    }

    /** 多值属性（如 roleCodes）要输出多个同名 &lt;cas:xxx&gt; 元素。 */
    private static List<String> stringify(Object value) {
        List<String> values = new ArrayList<>();
        if (value instanceof Collection<?> collection) {
            for (Object item : collection) {
                if (item != null && !String.valueOf(item).isBlank()) {
                    values.add(String.valueOf(item));
                }
            }
            return values;
        }
        if (value instanceof Object[] array) {
            for (Object item : array) {
                if (item != null && !String.valueOf(item).isBlank()) {
                    values.add(String.valueOf(item));
                }
            }
            return values;
        }
        String text = String.valueOf(value);
        if (!text.isBlank()) {
            values.add(text);
        }
        return values;
    }

    // ==================================================================== 报文与 URL 工具

    private Response failure(ValidateMode mode, String code, String description) {
        if (mode == ValidateMode.V1_TEXT) {
            return Response.text(CasXml.validateV1(null));
        }
        return Response.xml(CasXml.failure(code, description));
    }

    /** 追加/替换 ticket 查询参数，保留 service 原有编码，不重复转义。 */
    static String appendTicket(String service, String ticket) {
        try {
            // 票据字符集只有 [A-Za-z0-9-]，本身即 URI 安全，因此可以按「已编码」重建，
            // 避免 build().encode() 把 service 里原有的 %XX 二次编码成 %25XX
            return UriComponentsBuilder.fromUriString(service)
                    .replaceQueryParam("ticket", ticket)
                    .build(true)
                    .toUriString();
        } catch (IllegalArgumentException e) {
            log.debug("service 无法按已编码 URI 解析，改用逐字节拼接: {}", e.getMessage());
            return appendTicketManually(service, ticket);
        }
    }

    private static String appendTicketManually(String service, String ticket) {
        String base = service;
        String fragment = "";
        int hash = service.indexOf('#');
        if (hash >= 0) {
            base = service.substring(0, hash);
            fragment = service.substring(hash);
        }
        int question = base.indexOf('?');
        String path = question < 0 ? base : base.substring(0, question);
        List<String> kept = new ArrayList<>();
        if (question >= 0) {
            for (String pair : base.substring(question + 1).split("&")) {
                if (pair.isEmpty()) {
                    continue;
                }
                int eq = pair.indexOf('=');
                String name = eq < 0 ? pair : pair.substring(0, eq);
                if (!"ticket".equals(name)) {
                    kept.add(pair);
                }
            }
        }
        kept.add("ticket=" + URLEncoder.encode(ticket, StandardCharsets.UTF_8));
        return path + "?" + String.join("&", kept) + fragment;
    }

    /** 控制台登录页回跳契约：/login?redirect=&lt;URLEncoder.encode(原始完整请求 URL, UTF_8)&gt; */
    static String loginPageRedirect(String targetUrl) {
        return LOGIN_PAGE + "?" + REDIRECT_PARAM + "=" + URLEncoder.encode(targetUrl, StandardCharsets.UTF_8);
    }

    private String withRenewNonce(String originalUrl) {
        String nonce = ticketStore.issueRenewNonce();
        try {
            return UriComponentsBuilder.fromUriString(originalUrl)
                    .replaceQueryParam(RENEW_NONCE_PARAM, nonce)
                    .build(true)
                    .toUriString();
        } catch (IllegalArgumentException e) {
            String separator = originalUrl.contains("?") ? "&" : "?";
            return originalUrl + separator + RENEW_NONCE_PARAM + "=" + nonce;
        }
    }

    /** 还原浏览器发起的完整请求 URL（含查询串），作为登录后的回跳目标。 */
    static String originalRequestUrl(HttpServletRequest request) {
        StringBuffer url = request.getRequestURL();
        String query = request.getQueryString();
        return query == null || query.isBlank() ? url.toString() : url + "?" + query;
    }

    /** 审计与日志中的票据表示：前缀 + SHA-256 摘要，绝不出现明文。 */
    static String mask(String ticket) {
        if (ticket == null) {
            return null;
        }
        int cut = Math.min(ticket.length(), 7);
        return ticket.substring(0, cut) + ":" + CodecUtils.sha256Hex(ticket).substring(0, 16);
    }

    private static Long parseLong(String value) {
        try {
            return Long.valueOf(value);
        } catch (Exception e) {
            return null;
        }
    }

    private static boolean isTrue(String value) {
        return value != null && ("true".equalsIgnoreCase(value.trim()) || "1".equals(value.trim()));
    }

    private static String trimOrNull(String value) {
        return value == null || value.isBlank() ? null : value.trim();
    }

    // ==================================================================== 审计

    private void auditValidation(ValidateMode mode, long tenantId, Long serviceRecordId, String serviceName,
                                 String service, String ip, AuditResult result, String errorCode,
                                 String errorMessage, Long appId, String ticket,
                                 UserPrincipal principal, Map<String, Object> extra) {
        String eventType = result == AuditResult.SUCCESS ? "cas.ticket_validated" : "cas.ticket_invalid";
        Map<String, Object> detail = new LinkedHashMap<>();
        detail.put("endpoint", mode.name());
        if (ticket != null) {
            detail.put("ticket", mask(ticket));
        }
        if (extra != null) {
            detail.putAll(extra);
        }
        audit(eventType, tenantId, serviceRecordId, serviceName, service, ip, result, errorCode, errorMessage,
                appId,
                principal == null ? null : principal.getId(),
                principal == null ? null : principal.getUsername(),
                principal == null ? null : principal.getPrincipalType(),
                detail);
    }

    private void audit(String eventType, long tenantId, Long serviceRecordId, String serviceName,
                       String service, String ip, AuditResult result, String errorCode,
                       String errorMessage, Long appId, Long actorId, String actorName,
                       String actorType, Map<String, Object> detail) {
        AuditEvent event = AuditEvent.builder()
                .tenantId(tenantId)
                .category(AuditCategory.AUTHENTICATION)
                .eventType(eventType)
                .action(AUTH_METHOD.toLowerCase(Locale.ROOT))
                .result(result)
                .severity(result == AuditResult.SUCCESS ? AuditSeverity.INFO : AuditSeverity.WARN)
                .actorType(actorType == null ? UserPrincipal.TYPE_USER : actorType)
                .actorId(actorId == null ? null : String.valueOf(actorId))
                .actorName(actorName)
                .actorIp(ip)
                .targetType("CAS_SERVICE")
                .targetId(serviceRecordId == null ? null : String.valueOf(serviceRecordId))
                .targetName(serviceName)
                .appId(appId)
                .resource(service == null ? "cas" : truncate(service, 512))
                .errorCode(errorCode)
                .errorMessage(errorMessage == null ? null : truncate(errorMessage, 512))
                .build();
        if (detail != null) {
            detail.forEach(event::addDetail);
        }
        auditService.record(event);
    }

    private static String truncate(String value, int max) {
        if (value == null || value.length() <= max) {
            return value;
        }
        return value.substring(0, max);
    }
}
