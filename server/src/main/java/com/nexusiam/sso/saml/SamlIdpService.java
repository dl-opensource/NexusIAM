package com.nexusiam.sso.saml;

import com.nexusiam.app.entity.AppEntity;
import com.nexusiam.app.service.AppService;
import com.nexusiam.app.support.AppProtocol;
import com.nexusiam.audit.AuditCategory;
import com.nexusiam.audit.AuditEvent;
import com.nexusiam.audit.AuditResult;
import com.nexusiam.audit.AuditSeverity;
import com.nexusiam.audit.AuditService;
import com.nexusiam.auth.LoginOrchestrator;
import com.nexusiam.authz.support.AppAccessGuard;
import com.nexusiam.common.api.BizException;
import com.nexusiam.common.api.ErrorCode;
import com.nexusiam.common.security.SecurityUtils;
import com.nexusiam.common.tenant.TenantContext;
import com.nexusiam.common.tenant.TenantResolver;
import com.nexusiam.common.util.IpUtils;
import com.nexusiam.identity.principal.UserPrincipal;
import com.nexusiam.session.spi.SessionPort;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import jakarta.servlet.http.HttpSession;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.stereotype.Service;
import org.w3c.dom.Document;
import org.w3c.dom.Element;

import java.nio.charset.StandardCharsets;
import java.security.PublicKey;
import java.time.Instant;
import java.time.ZoneId;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Objects;
import java.util.Optional;

/**
 * SAML 2.0 IdP 协议编排：AuthnRequest -> AuthnResponse、LogoutRequest -> LogoutResponse、IdP 元数据，
 * 以及 IdP-Initiated（unsolicited）SSO。
 *
 * <p>会话建立/销毁一律走 {@link LoginOrchestrator}，本类不直接操作 SecurityContext 与 Session 注册表。</p>
 */
@Slf4j
@Service
@RequiredArgsConstructor
public class SamlIdpService {

    /**
     * SP 发起的 SAML SLO。必须取自 {@link SessionPort#REASONS}：自造的 {@code "SAML_SLO"}
     * 会被 {@code SessionService.normalizeReason} 回落成 {@code USER}，
     * 于是「某个 SP 替用户发起了单点登出」在会话审计里显示成「用户自己点了退出」。
     */
    private static final String LOGOUT_REASON_SLO = SessionPort.REASON_SLO;
    /**
     * {@code ForceAuthn="true"} 要求重新认证而销毁旧会话。同样不能自造字面量，
     * 且刻意不折叠成 {@code USER}——它是排查「登录后又被弹回登录页」循环的关键线索。
     */
    private static final String LOGOUT_REASON_FORCE_AUTHN = SessionPort.REASON_FORCE_AUTHN;
    private static final int RELAY_STATE_LIMIT = 512;
    private static final String TARGET_TYPE = "SAML_SP";
    /** nxi_app.sso_initiation 词表，与 {@code AppService.SSO_INITIATIONS} 同源（那边是 private）。 */
    private static final String INITIATION_SP = "SP";
    private static final String INITIATION_IDP = "IDP";
    private static final String INITIATION_BOTH = "BOTH";

    private final SamlSpService samlSpService;
    private final SamlSigningKeyResolver signingKeyResolver;
    private final SamlIdpEndpoints endpoints;
    private final TenantResolver tenantResolver;
    private final AuditService auditService;
    private final LoginOrchestrator loginOrchestrator;
    private final AppService appService;
    /**
     * 授权模式（{@code nxi_app.authorization_mode}）的唯一判定实现，与另外四个调用点共用：
     * OIDC 授权码、CAS、Forward Auth 与 JWT 直发。本类只有一个调用点（{@link #requireEntitled}），
     * 但被两个入口复用（SP 发起 / IdP 发起）——所以口径是「五个协议、六条入口、五个判定点」，
     * 设备码流程刻意不在其中。
     */
    private final AppAccessGuard appAccessGuard;

    // ================================================================== 元数据

    public byte[] idpMetadata(String tenantCode) {
        Long tenantId = resolveTenantId(tenantCode);
        SamlSigningKeyResolver.SamlPublicMaterial material =
                signingKeyResolver.resolveForMetadata(tenantId, null);
        Document document = SamlIdpMetadataBuilder.build(
                endpoints.entityId(tenantCode),
                endpoints.ssoUrl(tenantCode),
                endpoints.sloUrl(tenantCode),
                material,
                SamlConstants.NAMEID_FORMATS);
        return SamlXmlSupport.toBytes(document);
    }

    // ================================================================== SSO

    public SamlHttpOutcome handleSso(String tenantCode, HttpServletRequest http, HttpServletResponse response,
                                     boolean redirectBinding) {
        Map<String, List<String>> rawParams = redirectBinding
                ? SamlRequestParser.rawQueryParams(http.getQueryString())
                : Map.<String, List<String>>of();
        String idpEntityId = endpoints.entityId(tenantCode);
        SamlSpEntity sp = null;
        String inResponseTo = null;
        try {
            byte[] xml = decodeSsoRequest(http, redirectBinding, rawParams);
            SamlRequestParser.AuthnRequest request = SamlRequestParser.parseAuthnRequest(xml);
            inResponseTo = request.id();
            sp = samlSpService.requireActiveByEntityId(spTenantScope(tenantCode), request.issuer());
            verifyAuthnRequestSignature(sp, request, redirectBinding, rawParams);
            SamlRequestParser.requireFresh(request.issueInstant());
            requireSupportedBinding(sp, request);
            requireMatchingAcsUrl(sp, request);

            Optional<UserPrincipal> current = SecurityUtils.currentPrincipal();
            if (current.isEmpty()) {
                if (request.isPassive()) {
                    // 规范：IsPassive="true" 时不许把用户带去交互式登录页
                    return failureOutcome(sp, idpEntityId, request.id(), relayState(sp, http, redirectBinding, rawParams),
                            SamlConstants.STATUS_REQUESTER, SamlConstants.STATUS_NO_PASSIVE,
                            "当前没有已认证会话，且 SP 要求 IsPassive，拒绝交互式登录");
                }
                auditRequestRejected(sp, idpEntityId, request, http, "no_session", null);
                return SamlHttpOutcome.redirect(loginRedirect(http));
            }

            UserPrincipal principal = current.get();
            /*
             * 登录态与 SP 的租户可以不是一回事：会话 Cookie 的名字按 TenantContext 选，
             * 而 /saml2/** 上的租户只来自域名或默认租户（TenantResolveFilter 在这条路径上没有
             * client_id 可用）。所以「在 A 租户登录着的人拿 B 租户的 SP 发起 AuthnRequest」是可能的。
             * 这一步排在强制重新认证之前：跨租户的主体注定会被拒，先踢登录页只会多转一圈。
             */
            requirePrincipalOfSpTenant(sp, principal);
            boolean forceAuthn = sp.forceAuthnEnabled() || request.forceAuthn();
            if (forceAuthn && !sessionEstablishedAfter(http, principal, request.issueInstant())) {
                auditRequestRejected(sp, idpEntityId, request, http, "force_authn_relogin", null);
                loginOrchestrator.logout(http, response, LOGOUT_REASON_FORCE_AUTHN);
                return SamlHttpOutcome.redirect(loginRedirect(http));
            }
            /*
             * SP-Initiated 同样要判授权模式。只校验「SP 是否注册、是否要求重新认证」时，
             * 未被授权的用户只要 SP 发起一次 AuthnRequest 就能拿到断言，
             * 与 IdP-Initiated 的判定不一致，同一个应用得到两种结论。
             *
             * 放在强制重新认证之后：ForceAuthn 的用户马上会被踢回登录页，
             * 此时先判授权只会多发一条「无权访问」的拒绝审计，而真正的原因是「还没认证」。
             */
            requireAppEntitled(sp, principal, http);
            return successOutcome(sp, idpEntityId, request, principal, http,
                    relayState(sp, http, redirectBinding, rawParams));
        } catch (SamlProtocolException e) {
            log.warn("SAML SSO 协议错误: {}", e.getMessage());
            return protocolFailure(sp, idpEntityId, inResponseTo, http, redirectBinding, rawParams,
                    e.getTopLevelStatus(), e.getStatusCode(), e.getMessage());
        } catch (BizException e) {
            log.warn("SAML SSO 被拒绝: code={} msg={}", e.getCode(), e.getMessage());
            return protocolFailure(sp, idpEntityId, inResponseTo, http, redirectBinding, rawParams,
                    samlTopLevelOf(e), samlStatusOf(e), e.getMessage());
        } catch (RuntimeException e) {
            log.error("SAML SSO 处理失败", e);
            return protocolFailure(sp, idpEntityId, inResponseTo, http, redirectBinding, rawParams,
                    SamlConstants.STATUS_RESPONDER, null,
                    "IdP 内部错误: " + SamlXmlSupport.safeMessage(e));
        }
    }

    private SamlHttpOutcome successOutcome(SamlSpEntity sp, String idpEntityId,
                                           SamlRequestParser.AuthnRequest request, UserPrincipal principal,
                                           HttpServletRequest http, String relayState) {
        SamlSigningKeyResolver.SamlSigningMaterial material = signingKeyResolver.resolveForSigning(sp);
        SamlNameIdResolver.ResolvedNameId nameId =
                SamlNameIdResolver.resolve(principal, sp, request.nameIdPolicyFormat());
        List<SamlAttributeResolver.SamlAttribute> attributes =
                SamlAttributeResolver.resolve(principal, samlSpService.attributeMappingOf(sp));

        SamlResponseBuilder.AssertionSpec spec = new SamlResponseBuilder.AssertionSpec(
                idpEntityId,
                sp.getEntityId(),
                sp.getAcsUrl(),
                request.id(),
                nameId,
                attributes,
                sessionIndexOf(principal, http),
                authnInstantOf(principal),
                sp.signAssertionEnabled(),
                sp.signResponseEnabled(),
                sp.encryptAssertionEnabled(),
                sp.assertionEncryptionCertificate(),
                material.privateKey(),
                material.certificatePem(),
                material.xmlSignatureMethod());

        SamlResponseBuilder.BuiltResponse built = SamlResponseBuilder.buildSuccess(spec);
        byte[] xml = SamlXmlSupport.toBytes(built.document());
        auditAssertionIssued(sp, idpEntityId, principal, request.id(), nameId, attributes, built,
                xml.length, http, null);
        return deliver(sp, xml, relayState);
    }

    /** 断言只投递到 SP 注册的 ACS 地址，绑定方式也只认注册值。 */
    private SamlHttpOutcome deliver(SamlSpEntity sp, byte[] responseXml, String relayState) {
        String binding = sp.getAcsBinding() == null
                ? SamlSpEntity.BINDING_POST : sp.getAcsBinding().toUpperCase(Locale.ROOT);
        if (SamlSpEntity.BINDING_ARTIFACT.equals(binding)) {
            return SamlHttpOutcome.html(501, SamlBindingSupport.artifactUnsupportedPage(sp.getEntityId()));
        }
        String encoded = SamlBindingCodec.encodeBase64(responseXml);
        return SamlHttpOutcome.html(SamlBindingSupport.postBindingForm(sp.getAcsUrl(), encoded, relayState));
    }

    // ============================================================ IdP-Initiated SSO

    /**
     * IdP-Initiated（unsolicited）SSO：用户在本平台点应用入口直接发起，整条链路上没有任何 AuthnRequest。
     *
     * <p>与 SP-Initiated 有三处刻意不同，都是 Web SSO Profile 对主动响应的要求：</p>
     * <ul>
     *   <li><b>Response 与 SubjectConfirmationData 两处都不写 InResponseTo</b>。InResponseTo 的语义就是
     *       「本响应在回答某个 AuthnRequest」，SP 会拿它去关联自己发出过的请求；主动响应带上它，
     *       SP 永远查不到对应请求，主流实现一律拒收。</li>
     *   <li><b>Destination / Recipient / Audience 一律取注册值</b>，不接受任何请求参数覆盖。
     *       SP-Initiated 路径下 AssertionConsumerServiceURL 至少受 AuthnRequest 签名保护，
     *       而这里的入口只是一个 GET，让查询串决定断言投递地址会形成断言转发通道。</li>
     *   <li><b>失败一律渲染可读 HTML，不回失败 Response</b>。ACS 并未在等待响应，
     *       把 Status=RequestDenied POST 过去只会让用户落在 SP 的报错页上，看不到真正的原因。</li>
     * </ul>
     */
    public SamlHttpOutcome handleIdpInitiatedSso(String tenantCode, String appCode,
                                                 HttpServletRequest http, HttpServletResponse response) {
        SamlSpEntity sp = null;
        String idpEntityId = null;
        try {
            Optional<UserPrincipal> current = SecurityUtils.currentPrincipal();
            if (current.isEmpty()) {
                auditIdpInitiatedRejected(null, null, appCode, http, "no_session", null);
                return SamlHttpOutcome.redirect(loginRedirect(http));
            }
            UserPrincipal principal = current.get();
            Long tenantId = initiationTenantScope(tenantCode, appCode, principal);
            AppEntity app = appService.requireByAppCode(tenantId, appCode);
            requireIdpInitiatable(app);
            requireEntitled(app, principal, http);
            sp = requireSpOfApp(app);
            idpEntityId = endpoints.entityId(idpTenantCode(tenantCode, sp));
            requireAcsUrl(sp);
            requirePostAcsBinding(sp);

            // 没有 AuthnRequest 就没有 IssueInstant 可作参照，改用「点击发生的此刻」：会话必须是刚建立的
            // （容忍 CLOCK_SKEW_SECONDS 偏移），否则先强制重新认证。重新登录后 LoginOrchestrator 会刷新
            // lastLoginAt，回到本入口即判定通过，循环必然终止。
            if (sp.forceAuthnEnabled() && !sessionEstablishedAfter(http, principal, Instant.now())) {
                auditIdpInitiatedRejected(sp, idpEntityId, app.getCode(), http, "force_authn_relogin", null);
                loginOrchestrator.logout(http, response, LOGOUT_REASON_FORCE_AUTHN);
                return SamlHttpOutcome.redirect(loginRedirect(http));
            }
            return unsolicitedOutcome(sp, idpEntityId, app, principal, http);
        } catch (SamlProtocolException e) {
            log.warn("SAML IdP-Initiated SSO 协议错误(appCode={}): {}", appCode, e.getMessage());
            auditIdpInitiatedRejected(sp, idpEntityId, appCode, http, e.getStatusCode(), e.getMessage());
            return initiationFailure(statusOf(e), e.getMessage(), null);
        } catch (BizException e) {
            log.warn("SAML IdP-Initiated SSO 被拒绝(appCode={}): code={} msg={}", appCode, e.getCode(), e.getMessage());
            auditIdpInitiatedRejected(sp, idpEntityId, appCode, http, String.valueOf(e.getCode()), e.getMessage());
            return initiationFailure(statusOf(e), e.getMessage(), null);
        } catch (RuntimeException e) {
            log.error("SAML IdP-Initiated SSO 处理失败(appCode={})", appCode, e);
            auditIdpInitiatedRejected(sp, idpEntityId, appCode, http, "internal_error",
                    SamlXmlSupport.safeMessage(e));
            return initiationFailure(503, "IdP 内部错误，无法签发断言", SamlXmlSupport.safeMessage(e));
        }
    }

    /** 复用 SP-Initiated 的同一套构造/签名/投递机制，唯一区别是 inResponseTo 传 null。 */
    private SamlHttpOutcome unsolicitedOutcome(SamlSpEntity sp, String idpEntityId, AppEntity app,
                                               UserPrincipal principal, HttpServletRequest http) {
        // 先验 RelayState 再签名：否则一条超长配置就能让 IdP 白签一次断言，还留下一条「已签发」的审计
        String relayState = configuredRelayState(sp);
        SamlSigningKeyResolver.SamlSigningMaterial material = signingKeyResolver.resolveForSigning(sp);
        // 没有 NameIDPolicy，格式完全由 SP 注册的 name_id_format 决定
        SamlNameIdResolver.ResolvedNameId nameId = SamlNameIdResolver.resolve(principal, sp, null);
        List<SamlAttributeResolver.SamlAttribute> attributes =
                SamlAttributeResolver.resolve(principal, samlSpService.attributeMappingOf(sp));

        SamlResponseBuilder.AssertionSpec spec = new SamlResponseBuilder.AssertionSpec(
                idpEntityId,
                sp.getEntityId(),
                sp.getAcsUrl(),
                null,
                nameId,
                attributes,
                sessionIndexOf(principal, http),
                authnInstantOf(principal),
                sp.signAssertionEnabled(),
                sp.signResponseEnabled(),
                sp.encryptAssertionEnabled(),
                sp.assertionEncryptionCertificate(),
                material.privateKey(),
                material.certificatePem(),
                material.xmlSignatureMethod());

        SamlResponseBuilder.BuiltResponse built = SamlResponseBuilder.buildSuccess(spec);
        byte[] xml = SamlXmlSupport.toBytes(built.document());
        auditAssertionIssued(sp, idpEntityId, principal, null, nameId, attributes, built, xml.length, http,
                app.getCode());
        return deliver(sp, xml, relayState);
    }

    /**
     * IdP-Initiated 路径<b>不接受任何 RelayState 请求参数</b>，只用管理员在 SP 上填的 defaultRelayState。
     *
     * <p>RelayState 在 SP 侧通常就是登录后的跳转目标，让一个未签名的 GET 查询串决定它，
     * 等于把「断言 + 跳转目标」一起交给攻击者；SP-Initiated 那边的 RelayState 至少还伴随着一个可验签的
     * AuthnRequest。表单里的值由 {@link SamlBindingSupport#postBindingForm} 统一 HTML 转义，
     * 长度上限这里再兜一次（历史行可能写在 512 字节校验上线之前）。</p>
     */
    private String configuredRelayState(SamlSpEntity sp) {
        String value = sp.getDefaultRelayState();
        if (!SamlXmlSupport.hasText(value)) {
            return null;
        }
        if (value.getBytes(StandardCharsets.UTF_8).length > RELAY_STATE_LIMIT) {
            throw new BizException(ErrorCode.VALIDATION_FAILED,
                    "SP 配置的 defaultRelayState 超过 " + RELAY_STATE_LIMIT + " 字节，无法随断言一起投递");
        }
        return value;
    }

    /**
     * 租户范围。
     *
     * <p>路径带了 tenantCode 就按它解析（同时校验租户存在且启用），并要求与登录主体同租户 ——
     * 平台管理员可以代租户签发，规则与控制台的 {@code SecurityUtils.requireSameTenant} 一致。
     * 没带就取主体自己的租户；绝不用 {@code TenantContext.tenantId()}，理由见 {@link #spTenantScope}。</p>
     */
    private Long initiationTenantScope(String tenantCode, String appCode, UserPrincipal principal) {
        if (SamlXmlSupport.hasText(tenantCode)) {
            Long tenantId = resolveTenantId(tenantCode);
            SecurityUtils.requireSameTenant(tenantId);
            return tenantId;
        }
        Long tenantId = principal.getTenantId();
        if (tenantId == null || tenantId == TenantContext.PLATFORM_TENANT_ID) {
            throw new BizException(ErrorCode.BAD_REQUEST, "无法确定租户，请改用带租户的入口 "
                    + endpoints.ssoInitiateUrl("{tenantCode}", appCode));
        }
        return tenantId;
    }

    /**
     * Issuer 必须与管理员在「SAML 服务方」详情里看到、并提供给 SP 的那一个完全一致。
     *
     * <p>那边展示的是 {@code SamlSpService.toVO} 按 SP 自己的租户算出的 tenant-qualified entityID，
     * 所以无限定入口 /saml2/sso/initiate/{appCode} 也要从 SP 的租户反查租户编码，
     * 否则会签出一个 SP 从未见过的 Issuer，被当成未知 IdP 拒收。</p>
     */
    private String idpTenantCode(String tenantCode, SamlSpEntity sp) {
        if (SamlXmlSupport.hasText(tenantCode)) {
            return tenantCode.trim();
        }
        return tenantResolver.resolveById(sp.getTenantId())
                .map(TenantResolver.TenantInfo::code)
                .orElse(null);
    }

    /** 应用侧闸门：协议必须是 SAML2、应用必须启用、并且这个应用确实开放了 IdP 发起。 */
    private void requireIdpInitiatable(AppEntity app) {
        AppProtocol protocol = AppProtocol.parse(app.getProtocol());
        if (protocol != AppProtocol.SAML2) {
            throw new BizException(ErrorCode.PROTOCOL_UNSUPPORTED, "应用 " + app.getCode() + " 的协议是 "
                    + protocol.name() + "，不能走 SAML IdP-Initiated 单点登录");
        }
        String status = upperOr(app.getStatus(), AppService.STATUS_ACTIVE);
        if (!AppService.STATUS_ACTIVE.equals(status)) {
            throw new BizException(ErrorCode.OPERATION_NOT_ALLOWED,
                    "应用 " + app.getCode() + " 当前状态为 " + status + "，只有 ACTIVE 的应用可以发起单点登录");
        }
        String initiation = upperOr(app.getSsoInitiation(), INITIATION_SP);
        if (!INITIATION_IDP.equals(initiation) && !INITIATION_BOTH.equals(initiation)) {
            throw new BizException(ErrorCode.OPERATION_NOT_ALLOWED, "应用 " + app.getCode()
                    + " 的「SSO 发起方」为 " + initiation + "，没有开放 IdP 发起的单点登录；"
                    + "请在应用设置中改为 IDP 或 BOTH");
        }
    }

    private SamlSpEntity requireSpOfApp(AppEntity app) {
        if (app.getSamlSpId() == null) {
            throw new BizException(ErrorCode.OPERATION_NOT_ALLOWED, "应用 " + app.getCode()
                    + " 没有关联 SAML SP（samlSpId 为空），无法签发断言；"
                    + "请先在「SAML 服务方」中注册 SP，再在应用设置里选中它");
        }
        SamlSpEntity sp = samlSpService.requireActive(app.getSamlSpId());
        // 保存期已校验归属，这里兜的是存量脏行：指错一行就会把断言投到另一个租户的 ACS 上
        if (!Objects.equals(app.getTenantId(), sp.getTenantId())) {
            throw new BizException(ErrorCode.TENANT_FORBIDDEN,
                    "应用 " + app.getCode() + " 关联的 SAML SP 不属于同一租户，配置有误");
        }
        return sp;
    }

    private void requireAcsUrl(SamlSpEntity sp) {
        if (!SamlXmlSupport.hasText(sp.getAcsUrl())) {
            throw new BizException(ErrorCode.OPERATION_NOT_ALLOWED, "SAML SP " + sp.getEntityId()
                    + " 没有配置 ACS 地址（AssertionConsumerServiceURL），断言无处投递；"
                    + "请在「SAML 服务方」中补全 acsUrl，或重新解析一次 SP 元数据");
        }
    }

    /**
     * SP-Initiated 上反查「这条 SSO 登的是哪个应用」。
     *
     * <p>SP 没有被任何应用引用时直接放行：没有应用就没有 {@code authorization_mode} 可读，
     * 而这条链路上其他环节（SP 是否启用、ACS 是否注册、签名是否对得上）一个都没少。
     * 把「没关联应用」当成拒绝会把只配了 SP 的老部署整体挡在外面。</p>
     *
     * <p>反查出来的应用必须与 SP 同租户：{@code findBySamlSpId} 已按 SP 的租户收窄查询，
     * 正常情况下取回来的应用一定同租户，这里的等值断言是纵深防御——应用的 {@code saml_sp_id}
     * 由平台管理员填写，而 {@code SecurityUtils.requireSameTenant} 对平台管理员直接放行，
     * 所以「B 租户的应用指向 A 租户的 SP」在库上仍可能残留。不拦的话，A 租户的用户一旦从这个 SP 进来，
     * 就会按 B 租户应用自己的授权模式与授权行被判定——依据跨了租户。这里与 IdP-Initiated 的
     * {@code requireSpOfApp} 是同一个不变量，只是方向相反。</p>
     *
     * <p>包内可见：走到这里的正常路径要构造一个能过签名与时效校验的 AuthnRequest，
     * 测试直接调这一段比复刻一条 SAML 报文便宜得多，而这两道闸门（同租户 + 授权模式）
     * 本身不需要协议上下文。</p>
     */
    void requireAppEntitled(SamlSpEntity sp, UserPrincipal principal, HttpServletRequest http) {
        AppEntity app = appService.findBySamlSpId(sp.getTenantId(), sp.getId());
        if (app == null) {
            return;
        }
        if (!Objects.equals(app.getTenantId(), sp.getTenantId())) {
            throw new BizException(ErrorCode.TENANT_FORBIDDEN, "应用 " + app.getCode()
                    + " 关联的 SAML SP 不属于同一租户，配置有误");
        }
        requireEntitled(app, principal, http);
    }

    /**
     * 当前登录主体必须与 SP 属于同一租户。
     *
     * <p><b>为什么这道门必须自己存在。</b>SP-Initiated 上「租户」有两个来源：SP 注册行里的
     * {@code tenant_id}（来自路径上的 tenantCode 或全局 entityID 反查），以及会话 Cookie 里的登录态
     * （它的名字由 {@code TenantContext} 决定，而 {@code /saml2/**} 上的上下文只来自域名或默认租户）。
     * 两者不一致时，签出去的断言 Issuer 正确、签名正确、InResponseTo 也对得上，subject 却是
     * 另一个租户的用户名、属性也是那里的目录数据——下游 SP 完全看不出异常。这与
     * {@code OidcTenantIsolationProvider} 拦的、以及 {@link com.nexusiam.sso.cas.service.CasProtocolService}
     * 在 {@code /cas/login} 上销毁会话重新认证的是同一件事。</p>
     *
     * <p><b>平台管理员放行</b>，与 {@code SecurityUtils.requireSameTenant} 的口径一致
     * （IdP-Initiated 的 {@code initiationTenantScope} 走的也是那一条）。放行不等于能进：应用的
     * {@code authorization_mode} 仍判，显式授权下平台管理员同样需要一行 app-grant。</p>
     *
     * <p><b>主体没有租户时放行并留 WARN</b>，与 OIDC 侧同因：等值断言防的是「A 租户的人拿到 B 租户的
     * 断言」，一个没有租户的主体不构成这个攻击；拒绝则会把一种没预料到、但可能合法的主体类型
     * 整体挡在门外。</p>
     */
    void requirePrincipalOfSpTenant(SamlSpEntity sp, UserPrincipal principal) {
        Long principalTenant = principal.getTenantId();
        Long spTenant = sp.getTenantId();
        if (principalTenant == null || spTenant == null) {
            log.warn("SAML SP-Initiated 无法断言租户等值，跳过: spId={} principalTenant={} spTenant={}",
                    sp.getId(), principalTenant, spTenant);
            return;
        }
        if (principalTenant.equals(spTenant) || Boolean.TRUE.equals(principal.getPlatformAdmin())) {
            return;
        }
        // 日志只写两个租户 id：不写用户名（PII 会进日志文件）。错误文案里两个 id 都不写——
        // 失败 Response 会投到别家 SP 的 ACS，没有理由把任何一侧的标识告诉它
        log.warn("拒绝跨租户 SAML 断言: 主体租户={} SP 租户={}", principalTenant, spTenant);
        throw new BizException(ErrorCode.TENANT_FORBIDDEN,
                "当前登录账号与这个 SAML 服务方不属于同一租户，不能签发断言；请在正确的租户下重新登录");
    }

    /**
     * 授权模式的判定本身在 {@link AppAccessGuard} 里，与 OIDC / CAS / Forward Auth 共用。
     *
     * <p>这里只做错误翻译：{@code BizException} 会被上面的 catch 映射成
     * SAML 的 {@code Status=Requester} 失败 Response（{@code samlTopLevelOf} 把 FORBIDDEN 归到
     * {@code Requester}），而不是让用户落到一个 500。</p>
     */
    private void requireEntitled(AppEntity app, UserPrincipal principal, HttpServletRequest http) {
        AppAccessGuard.Verdict verdict = appAccessGuard.check(app.getTenantId(), app.getId(), app.getCode(),
                app.getAuthorizationMode(), principal, IpUtils.clientIp(http), AppAccessGuard.PEP_SAML);
        if (!verdict.allowed()) {
            throw new BizException(verdict.errorCode(), verdict.message());
        }
    }

    private static String upperOr(String value, String defaultValue) {
        return SamlXmlSupport.hasText(value) ? value.trim().toUpperCase(Locale.ROOT) : defaultValue;
    }

    /** 失败只给人看：绝不返回 200 空表单，也绝不把失败 Response POST 到没人在等的 ACS。 */
    private SamlHttpOutcome initiationFailure(int status, String message, String detail) {
        return SamlHttpOutcome.html(status, SamlBindingSupport.errorPage(
                "无法发起单点登录", SamlXmlSupport.hasText(message) ? message : "请求无法处理", detail));
    }

    private static int statusOf(SamlProtocolException e) {
        if (SamlConstants.STATUS_RESPONDER.equals(e.getTopLevelStatus())) {
            return 503;
        }
        if (SamlConstants.STATUS_REQUEST_UNSUPPORTED.equals(e.getStatusCode())) {
            return 501;
        }
        if (SamlConstants.STATUS_NO_PASSIVE.equals(e.getStatusCode())
                || SamlConstants.STATUS_UNKNOWN_PRINCIPAL.equals(e.getStatusCode())) {
            return 401;
        }
        return 400;
    }

    private static int statusOf(BizException e) {
        int code = e.getCode();
        if (code == ErrorCode.UNAUTHENTICATED.getCode() || code == ErrorCode.SESSION_REVOKED.getCode()) {
            return 401;
        }
        if (code == ErrorCode.FORBIDDEN.getCode() || code == ErrorCode.TENANT_FORBIDDEN.getCode()
                || code == ErrorCode.POLICY_DENIED.getCode()
                || code == ErrorCode.OPERATION_NOT_ALLOWED.getCode()) {
            return 403;
        }
        if (code == ErrorCode.APP_NOT_FOUND.getCode() || code == ErrorCode.SAML_SP_NOT_FOUND.getCode()
                || code == ErrorCode.NOT_FOUND.getCode() || code == ErrorCode.TENANT_NOT_FOUND.getCode()) {
            return 404;
        }
        if (code == ErrorCode.UNSUPPORTED.getCode() || code == ErrorCode.PROTOCOL_UNSUPPORTED.getCode()) {
            return 501;
        }
        if (code == ErrorCode.CRYPTO_ERROR.getCode() || code == ErrorCode.INTERNAL_ERROR.getCode()
                || code == ErrorCode.DB_ERROR.getCode()) {
            return 503;
        }
        return 400;
    }

    // ================================================================== SLO

    public SamlHttpOutcome handleSlo(String tenantCode, HttpServletRequest http, HttpServletResponse response,
                                     boolean redirectBinding) {
        Map<String, List<String>> rawParams = redirectBinding
                ? SamlRequestParser.rawQueryParams(http.getQueryString())
                : Map.<String, List<String>>of();
        String idpEntityId = endpoints.entityId(tenantCode);
        SamlSpEntity sp = null;
        String inResponseTo = null;
        try {
            byte[] xml = decodeSamlMessage(http, redirectBinding, rawParams, SamlConstants.PARAM_SAML_REQUEST);
            SamlRequestParser.LogoutRequest request = SamlRequestParser.parseLogoutRequest(xml);
            inResponseTo = request.id();
            sp = samlSpService.requireActiveByEntityId(spTenantScope(tenantCode), request.issuer());
            requireLogoutSignature(sp, request, redirectBinding, rawParams);
            SamlRequestParser.requireFresh(request.issueInstant());
            if (SamlTime.isExpired(request.notOnOrAfter(), Instant.now())) {
                throw SamlProtocolException.requester(SamlConstants.STATUS_REQUEST_DENIED, "LogoutRequest 已过期");
            }

            UserPrincipal principal = SecurityUtils.currentPrincipal().orElse(null);
            if (principal == null) {
                // 没有本地会话：按规范也应回 Success，SP 侧只是要确认 IdP 收到了
                return logoutResponseOutcome(sp, idpEntityId, request.id(), relayState(sp, http, redirectBinding, rawParams),
                        SamlConstants.STATUS_SUCCESS, null, redirectBinding);
            }
            requireSessionMatch(sp, principal, request, http);
            loginOrchestrator.logout(http, response, LOGOUT_REASON_SLO);
            auditLogout(sp, idpEntityId, principal, request, http, AuditResult.SUCCESS, null);
            return logoutResponseOutcome(sp, idpEntityId, request.id(), relayState(sp, http, redirectBinding, rawParams),
                    SamlConstants.STATUS_SUCCESS, null, redirectBinding);
        } catch (SamlProtocolException e) {
            log.warn("SAML SLO 协议错误: {}", e.getMessage());
            auditLogout(sp, idpEntityId, SecurityUtils.currentPrincipal().orElse(null), null, http,
                    AuditResult.FAILURE, e.getMessage());
            return sloFailure(sp, idpEntityId, inResponseTo, redirectBinding, rawParams, http,
                    e.getTopLevelStatus(), e.getStatusCode(), e.getMessage());
        } catch (BizException e) {
            log.warn("SAML SLO 被拒绝: code={} msg={}", e.getCode(), e.getMessage());
            auditLogout(sp, idpEntityId, SecurityUtils.currentPrincipal().orElse(null), null, http,
                    AuditResult.FAILURE, e.getMessage());
            return sloFailure(sp, idpEntityId, inResponseTo, redirectBinding, rawParams, http,
                    samlTopLevelOf(e), samlStatusOf(e), e.getMessage());
        } catch (RuntimeException e) {
            log.error("SAML SLO 处理失败", e);
            return sloFailure(sp, idpEntityId, inResponseTo, redirectBinding, rawParams, http,
                    SamlConstants.STATUS_RESPONDER, null,
                    "IdP 内部错误: " + SamlXmlSupport.safeMessage(e));
        }
    }

    /**
     * 把 LogoutRequest 与当前会话对齐。
     *
     * <p>SessionIndex 优先（签发断言时写入的就是平台会话 ID）；没有 SessionIndex 时用 NameID 比对
     * ——按同一 SP 的 name_id_format 重新派生当前主体的 NameID，值必须完全一致，
     * 否则任何人都能拿别人的 NameID 把在线用户踢下线。</p>
     */
    private void requireSessionMatch(SamlSpEntity sp, UserPrincipal principal,
                                     SamlRequestParser.LogoutRequest request, HttpServletRequest http) {
        String currentSessionId = sessionIndexOf(principal, http);
        if (SamlXmlSupport.hasText(request.sessionIndex())) {
            if (request.sessionIndex().equals(currentSessionId)
                    || request.sessionIndex().equals(principal.getSessionId())) {
                return;
            }
            throw SamlProtocolException.requester(SamlConstants.STATUS_REQUEST_DENIED,
                    "LogoutRequest 的 SessionIndex 与当前会话不匹配，拒绝登出");
        }
        if (!SamlXmlSupport.hasText(request.nameId())) {
            throw SamlProtocolException.requester(SamlConstants.STATUS_REQUEST_DENIED,
                    "LogoutRequest 既没有 SessionIndex 也没有 NameID，无法定位会话");
        }
        SamlNameIdResolver.ResolvedNameId expected = SamlNameIdResolver.resolve(principal, sp, null);
        if (expected.value().equals(request.nameId())) {
            return;
        }
        throw SamlProtocolException.requester(SamlConstants.STATUS_REQUEST_DENIED,
                "LogoutRequest 的 NameID 与当前会话主体不匹配，拒绝登出");
    }

    private SamlHttpOutcome logoutResponseOutcome(SamlSpEntity sp, String idpEntityId, String inResponseTo,
                                                  String relayState, String topLevelStatus,
                                                  String secondLevelStatus, boolean redirectBinding) {
        if (!SamlXmlSupport.hasText(sp.getSloUrl())) {
            return SamlHttpOutcome.html(200, SamlBindingSupport.errorPage("已登出",
                    "本地会话已销毁。该 SP 没有配置 SingleLogoutService 地址，IdP 无法回送 LogoutResponse。", null));
        }
        SamlSigningKeyResolver.SamlSigningMaterial material = sp.signResponseEnabled()
                ? signingKeyResolver.resolveForSigning(sp) : null;
        Document document = SamlLogoutResponseBuilder.build(idpEntityId, sp.getSloUrl(),
                inResponseTo, topLevelStatus, secondLevelStatus, null,
                material == null ? null : material.privateKey(),
                material == null ? null : material.certificatePem(),
                material == null ? null : material.xmlSignatureMethod());
        byte[] xml = SamlXmlSupport.toBytes(document);

        if (redirectBinding || "REDIRECT".equalsIgnoreCase(sp.getSloBinding())) {
            String query = redirectBindingQuery(xml, relayState, material);
            // 302 的 Location 必须是绝对地址：只给查询串会被浏览器按当前 /saml2/slo 相对解析，
            // 否则 LogoutResponse 会回送到本站，SP 收不到登出回执。
            return SamlHttpOutcome.redirect(sp.getSloUrl() + (sp.getSloUrl().indexOf('?') >= 0
                    ? "&" : "?") + query);
        }
        return SamlHttpOutcome.html(SamlBindingSupport.postBindingForm(sp.getSloUrl(),
                SamlBindingCodec.encodeBase64(xml), relayState));
    }

    /** HTTP-Redirect 绑定回送：raw deflate + Base64，并按规范附上 SigAlg / Signature。 */
    private String redirectBindingQuery(byte[] xml, String relayState,
                                        SamlSigningKeyResolver.SamlSigningMaterial material) {
        return SamlBindingCodec.redirectQuery(SamlConstants.PARAM_SAML_RESPONSE, xml, relayState,
                material == null ? null : material.privateKey(),
                material == null ? null : material.xmlSignatureMethod());
    }

    private SamlHttpOutcome sloFailure(SamlSpEntity sp, String idpEntityId, String inResponseTo,
                                       boolean redirectBinding, Map<String, List<String>> rawParams,
                                       HttpServletRequest http, String topLevelStatus, String secondLevelStatus,
                                       String message) {
        String relayState = relayStateQuietly(sp, http, redirectBinding, rawParams);
        if (sp != null && SamlXmlSupport.hasText(sp.getSloUrl())) {
            try {
                return logoutResponseOutcome(sp, idpEntityId, inResponseTo, relayState,
                        topLevelStatus, secondLevelStatus, redirectBinding);
            } catch (RuntimeException e) {
                log.warn("构造 LogoutResponse 失败，降级为错误页: {}", e.getMessage());
            }
        }
        return SamlHttpOutcome.html(400, SamlBindingSupport.errorPage("SAML 单点登出失败", message, null));
    }

    // ================================================================== 请求解码与验签

    private byte[] decodeSsoRequest(HttpServletRequest http, boolean redirectBinding,
                                    Map<String, List<String>> rawParams) {
        return decodeSamlMessage(http, redirectBinding, rawParams, SamlConstants.PARAM_SAML_REQUEST);
    }

    /**
     * Redirect 绑定从原始查询串取值（百分号编码原样保留后再解一次），
     * 这样参与验签的字符串与容器解码出来的字符串一定一致。
     */
    private byte[] decodeSamlMessage(HttpServletRequest http, boolean redirectBinding,
                                     Map<String, List<String>> rawParams, String paramName) {
        if (redirectBinding) {
            String raw = SamlRequestParser.singleRawParam(rawParams, paramName, "SAML 请求");
            return SamlBindingCodec.decodeRedirect(SamlRequestParser.percentDecode(raw));
        }
        String value = http.getParameter(paramName);
        if (!SamlXmlSupport.hasText(value)) {
            throw SamlProtocolException.requester(SamlConstants.STATUS_REQUEST_DENIED,
                    "请求体缺少 " + paramName + " 参数");
        }
        return SamlBindingCodec.decodePost(value);
    }

    private void verifyAuthnRequestSignature(SamlSpEntity sp, SamlRequestParser.AuthnRequest request,
                                             boolean redirectBinding, Map<String, List<String>> rawParams) {
        boolean required = sp.wantSignedAuthnRequests();
        PublicKey publicKey = spPublicKey(sp, required, "AuthnRequest");
        if (redirectBinding) {
            boolean presented = rawParams.containsKey(SamlConstants.PARAM_SIG_ALG)
                    && rawParams.containsKey(SamlConstants.PARAM_SIGNATURE);
            if (!presented) {
                if (required) {
                    throw SamlProtocolException.requester(SamlConstants.STATUS_REQUEST_DENIED,
                            "该 SP 要求 AuthnRequest 必须签名，但 Redirect 绑定请求未携带 SigAlg/Signature");
                }
                return;
            }
            if (publicKey == null) {
                throw SamlProtocolException.requester(SamlConstants.STATUS_REQUEST_DENIED,
                        "AuthnRequest 带了签名但 SP 未配置证书，无法验签");
            }
            SamlRequestParser.verifyRedirectSignature(rawParams, publicKey,
                    SamlConstants.PARAM_SAML_REQUEST, "AuthnRequest");
            return;
        }
        List<Element> signatures = SamlXmlSignature.signatureChildren(request.element());
        if (signatures.isEmpty()) {
            if (required) {
                throw SamlProtocolException.requester(SamlConstants.STATUS_REQUEST_DENIED,
                        "该 SP 要求 AuthnRequest 必须签名，但 POST 绑定的消息没有内嵌 ds:Signature");
            }
            return;
        }
        if (publicKey == null) {
            throw SamlProtocolException.requester(SamlConstants.STATUS_REQUEST_DENIED,
                    "AuthnRequest 带了内嵌签名但 SP 未配置证书，无法验签");
        }
        SamlRequestParser.verifyEmbeddedSignature(request.element(), publicKey, "AuthnRequest");
    }

    private void requireLogoutSignature(SamlSpEntity sp, SamlRequestParser.LogoutRequest request,
                                        boolean redirectBinding, Map<String, List<String>> rawParams) {
        // LogoutRequest 直接导致会话销毁，必须验签；没有 SP 证书就无法验，一律拒绝
        PublicKey publicKey = spPublicKey(sp, true, "LogoutRequest");
        if (publicKey == null) {
            throw SamlProtocolException.requester(SamlConstants.STATUS_REQUEST_DENIED,
                    "SP 未配置证书（spCertificate），无法验证 LogoutRequest，拒绝执行登出");
        }
        if (redirectBinding) {
            if (!rawParams.containsKey(SamlConstants.PARAM_SIG_ALG)
                    || !rawParams.containsKey(SamlConstants.PARAM_SIGNATURE)) {
                throw SamlProtocolException.requester(SamlConstants.STATUS_REQUEST_DENIED,
                        "Redirect 绑定的 LogoutRequest 缺少 SigAlg/Signature");
            }
            SamlRequestParser.verifyRedirectSignature(rawParams, publicKey,
                    SamlConstants.PARAM_SAML_REQUEST, "LogoutRequest");
            return;
        }
        if (SamlXmlSignature.signatureChildren(request.element()).isEmpty()) {
            throw SamlProtocolException.requester(SamlConstants.STATUS_REQUEST_DENIED,
                    "POST 绑定的 LogoutRequest 没有内嵌 ds:Signature");
        }
        SamlRequestParser.verifyEmbeddedSignature(request.element(), publicKey, "LogoutRequest");
    }

    private PublicKey spPublicKey(SamlSpEntity sp, boolean mandatory, String what) {
        if (!SamlXmlSupport.hasText(sp.getSpCertificate())) {
            if (mandatory) {
                throw SamlProtocolException.requester(SamlConstants.STATUS_REQUEST_DENIED,
                        "该 SP 要求校验 " + what + " 签名，但没有配置 SP 证书，无法验签");
            }
            return null;
        }
        return SamlCertificateSupport.publicKey(sp.getSpCertificate());
    }

    // ================================================================== 校验

    private void requireSupportedBinding(SamlSpEntity sp, SamlRequestParser.AuthnRequest request) {
        String binding = request.protocolBinding();
        if (binding != null && SamlConstants.BINDING_HTTP_ARTIFACT.equals(binding)) {
            throw SamlProtocolException.requester(SamlConstants.STATUS_REQUEST_UNSUPPORTED,
                    "AuthnRequest 指定了 Artifact 绑定，当前 IdP 未部署 ArtifactResolutionService");
        }
        requirePostAcsBinding(sp);
    }

    /** 注册值这一半单独抽出来，IdP-Initiated 没有 AuthnRequest，也要在做任何签名之前先把绑定挡掉。 */
    private void requirePostAcsBinding(SamlSpEntity sp) {
        if (SamlSpEntity.BINDING_ARTIFACT.equalsIgnoreCase(sp.getAcsBinding())) {
            throw SamlProtocolException.requester(SamlConstants.STATUS_REQUEST_UNSUPPORTED,
                    "该 SP 配置的 ACS 绑定为 ARTIFACT，当前 IdP 未部署 ArtifactResolutionService");
        }
    }

    /**
     * AuthnRequest 里带了 AssertionConsumerServiceURL 就必须与注册值一致。
     * 断言最终只投递到注册地址，但先拒绝不一致的请求能立刻暴露配置漂移，
     * 也避免 SP 声明的投递地址与实际投递地址不一致这种可被利用的分歧。
     */
    private void requireMatchingAcsUrl(SamlSpEntity sp, SamlRequestParser.AuthnRequest request) {
        String requested = request.acsUrl();
        if (!SamlXmlSupport.hasText(requested)) {
            return;
        }
        if (!requested.trim().equals(sp.getAcsUrl())) {
            throw SamlProtocolException.requester(SamlConstants.STATUS_REQUEST_DENIED,
                    "AuthnRequest 的 AssertionConsumerServiceURL 与该 SP 注册地址不一致");
        }
    }

    /**
     * force_authn 的循环终止条件：会话必须是在本次 AuthnRequest 之后建立的。
     * 用 HttpSession 创建时间与用户最后登录时间两个独立信号，任一成立即认为已重新认证。
     */
    private boolean sessionEstablishedAfter(HttpServletRequest http, UserPrincipal principal, Instant issueInstant) {
        Instant reference = issueInstant;
        Instant lastLogin = principal.getLastLoginAt() == null
                ? null : principal.getLastLoginAt().atZone(ZoneId.systemDefault()).toInstant();
        if (reference == null) {
            reference = lastLogin;
        }
        if (reference == null) {
            log.warn("AuthnRequest 缺少 IssueInstant 且主体没有登录时间，无法判断是否需要重新认证，按已认证处理");
            return true;
        }
        long skewMillis = SamlConstants.CLOCK_SKEW_SECONDS * 1000L;
        if (lastLogin != null && lastLogin.toEpochMilli() + skewMillis >= reference.toEpochMilli()) {
            return true;
        }
        HttpSession session = http.getSession(false);
        return session != null && session.getCreationTime() + skewMillis >= reference.toEpochMilli();
    }

    private String sessionIndexOf(UserPrincipal principal, HttpServletRequest http) {
        if (SamlXmlSupport.hasText(principal.getSessionId())) {
            return principal.getSessionId();
        }
        HttpSession session = http.getSession(false);
        return session == null ? null : session.getId();
    }

    private Instant authnInstantOf(UserPrincipal principal) {
        return principal.getLastLoginAt() == null
                ? Instant.now()
                : principal.getLastLoginAt().atZone(ZoneId.systemDefault()).toInstant();
    }

    // ================================================================== RelayState / 跳转

    private String relayState(SamlSpEntity sp, HttpServletRequest http, boolean redirectBinding,
                              Map<String, List<String>> rawParams) {
        String value = redirectBinding
                ? SamlRequestParser.percentDecode(
                        SamlRequestParser.firstRawParam(rawParams, SamlConstants.PARAM_RELAY_STATE))
                : http.getParameter(SamlConstants.PARAM_RELAY_STATE);
        if (!SamlXmlSupport.hasText(value)) {
            value = sp == null ? null : sp.getDefaultRelayState();
        }
        if (!SamlXmlSupport.hasText(value)) {
            return null;
        }
        if (value.getBytes(StandardCharsets.UTF_8).length > RELAY_STATE_LIMIT) {
            throw SamlProtocolException.requester(SamlConstants.STATUS_REQUEST_DENIED,
                    "RelayState 超过 " + RELAY_STATE_LIMIT + " 字节");
        }
        return value;
    }

    private String relayStateQuietly(SamlSpEntity sp, HttpServletRequest http, boolean redirectBinding,
                                     Map<String, List<String>> rawParams) {
        try {
            return relayState(sp, http, redirectBinding, rawParams);
        } catch (RuntimeException e) {
            return sp == null ? null : sp.getDefaultRelayState();
        }
    }

    /**
     * 未登录跳转。redirect 参数是编排者与前端约定的契约：
     * {@code /login?redirect=<URLEncoder.encode(原始完整请求 URL 含查询串, UTF_8)>}。
     * 必须带上原始查询串，否则回跳后 Redirect 绑定的签名无法再验证。
     */
    private String loginRedirect(HttpServletRequest http) {
        String path = http.getRequestURI();
        String query = http.getQueryString();
        String original = endpoints.publicRoot() + (path == null ? SamlConstants.PATH_SSO : path)
                + (SamlXmlSupport.hasText(query) ? "?" + query : "");
        return endpoints.loginPath() + "?redirect=" + urlEncode(original);
    }

    private static String urlEncode(String value) {
        return SamlBindingCodec.urlEncode(value);
    }

    // ================================================================== 失败响应

    /** 能定位到 SP 就回一个 SP 可解析的失败 Response，否则回可读错误页（绝不 500）。 */
    private SamlHttpOutcome protocolFailure(SamlSpEntity sp, String idpEntityId, String inResponseTo,
                                            HttpServletRequest http, boolean redirectBinding,
                                            Map<String, List<String>> rawParams,
                                            String topLevelStatus, String secondLevelStatus, String message) {
        auditRequestRejected(sp, idpEntityId, null, http, secondLevelStatus, message);
        return failureOutcome(sp, idpEntityId, inResponseTo,
                relayStateQuietly(sp, http, redirectBinding, rawParams),
                topLevelStatus, secondLevelStatus, message);
    }

    private SamlHttpOutcome failureOutcome(SamlSpEntity sp, String idpEntityId, String inResponseTo,
                                           String relayState, String topLevelStatus, String secondLevelStatus,
                                           String message) {
        if (sp == null || !SamlXmlSupport.hasText(sp.getAcsUrl())) {
            return SamlHttpOutcome.html(400, SamlBindingSupport.errorPage(
                    "SAML 单点登录失败", message == null ? "请求无法处理" : message, null));
        }
        try {
            SamlSigningKeyResolver.SamlSigningMaterial material = sp.signResponseEnabled()
                    ? signingKeyResolver.resolveForSigning(sp) : null;
            Document document = SamlResponseBuilder.buildFailure(idpEntityId, sp.getEntityId(), sp.getAcsUrl(),
                    inResponseTo, topLevelStatus, secondLevelStatus, message,
                    material != null,
                    material == null ? null : material.privateKey(),
                    material == null ? null : material.certificatePem(),
                    material == null ? null : material.xmlSignatureMethod());
            byte[] xml = SamlXmlSupport.toBytes(document);
            return deliver(sp, xml, relayState);
        } catch (RuntimeException e) {
            log.warn("构造 SAML 失败响应失败，降级为错误页: {}", e.getMessage());
            return SamlHttpOutcome.html(400, SamlBindingSupport.errorPage(
                    "SAML 单点登录失败", message == null ? "请求无法处理" : message,
                    SamlXmlSupport.safeMessage(e)));
        }
    }

    /** 顶层状态：SP 侧问题用 Requester，IdP 自身故障用 Responder。 */
    private static String samlTopLevelOf(BizException e) {
        int code = e.getCode();
        if (code == ErrorCode.CRYPTO_ERROR.getCode() || code == ErrorCode.OPERATION_NOT_ALLOWED.getCode()
                || code == ErrorCode.ACCOUNT_LOCKED.getCode() || code == ErrorCode.ACCOUNT_SUSPENDED.getCode()) {
            return SamlConstants.STATUS_RESPONDER;
        }
        return SamlConstants.STATUS_REQUESTER;
    }

    /** 二级状态，只使用 SAML 规范定义的二级状态码。 */
    private static String samlStatusOf(BizException e) {
        int code = e.getCode();
        if (code == ErrorCode.UNSUPPORTED.getCode() || code == ErrorCode.PROTOCOL_UNSUPPORTED.getCode()) {
            return SamlConstants.STATUS_REQUEST_UNSUPPORTED;
        }
        if (code == ErrorCode.UNAUTHENTICATED.getCode() || code == ErrorCode.SESSION_REVOKED.getCode()) {
            return SamlConstants.STATUS_NO_PASSIVE;
        }
        return SamlConstants.STATUS_REQUEST_DENIED;
    }

    // ================================================================== 租户

    /**
     * SP 定位用的租户范围。
     *
     * <p>租户级端点 /saml2/{tenantCode}/** 用路径里的租户严格过滤；无限定端点返回 null，
     * 让 {@link SamlSpService#findByEntityId} 走全表 entityID 检索（命中多条才拒绝）。</p>
     *
     * <p>不能拿 {@code TenantContext.tenantId()} 当过滤条件：TenantResolveFilter 对 /saml2/**
     * 打的是 tenantBypass，环境里的租户只是 resolveDefault() 的兜底结果，对协议端点没有约束力，
     * 用它严格过滤会让注册在其他租户下的 SP 全部变成「未注册」。</p>
     */
    private Long spTenantScope(String tenantCode) {
        return SamlXmlSupport.hasText(tenantCode) ? resolveTenantId(tenantCode) : null;
    }

    private Long resolveTenantId(String tenantCode) {
        if (!SamlXmlSupport.hasText(tenantCode)) {
            return TenantContext.tenantId();
        }
        TenantResolver.TenantInfo info = tenantResolver.resolveByCode(tenantCode.trim())
                .orElseThrow(() -> new BizException(ErrorCode.TENANT_NOT_FOUND,
                        "未知的租户编码: " + tenantCode.trim()));
        if (!info.isActive()) {
            throw new BizException(ErrorCode.OPERATION_NOT_ALLOWED, "租户已停用: " + info.code());
        }
        return info.id();
    }

    // ================================================================== 审计

    /** 只记协议元信息，绝不把断言全文写进审计。 */
    private void auditAssertionIssued(SamlSpEntity sp, String idpEntityId, UserPrincipal principal,
                                      String inResponseTo,
                                      SamlNameIdResolver.ResolvedNameId nameId,
                                      List<SamlAttributeResolver.SamlAttribute> attributes,
                                      SamlResponseBuilder.BuiltResponse built, int responseBytes,
                                      HttpServletRequest http, String appCode) {
        Map<String, Object> detail = new LinkedHashMap<>();
        detail.put("idpEntityId", idpEntityId);
        detail.put("entityId", sp.getEntityId());
        detail.put("spName", sp.getName());
        detail.put("nameIdFormat", nameId.format());
        detail.put("inResponseTo", inResponseTo);
        detail.put("appCode", appCode);
        // 加密后报文体里没有 Assertion 可读，ID 只能从构造成果里带过来
        detail.put("assertionId", built.assertionId());
        detail.put("responseId", SamlXmlSupport.attribute(built.document().getDocumentElement(), "ID"));
        detail.put("signAssertion", sp.signAssertionEnabled());
        detail.put("signResponse", sp.signResponseEnabled());
        detail.put("encryptAssertion", sp.encryptAssertionEnabled());
        detail.put("attributeCount", attributes.size());
        detail.put("acsBinding", sp.getAcsBinding());
        detail.put("responseBytes", responseBytes);
        record(sp, principal, "saml.assertion_issued", "assert", AuditResult.SUCCESS, AuditSeverity.INFO,
                http, detail, null, null);
    }

    private void auditRequestRejected(SamlSpEntity sp, String idpEntityId,
                                      SamlRequestParser.AuthnRequest request, HttpServletRequest http,
                                      String reason, String message) {
        Map<String, Object> detail = new LinkedHashMap<>();
        detail.put("idpEntityId", idpEntityId);
        detail.put("entityId", sp == null ? null : sp.getEntityId());
        detail.put("inResponseTo", request == null ? null : request.id());
        detail.put("issuer", request == null ? null : request.issuer());
        detail.put("reason", reason);
        record(sp, SecurityUtils.currentPrincipal().orElse(null), "saml.authn_request_rejected", "reject",
                AuditResult.DENIED, AuditSeverity.WARN, http, detail, null, message);
    }

    /** IdP-Initiated 没有 AuthnRequest 可引用，拒绝原因只能挂在应用编码上。 */
    private void auditIdpInitiatedRejected(SamlSpEntity sp, String idpEntityId, String appCode,
                                           HttpServletRequest http, String reason, String message) {
        Map<String, Object> detail = new LinkedHashMap<>();
        detail.put("idpEntityId", idpEntityId);
        detail.put("entityId", sp == null ? null : sp.getEntityId());
        detail.put("appCode", appCode);
        detail.put("initiation", INITIATION_IDP);
        detail.put("reason", reason);
        record(sp, SecurityUtils.currentPrincipal().orElse(null), "saml.idp_initiated_rejected", "reject",
                AuditResult.DENIED, AuditSeverity.WARN, http, detail, null, message);
    }

    private void auditLogout(SamlSpEntity sp, String idpEntityId, UserPrincipal principal,
                             SamlRequestParser.LogoutRequest request, HttpServletRequest http,
                             AuditResult result, String message) {
        Map<String, Object> detail = new LinkedHashMap<>();
        detail.put("idpEntityId", idpEntityId);
        detail.put("entityId", sp == null ? null : sp.getEntityId());
        detail.put("inResponseTo", request == null ? null : request.id());
        detail.put("sessionIndex", request == null ? null : request.sessionIndex());
        detail.put("hasNameId", request != null && SamlXmlSupport.hasText(request.nameId()));
        record(sp, principal, "saml.logout_request_processed", "logout", result,
                result == AuditResult.SUCCESS ? AuditSeverity.INFO : AuditSeverity.WARN,
                http, detail, null, message);
    }

    private void record(SamlSpEntity sp, UserPrincipal principal, String eventType, String action,
                        AuditResult result, AuditSeverity severity, HttpServletRequest http,
                        Map<String, Object> detail, String errorCode, String errorMessage) {
        Long tenantId = sp != null && sp.getTenantId() != null
                ? sp.getTenantId()
                : (principal != null ? principal.getTenantId() : TenantContext.tenantId());
        AuditEvent event = AuditEvent.builder()
                .tenantId(tenantId)
                .category(AuditCategory.AUTHENTICATION)
                .eventType(eventType)
                .action(action)
                .result(result)
                .severity(severity)
                .actorType(principal == null ? "ANONYMOUS" : principal.getPrincipalType())
                .actorId(principal == null || principal.getId() == null
                        ? null : String.valueOf(principal.getId()))
                .actorName(principal == null ? null : principal.getUsername())
                .actorIp(IpUtils.clientIp(http))
                .actorUserAgent(http == null ? null : truncate(http.getHeader("User-Agent"), 512))
                .targetType(TARGET_TYPE)
                .targetId(sp == null || sp.getId() == null ? null : String.valueOf(sp.getId()))
                .targetName(sp == null ? null : sp.getName())
                .resource("saml2")
                .detail(detail)
                .errorCode(errorCode)
                .errorMessage(truncate(errorMessage, 512))
                .build();
        auditService.record(event);
    }

    private static String truncate(String value, int max) {
        if (value == null) {
            return null;
        }
        return value.length() <= max ? value : value.substring(0, max);
    }
}
