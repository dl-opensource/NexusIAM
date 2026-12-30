package com.nexusiam.sso.saml;

import com.nexusiam.app.entity.AppEntity;
import com.nexusiam.app.service.AppService;
import com.nexusiam.audit.AuditEvent;
import com.nexusiam.audit.AuditResult;
import com.nexusiam.audit.AuditSeverity;
import com.nexusiam.audit.AuditService;
import com.nexusiam.auth.LoginOrchestrator;
import com.nexusiam.authz.service.AppGrantService;
import com.nexusiam.authz.spi.AuthzDecision;
import com.nexusiam.authz.spi.AuthzRequest;
import com.nexusiam.authz.spi.PolicyDecisionPoint;
import com.nexusiam.authz.support.AppAccessGuard;
import com.nexusiam.common.api.BizException;
import com.nexusiam.common.api.ErrorCode;
import com.nexusiam.common.tenant.TenantContext;
import com.nexusiam.common.tenant.TenantResolver;
import com.nexusiam.identity.principal.UserPrincipal;
import com.nexusiam.session.spi.SessionPort;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.mockito.ArgumentCaptor;
import org.springframework.mock.web.MockHttpServletRequest;
import org.springframework.mock.web.MockHttpServletResponse;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.core.authority.AuthorityUtils;
import org.springframework.security.core.context.SecurityContextHolder;
import org.w3c.dom.Document;
import org.w3c.dom.Element;

import java.net.URLDecoder;
import java.nio.charset.StandardCharsets;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.time.Duration;
import java.time.Instant;
import java.time.LocalDateTime;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.argThat;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.atLeastOnce;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.verifyNoInteractions;
import static org.mockito.Mockito.when;

/**
 * IdP-Initiated（unsolicited）SSO 的协议正确性与闸门完整性（纯 Mockito + {@code MockHttpServletRequest}，不起 Spring）。
 *
 * <p>固定三类缺陷，每一类都只在对接现场暴露：</p>
 * <ol>
 *   <li><b>主动响应被当成对某个请求的回答。</b>InResponseTo 的语义就是「本响应在回答一个 AuthnRequest」，
 *       SP 会拿它去关联自己发出过的请求；主动响应带上它，SP 永远查不到对应请求，
 *       主流 SP 一律拒收，而现场看到的现象只是「点击后无响应」。
 *       Response 与 SubjectConfirmationData 两处都要查，只改一处是最容易遗漏的。</li>
 *   <li><b>断言投递目标受请求参数影响。</b>这个入口只是一个未签名的 GET，
 *       让查询串决定 Destination / Recipient / Audience / RelayState 中的任何一个，
 *       都会形成「断言 + 跳转目标」一起交出去的转发通道。</li>
 *   <li><b>把 IdP-Initiated 当成绕过授权检查的路径。</b>SP-Initiated 那条路上每一道闸门
 *       （会话、租户、SP 状态、ACS 绑定、force_authn）在这里都必须在；
 *       此外这条路还多出应用侧的三道（协议、状态、sso_initiation）与授权模式，
 *       三种授权模式都必须有真实语义——EXPLICIT 当成 ALL 放行是最典型的静默越权。</li>
 * </ol>
 *
 * <p>失败路径一律断言「非 200 + 可读 HTML + 没有 SAMLResponse 字段」：
 * 静默空表单与 200 空响应在这条链路上不会报错，必须显式断言排除。</p>
 */
class SamlIdpInitiatedSsoTest {

    private static final Long TENANT_ID = 7L;
    private static final String TENANT_CODE = "acme";
    private static final Long OTHER_TENANT_ID = 8L;
    private static final Long APP_ID = 31L;
    private static final String APP_CODE = "salesforce";
    private static final Long SP_ID = 12L;
    private static final String SP_ENTITY_ID = "https://sp.example.com/saml";
    private static final String ACS_URL = "https://sp.example.com/saml/acs";
    private static final String EVIL_ACS = "https://evil.example.com/collect";
    private static final Long USER_ID = 88L;
    private static final String USERNAME = "alice";
    private static final String SESSION_ID = "session-abc123";

    private static final String INITIATE_PATH = "/saml2/sso/initiate/" + APP_CODE;
    private static final String TENANT_INITIATE_PATH = "/saml2/" + TENANT_CODE + "/sso/initiate/" + APP_CODE;
    /** new SamlIdpEndpoints() 的 @Value 全为 null，issuerRoot 回落到默认的 http://localhost:8080。 */
    private static final String QUALIFIED_ISSUER = "http://localhost:8080/saml2/" + TENANT_CODE;
    private static final String LOGIN_REDIRECT_PREFIX = "/login?redirect=";

    private static final Pattern SAML_RESPONSE_INPUT =
            Pattern.compile("name=\"SAMLResponse\" value=\"([^\"]*)\"");
    private static final Pattern RELAY_STATE_INPUT =
            Pattern.compile("name=\"RelayState\" value=\"([^\"]*)\"");
    /** xs:ID 是 NCName：首字符必须是字母或下划线，数字开头一律非法。 */
    private static final Pattern NCNAME = Pattern.compile("[A-Za-z_][A-Za-z0-9_.-]*");
    private static final Pattern SAML_INSTANT = Pattern.compile("\\d{4}-\\d{2}-\\d{2}T\\d{2}:\\d{2}:\\d{2}Z");

    private static KeyPair keyPair;
    private static String certificatePem;

    private SamlSpService samlSpService;
    private SamlSigningKeyResolver signingKeyResolver;
    private TenantResolver tenantResolver;
    private AuditService auditService;
    private LoginOrchestrator loginOrchestrator;
    private AppService appService;
    private AppGrantService appGrantService;
    private PolicyDecisionPoint policyDecisionPoint;
    private AppAccessGuard appAccessGuard;
    private SamlIdpService service;
    private MockHttpServletRequest request;
    private MockHttpServletResponse response;

    @BeforeAll
    static void mintSigningMaterial() throws Exception {
        KeyPairGenerator generator = KeyPairGenerator.getInstance("RSA");
        generator.initialize(2048);
        keyPair = generator.generateKeyPair();
        certificatePem = SamlCertificateSupport.selfSignedPem(keyPair, "CN=NexusIAM Test IdP", null, null);
    }

    @BeforeEach
    void setUp() {
        samlSpService = mock(SamlSpService.class);
        signingKeyResolver = mock(SamlSigningKeyResolver.class);
        tenantResolver = mock(TenantResolver.class);
        auditService = mock(AuditService.class);
        loginOrchestrator = mock(LoginOrchestrator.class);
        appService = mock(AppService.class);
        appGrantService = mock(AppGrantService.class);
        policyDecisionPoint = mock(PolicyDecisionPoint.class);
        // 判定本体现在是 AppAccessGuard（与 OIDC / CAS / Forward Auth 共用），这里仍然把两个
        // 协作者做成 mock 再装进真 guard：本文件关心的不是判定细节，而是「这条链路上到底判不判」。
        appAccessGuard = new AppAccessGuard(appGrantService, policyDecisionPoint);
        service = new SamlIdpService(samlSpService, signingKeyResolver, new SamlIdpEndpoints(),
                tenantResolver, auditService, loginOrchestrator, appService, appAccessGuard);
        TenantContext.clear();
        SecurityContextHolder.clearContext();
        request = new MockHttpServletRequest("GET", INITIATE_PATH);
        request.setRequestURI(INITIATE_PATH);
        response = new MockHttpServletResponse();
    }

    @AfterEach
    void tearDown() {
        SecurityContextHolder.clearContext();
        TenantContext.clear();
    }

    // ============================== 主动响应的协议形状 ==============================

    @Test
    @DisplayName("Response 与 SubjectConfirmationData 两处都不出现 InResponseTo：带上它 SP 就去做一次永远查不到的请求关联")
    void unsolicitedResponseCarriesNoInResponseToAnywhere() {
        stubHappyPath();
        request.setParameter("InResponseTo", "_attackerSuppliedId");

        SamlHttpOutcome outcome = initiate();

        assertEquals(200, outcome.status());
        Document document = documentOf(outcome);
        assertNull(document.getDocumentElement().getAttributeNode("InResponseTo"),
                "samlp:Response 不能带 InResponseTo");
        assertNull(confirmationDataOf(assertionOf(document)).getAttributeNode("InResponseTo"),
                "saml:SubjectConfirmationData 不能带 InResponseTo");
        assertFalse(SamlXmlSupport.toXmlString(document).contains("InResponseTo"));
        assertFalse(outcome.body().contains("_attackerSuppliedId"), "请求参数不能被回填进响应");
    }

    @Test
    @DisplayName("Destination 与 Recipient 只取注册的 ACS 地址：入口是未签名 GET，查询串不能决定断言投递到哪")
    void destinationAndRecipientComeFromTheRegistrationNotFromRequestParameters() {
        stubHappyPath();
        request.setParameter("AssertionConsumerServiceURL", EVIL_ACS);
        request.setParameter("Destination", EVIL_ACS);
        request.setParameter("acsUrl", EVIL_ACS);
        request.setParameter("SAMLRequest", "not-a-real-request");
        request.setQueryString("AssertionConsumerServiceURL=https%3A%2F%2Fevil.example.com%2Fcollect");

        SamlHttpOutcome outcome = initiate();

        Document document = documentOf(outcome);
        Element confirmationData = confirmationDataOf(assertionOf(document));
        assertEquals(ACS_URL, document.getDocumentElement().getAttribute("Destination"));
        assertEquals(ACS_URL, confirmationData.getAttribute("Recipient"));
        assertEquals(SamlConstants.CM_BEARER,
                single(single(assertionOf(document), SamlConstants.NS_SAML, "Subject"),
                        SamlConstants.NS_SAML, "SubjectConfirmation").getAttribute("Method"));
        assertTrue(outcome.body().contains("action=\"" + SamlXmlSupport.escapeHtml(ACS_URL) + "\""), outcome.body());
        assertFalse(outcome.body().contains("evil.example.com"), outcome.body());
        assertFalse(SamlXmlSupport.toXmlString(document).contains("evil.example.com"));
    }

    @Test
    @DisplayName("Audience 是应用注册的 SP entityID，不是本站 Issuer；Issuer 则是租户限定那一个")
    void audienceIsTheRegisteredSpEntityIdNotOurOwnIssuer() {
        stubHappyPath();
        request.setParameter("Audience", EVIL_ACS);

        Document document = documentOf(initiate());
        Element conditions = single(assertionOf(document), SamlConstants.NS_SAML, "Conditions");
        Element restriction = single(conditions, SamlConstants.NS_SAML, "AudienceRestriction");
        Element audience = single(restriction, SamlConstants.NS_SAML, "Audience");

        assertEquals(SP_ENTITY_ID, SamlXmlSupport.textContent(audience));
        assertNotEquals(QUALIFIED_ISSUER, SamlXmlSupport.textContent(audience),
                "Audience 写成自己的 entityID 是最常见的复制粘贴错误");
        assertEquals(QUALIFIED_ISSUER, SamlXmlSupport.textContent(
                single(document.getDocumentElement(), SamlConstants.NS_SAML, "Issuer")));
    }

    @Test
    @DisplayName("ID 是合法 xs:ID：NCName 首字符不能是数字")
    void idsAreValidXsIds() {
        stubHappyPath();

        Document document = documentOf(initiate());
        String responseId = document.getDocumentElement().getAttribute("ID");
        String assertionId = assertionOf(document).getAttribute("ID");

        assertTrue(NCNAME.matcher(responseId).matches(), responseId);
        assertTrue(NCNAME.matcher(assertionId).matches(), assertionId);
        assertFalse(Character.isDigit(responseId.charAt(0)), responseId);
        assertFalse(Character.isDigit(assertionId.charAt(0)), assertionId);
        assertNotEquals(responseId, assertionId);
    }

    @Test
    @DisplayName("时间是 UTC 秒精度，有效期与 SP-Initiated 共用同一条 5 分钟窗口")
    void timestampsAreUtcAndTheValidityWindowIsShort() {
        stubHappyPath();
        Instant clickedAt = Instant.now();

        Document document = documentOf(initiate());
        Element responseRoot = document.getDocumentElement();
        Element assertion = assertionOf(document);
        Element conditions = single(assertion, SamlConstants.NS_SAML, "Conditions");
        Element confirmationData = confirmationDataOf(assertion);

        String issueInstant = responseRoot.getAttribute("IssueInstant");
        assertTrue(SAML_INSTANT.matcher(issueInstant).matches(), issueInstant);
        assertTrue(SAML_INSTANT.matcher(assertion.getAttribute("IssueInstant")).matches());
        assertTrue(SAML_INSTANT.matcher(conditions.getAttribute("NotBefore")).matches());
        assertTrue(SAML_INSTANT.matcher(conditions.getAttribute("NotOnOrAfter")).matches());
        assertTrue(SAML_INSTANT.matcher(confirmationData.getAttribute("NotOnOrAfter")).matches());

        Instant issued = SamlTime.parse(issueInstant);
        Instant notBefore = SamlTime.parse(conditions.getAttribute("NotBefore"));
        Instant notOnOrAfter = SamlTime.parse(conditions.getAttribute("NotOnOrAfter"));
        assertEquals((long) SamlConstants.CLOCK_SKEW_SECONDS, Duration.between(notBefore, issued).toSeconds());
        assertEquals(Duration.ofMinutes(5).toSeconds(), Duration.between(issued, notOnOrAfter).toSeconds());
        assertEquals(notOnOrAfter, SamlTime.parse(confirmationData.getAttribute("NotOnOrAfter")),
                "SubjectConfirmationData 与 Conditions 的有效期必须一致");
        assertFalse(SamlTime.isExpired(notOnOrAfter, clickedAt));
    }

    @Test
    @DisplayName("断言带 SessionIndex（SLO 靠它精确匹配）、按注册格式解析的 NameID，并且真的签了名")
    void assertionCarriesSessionIndexNameIdAndSignature() {
        stubHappyPath();

        Document document = documentOf(initiate());
        Element assertion = assertionOf(document);
        Element authnStatement = single(assertion, SamlConstants.NS_SAML, "AuthnStatement");
        Element subject = single(assertion, SamlConstants.NS_SAML, "Subject");
        Element nameId = single(subject, SamlConstants.NS_SAML, "NameID");

        assertEquals(SESSION_ID, authnStatement.getAttribute("SessionIndex"));
        assertEquals(SamlConstants.AC_PASSWORD_PROTECTED_TRANSPORT, SamlXmlSupport.textContent(
                single(single(authnStatement, SamlConstants.NS_SAML, "AuthnContext"),
                        SamlConstants.NS_SAML, "AuthnContextClassRef")));
        assertEquals(USERNAME, SamlXmlSupport.textContent(nameId));
        assertEquals(SamlConstants.NAMEID_UNSPECIFIED, nameId.getAttribute("Format"));
        assertNotNull(SamlXmlSupport.firstChild(assertion, SamlConstants.NS_DS, "Signature"),
                "signAssertion=1 时断言必须带 ds:Signature");
        assertNull(SamlXmlSupport.firstChild(document.getDocumentElement(), SamlConstants.NS_DS, "Signature"),
                "signResponse=0 时 Response 不签名");
        assertEquals(2, SamlXmlSupport.countDescendants(assertion, SamlConstants.NS_SAML, "Attribute"));
    }

    @Test
    @DisplayName("无限定入口也要签出租户限定的 Issuer：与管理员在「SAML 服务方」里提供给 SP 的那一个完全一致")
    void unqualifiedEntryStillEmitsTheTenantQualifiedIssuer() {
        stubHappyPath();

        Document document = documentOf(initiate());

        assertEquals(QUALIFIED_ISSUER, SamlXmlSupport.textContent(
                single(document.getDocumentElement(), SamlConstants.NS_SAML, "Issuer")));
        assertEquals(QUALIFIED_ISSUER, SamlXmlSupport.textContent(
                single(assertionOf(document), SamlConstants.NS_SAML, "Issuer")));
        verify(tenantResolver).resolveById(eq(TENANT_ID));
    }

    @Test
    @DisplayName("租户级入口的 Issuer 用路径上的租户编码")
    void tenantQualifiedEntryEmitsThePathTenantIssuer() {
        stubHappyPath();
        request.setRequestURI(TENANT_INITIATE_PATH);

        Document document = documentOf(initiateForTenant());

        assertEquals(QUALIFIED_ISSUER, SamlXmlSupport.textContent(
                single(document.getDocumentElement(), SamlConstants.NS_SAML, "Issuer")));
        verify(appService).requireByAppCode(eq(TENANT_ID), eq(APP_CODE));
    }

    // ============================== RelayState 与表单转义 ==============================

    @Test
    @DisplayName("自动提交表单把 ACS 地址与 RelayState 都转义：SP 配置里的引号不能变成表单外的标签")
    void autoSubmitFormEscapesEverythingItInterpolates() {
        stubHappyPath();
        SamlSpEntity hostile = sp();
        hostile.setAcsUrl("https://sp.example.com/saml/acs?a=1&b=2");
        hostile.setDefaultRelayState("\"><script>alert(1)</script>");
        when(samlSpService.requireActive(SP_ID)).thenReturn(hostile);

        String body = initiate().body();

        assertTrue(body.contains("action=\"https://sp.example.com/saml/acs?a&#61;1&amp;b&#61;2\""), body);
        assertFalse(body.contains("<script>"), body);
        assertTrue(body.contains("&lt;script&gt;alert(1)&lt;/script&gt;"), body);
        assertTrue(body.contains("name=\"RelayState\" value=\"&quot;&gt;&lt;script&gt;alert(1)&lt;/script&gt;\""),
                body);
        assertTrue(body.contains("onload=\"document.forms['saml-post'].submit();\""), body);
    }

    @Test
    @DisplayName("IdP-Initiated 不接受 RelayState 请求参数：只用管理员在 SP 上配的 defaultRelayState")
    void relayStateRequestParamIsNeverHonoured() {
        stubHappyPath();
        SamlSpEntity configured = sp();
        configured.setDefaultRelayState("/landing");
        when(samlSpService.requireActive(SP_ID)).thenReturn(configured);
        request.setParameter("RelayState", "https://evil.example.com/phish");

        String body = initiate().body();

        assertTrue(body.contains("name=\"RelayState\" value=\"/landing\""), body);
        assertFalse(body.contains("evil.example.com"), body);
    }

    @Test
    @DisplayName("没有配置 defaultRelayState 时表单里不出现 RelayState 字段，而不是留一个空值")
    void relayStateIsOmittedEntirelyWhenNotConfigured() {
        stubHappyPath();

        String body = initiate().body();

        assertFalse(RELAY_STATE_INPUT.matcher(body).find(), body);
        assertFalse(body.contains("RelayState"), body);
    }

    @Test
    @DisplayName("超长 defaultRelayState 在签名之前就失败：不白签一次断言，也不留一条假的「已签发」审计")
    void oversizedConfiguredRelayStateIsRejectedBeforeSigning() {
        stubHappyPath();
        SamlSpEntity oversized = sp();
        oversized.setDefaultRelayState("x".repeat(600));
        when(samlSpService.requireActive(SP_ID)).thenReturn(oversized);

        SamlHttpOutcome outcome = initiate();

        assertEquals(400, outcome.status());
        assertTrue(outcome.body().contains("512"), outcome.body());
        assertFalse(outcome.body().contains("SAMLResponse"), outcome.body());
        verify(signingKeyResolver, never()).resolveForSigning(any());
        verify(auditService, never())
                .record(argThat(event -> event != null && "saml.assertion_issued".equals(event.getEventType())));
    }

    // ============================== 会话与租户闸门（SP-Initiated 同源的守卫） ==============================

    @Test
    @DisplayName("未登录就 302 去登录页并带上原始 URL：不去查应用、不签断言")
    void anonymousVisitorIsSentToTheLoginPageWithTheOriginalUrl() {
        request.setQueryString("x=1");

        SamlHttpOutcome outcome = initiate();

        assertEquals(SamlHttpOutcome.Kind.REDIRECT, outcome.kind());
        assertEquals(302, outcome.status());
        assertTrue(outcome.location().startsWith(LOGIN_REDIRECT_PREFIX), outcome.location());
        String redirect = URLDecoder.decode(outcome.location().substring(LOGIN_REDIRECT_PREFIX.length()),
                StandardCharsets.UTF_8);
        assertEquals("http://localhost:8080" + INITIATE_PATH + "?x=1", redirect);
        verifyNoInteractions(appService, signingKeyResolver, samlSpService);
        assertEquals("no_session", auditEvent("saml.idp_initiated_rejected").getDetail().get("reason"));
    }

    @Test
    @DisplayName("租户级入口要求登录主体同租户：否则换个租户编码就能摸到别人的应用")
    void tenantQualifiedEntryRefusesAPrincipalFromAnotherTenant() {
        logIn(OTHER_TENANT_ID, LocalDateTime.now());
        givenTenantResolvable();
        request.setRequestURI(TENANT_INITIATE_PATH);

        SamlHttpOutcome outcome = initiateForTenant();

        assertEquals(403, outcome.status());
        verify(appService, never()).requireByAppCode(any(), any());
        verify(signingKeyResolver, never()).resolveForSigning(any());
    }

    @Test
    @DisplayName("平台管理员可以代租户签发：requireSameTenant 的豁免与控制台一致")
    void platformAdminMayInitiateForAnotherTenant() {
        UserPrincipal admin = logIn(OTHER_TENANT_ID, LocalDateTime.now());
        admin.setPlatformAdmin(true);
        givenTenantResolvable();
        when(appService.requireByAppCode(TENANT_ID, APP_CODE)).thenReturn(app("IDP", "ALL"));
        stubSpAndSigning();

        SamlHttpOutcome outcome = initiateForTenant();

        assertEquals(200, outcome.status());
        verify(appService).requireByAppCode(eq(TENANT_ID), eq(APP_CODE));
    }

    @Test
    @DisplayName("无限定入口按主体自己的租户查应用，绝不看 TenantContext：/saml2/** 打的是 tenantBypass")
    void unqualifiedEntryUsesThePrincipalTenantNotTheAmbientTenantContext() {
        stubHappyPath();
        TenantContext.set(TenantContext.Ctx.builder().tenantId(99L).tenantBypass(true).build());

        SamlHttpOutcome outcome = initiate();

        assertEquals(200, outcome.status());
        verify(appService).requireByAppCode(eq(TENANT_ID), eq(APP_CODE));
        verify(appService, never()).requireByAppCode(eq(99L), any());
    }

    @Test
    @DisplayName("平台租户主体走无限定入口时给出可用的补救指引，而不是含糊的 404")
    void platformTenantPrincipalIsToldToUseTheTenantQualifiedEntry() {
        logIn(TenantContext.PLATFORM_TENANT_ID, LocalDateTime.now());

        SamlHttpOutcome outcome = initiate();

        assertEquals(400, outcome.status());
        assertTrue(outcome.body().contains("/saml2/{tenantCode}/sso/initiate/" + APP_CODE), outcome.body());
        verify(appService, never()).requireByAppCode(any(), any());
    }

    @Test
    @DisplayName("路径上的租户已停用时拒绝")
    void suspendedTenantOnTheQualifiedEntryIsRejected() {
        logIn(TENANT_ID, LocalDateTime.now());
        when(tenantResolver.resolveByCode(TENANT_CODE)).thenReturn(Optional.of(
                new TenantResolver.TenantInfo(TENANT_ID, TENANT_CODE, "Acme", "DISABLED", false)));
        request.setRequestURI(TENANT_INITIATE_PATH);

        SamlHttpOutcome outcome = initiateForTenant();

        assertEquals(403, outcome.status());
        assertTrue(outcome.body().contains("租户已停用"), outcome.body());
        verify(appService, never()).requireByAppCode(any(), any());
    }

    @Test
    @DisplayName("未知的租户编码是 404 的可读错误页，不是空表单")
    void unknownTenantCodeYieldsNotFound() {
        logIn(TENANT_ID, LocalDateTime.now());
        when(tenantResolver.resolveByCode("ghost")).thenReturn(Optional.empty());

        SamlHttpOutcome outcome = service.handleIdpInitiatedSso("ghost", APP_CODE, request, response);

        assertEquals(404, outcome.status());
        assertTrue(outcome.body().contains("ghost"), outcome.body());
        verifyNoInteractions(appService);
    }

    @Test
    @DisplayName("应用编码不存在时 404 并说清是哪一个编码")
    void unknownAppCodeYieldsNotFound() {
        logIn(TENANT_ID, LocalDateTime.now());
        when(appService.requireByAppCode(TENANT_ID, APP_CODE))
                .thenThrow(new BizException(ErrorCode.APP_NOT_FOUND, "应用编码不存在: " + APP_CODE));

        SamlHttpOutcome outcome = initiate();

        assertEquals(404, outcome.status());
        assertTrue(outcome.body().contains(APP_CODE), outcome.body());
        verify(signingKeyResolver, never()).resolveForSigning(any());
    }

    // ============================== 应用侧闸门 ==============================

    @Test
    @DisplayName("拒绝协议不是 SAML 2.0 就：OIDC 应用没有 ACS 可投")
    void nonSamlProtocolIsRejected() {
        stubHappyPath();
        AppEntity oidc = app("IDP", "ALL");
        oidc.setProtocol("OIDC");
        when(appService.requireByAppCode(TENANT_ID, APP_CODE)).thenReturn(oidc);

        SamlHttpOutcome outcome = initiate();

        assertEquals(501, outcome.status());
        assertTrue(outcome.body().contains("OIDC"), outcome.body());
        verify(samlSpService, never()).requireActive(any());
        verify(signingKeyResolver, never()).resolveForSigning(any());
    }

    @Test
    @DisplayName("应用停用后不能再发起单点登录")
    void disabledAppIsRejected() {
        stubHappyPath();
        AppEntity disabled = app("IDP", "ALL");
        disabled.setStatus(AppService.STATUS_DISABLED);
        when(appService.requireByAppCode(TENANT_ID, APP_CODE)).thenReturn(disabled);

        SamlHttpOutcome outcome = initiate();

        assertEquals(403, outcome.status());
        assertTrue(outcome.body().contains(AppService.STATUS_DISABLED), outcome.body());
        verify(signingKeyResolver, never()).resolveForSigning(any());
    }

    @Test
    @DisplayName("ssoInitiation=SP（DDL 默认值）的应用不开放 IdP 发起，并给出改配置的指引")
    void spOnlyInitiationIsRejected() {
        stubHappyPath();
        when(appService.requireByAppCode(TENANT_ID, APP_CODE)).thenReturn(app("SP", "ALL"));

        SamlHttpOutcome outcome = initiate();

        assertEquals(403, outcome.status());
        assertTrue(outcome.body().contains("SSO 发起方"), outcome.body());
        assertTrue(outcome.body().contains("IDP 或 BOTH"), outcome.body());
        verify(appGrantService, never()).isGranted(any(), any(), any(), any());
        verify(signingKeyResolver, never()).resolveForSigning(any());
    }

    @Test
    @DisplayName("拒绝ssoInitiation 为空按 DDL 默认 SP 处理并：空值不能当成「两个方向都开放」")
    void nullInitiationDefaultsToSpAndIsRejected() {
        stubHappyPath();
        when(appService.requireByAppCode(TENANT_ID, APP_CODE)).thenReturn(app(null, "ALL"));

        SamlHttpOutcome outcome = initiate();

        assertEquals(403, outcome.status());
        verify(signingKeyResolver, never()).resolveForSigning(any());
    }

    @Test
    @DisplayName("BOTH 同时开放两个方向，IdP 发起必须放行")
    void bothInitiationModeIsAccepted() {
        stubHappyPath();
        when(appService.requireByAppCode(TENANT_ID, APP_CODE)).thenReturn(app("BOTH", "ALL"));

        assertEquals(200, initiate().status());
    }

    @Test
    @DisplayName("应用没有关联 SAML SP 时明确报错，并说清要先注册 SP")
    void appWithoutSamlSpRegistrationFailsLoudly() {
        stubHappyPath();
        AppEntity orphan = app("IDP", "ALL");
        orphan.setSamlSpId(null);
        when(appService.requireByAppCode(TENANT_ID, APP_CODE)).thenReturn(orphan);

        SamlHttpOutcome outcome = initiate();

        assertEquals(403, outcome.status());
        assertTrue(outcome.body().contains("没有关联 SAML SP"), outcome.body());
        verify(samlSpService, never()).requireActive(any());
        verify(signingKeyResolver, never()).resolveForSigning(any());
    }

    @Test
    @DisplayName("库里残留的跨租户 SP 引用：拒绝且不签任何断言——保存期已校验归属，这道门兜的是存量脏行")
    void spBelongingToAnotherTenantIsRejected() {
        stubHappyPath();
        SamlSpEntity foreign = sp();
        foreign.setTenantId(OTHER_TENANT_ID);
        when(samlSpService.requireActive(SP_ID)).thenReturn(foreign);

        SamlHttpOutcome outcome = initiate();

        assertEquals(403, outcome.status());
        assertTrue(outcome.body().contains("不属于同一租户"), outcome.body());
        verify(signingKeyResolver, never()).resolveForSigning(any());
    }

    @Test
    @DisplayName("SP 停用时沿用 requireActive 的拒绝，不绕过它")
    void disabledSpIsRejectedByTheSharedGuard() {
        stubHappyPath();
        when(samlSpService.requireActive(SP_ID))
                .thenThrow(new BizException(ErrorCode.OPERATION_NOT_ALLOWED, "SAML SP 已停用: " + SP_ENTITY_ID));

        SamlHttpOutcome outcome = initiate();

        assertEquals(403, outcome.status());
        assertTrue(outcome.body().contains("已停用"), outcome.body());
        verify(samlSpService).requireActive(eq(SP_ID));
        verify(signingKeyResolver, never()).resolveForSigning(any());
    }

    @Test
    @DisplayName("ACS 地址缺失就明确失败：不签发任何报文，也不返回一个空的自动提交表单")
    void missingAcsUrlFailsLoudlyBeforeAnythingIsSigned() {
        stubHappyPath();
        SamlSpEntity broken = sp();
        broken.setAcsUrl("  ");
        when(samlSpService.requireActive(SP_ID)).thenReturn(broken);

        SamlHttpOutcome outcome = initiate();

        assertEquals(SamlHttpOutcome.Kind.HTML, outcome.kind());
        assertEquals(403, outcome.status());
        assertTrue(outcome.body().contains("AssertionConsumerServiceURL"), outcome.body());
        assertTrue(outcome.body().contains(SP_ENTITY_ID), outcome.body());
        assertFalse(outcome.body().contains("SAMLResponse"), outcome.body());
        verify(signingKeyResolver, never()).resolveForSigning(any());
        verify(loginOrchestrator, never()).logout(any(), any(), any());
    }

    @Test
    @DisplayName("ACS 绑定是 ARTIFACT 时在做任何签名之前就挡掉：断言签出来也无处投递")
    void artifactAcsBindingIsRejectedBeforeSigning() {
        stubHappyPath();
        SamlSpEntity artifact = sp();
        artifact.setAcsBinding(SamlSpEntity.BINDING_ARTIFACT);
        when(samlSpService.requireActive(SP_ID)).thenReturn(artifact);

        SamlHttpOutcome outcome = initiate();

        assertEquals(501, outcome.status());
        assertTrue(outcome.body().contains(SamlSpEntity.BINDING_ARTIFACT), outcome.body());
        assertFalse(outcome.body().contains("SAMLResponse"), outcome.body());
        verify(signingKeyResolver, never()).resolveForSigning(any());
        assertEquals(SamlConstants.STATUS_REQUEST_UNSUPPORTED,
                auditEvent("saml.idp_initiated_rejected").getDetail().get("reason"));
    }

    // ============================== 授权模式 ==============================

    @Test
    @DisplayName("EXPLICIT 模式下没有应用授权就拒绝，并指向「应用授权」")
    void explicitModeWithoutGrantIsRejected() {
        stubHappyPath();
        when(appGrantService.isGranted(TENANT_ID, UserPrincipal.TYPE_USER, USER_ID, APP_ID)).thenReturn(false);

        SamlHttpOutcome outcome = initiate();

        assertEquals(403, outcome.status());
        assertTrue(outcome.body().contains("应用授权"), outcome.body());
        verify(appGrantService).isGranted(eq(TENANT_ID), eq(UserPrincipal.TYPE_USER), eq(USER_ID), eq(APP_ID));
        verifyNoInteractions(policyDecisionPoint);
        verify(signingKeyResolver, never()).resolveForSigning(any());
    }

    @Test
    @DisplayName("authorizationMode 为空按 DDL 默认 EXPLICIT 处理：必须有授权，不能当成 ALL")
    void nullAuthorizationModeDefaultsToExplicit() {
        stubHappyPath();
        when(appService.requireByAppCode(TENANT_ID, APP_CODE)).thenReturn(app("IDP", null));
        when(appGrantService.isGranted(TENANT_ID, UserPrincipal.TYPE_USER, USER_ID, APP_ID)).thenReturn(false);

        assertEquals(403, initiate().status());
        verify(appGrantService).isGranted(eq(TENANT_ID), eq(UserPrincipal.TYPE_USER), eq(USER_ID), eq(APP_ID));
        verifyNoInteractions(policyDecisionPoint);
    }

    @Test
    @DisplayName("ALL 模式对全员开放，既不查授权表也不问 PDP")
    void allModeConsultsNeitherGrantsNorPolicies() {
        stubHappyPath();
        when(appService.requireByAppCode(TENANT_ID, APP_CODE)).thenReturn(app("IDP", "ALL"));

        assertEquals(200, initiate().status());
        verify(appGrantService, never()).isGranted(any(), any(), any(), any());
        verifyNoInteractions(policyDecisionPoint);
    }

    @Test
    @DisplayName("POLICY 模式问 PDP：资源 app:<code>、动作 login，与内置策略 BUILTIN_RBAC_ADMIN_APP_ACCESS 对齐")
    void policyModeAsksThePdpAboutAppLogin() {
        stubHappyPath();
        when(appService.requireByAppCode(TENANT_ID, APP_CODE)).thenReturn(app("IDP", "POLICY"));
        when(policyDecisionPoint.evaluate(any(AuthzRequest.class))).thenReturn(AuthzDecision.allow("命中 ALLOW 策略"));

        assertEquals(200, initiate().status());

        ArgumentCaptor<AuthzRequest> captor = ArgumentCaptor.forClass(AuthzRequest.class);
        verify(policyDecisionPoint).evaluate(captor.capture());
        AuthzRequest sent = captor.getValue();
        assertEquals(TENANT_ID, sent.getTenantId());
        assertEquals("app:" + APP_CODE, sent.getResource());
        assertEquals("login", sent.getAction());
        assertEquals(UserPrincipal.TYPE_USER, sent.getSubjectType());
        assertEquals(String.valueOf(USER_ID), sent.getSubjectId());
        assertEquals(USERNAME, sent.getSubjectName());
        assertEquals("SSO", sent.getPepSource());
        assertEquals("ACTIVE", sent.getSubjectAttributes().get("status"));
        assertEquals(List.of("EMPLOYEE"), sent.getSubjectAttributes().get("roles"));
        assertEquals(List.of("SALES"), sent.getSubjectAttributes().get("groups"));
        assertEquals(List.of(400L), sent.getSubjectAttributes().get("orgIds"));
        assertEquals("APP", sent.getResourceAttributes().get("type"));
        assertEquals(APP_ID, sent.getResourceAttributes().get("appId"));
        assertNotNull(sent.getEnvironment().get("ip"));
        verify(appGrantService, never()).isGranted(any(), any(), any(), any());
    }

    @Test
    @DisplayName("PDP 判 DENY 就拒绝，并把判定理由说给用户")
    void policyDenyBlocksSso() {
        stubHappyPath();
        when(appService.requireByAppCode(TENANT_ID, APP_CODE)).thenReturn(app("IDP", "POLICY"));
        when(policyDecisionPoint.evaluate(any(AuthzRequest.class)))
                .thenReturn(AuthzDecision.deny("工作时间之外禁止登录"));

        SamlHttpOutcome outcome = initiate();

        assertEquals(403, outcome.status());
        assertTrue(outcome.body().contains("工作时间之外禁止登录"), outcome.body());
        assertTrue(outcome.body().contains("DENY"), outcome.body());
        verify(signingKeyResolver, never()).resolveForSigning(any());
    }

    @Test
    @DisplayName("拒绝STEP_UP 也：IdP-Initiated 入口没有补认证的位置，不得返回放行")
    void stepUpDecisionIsRejected() {
        stubHappyPath();
        when(appService.requireByAppCode(TENANT_ID, APP_CODE)).thenReturn(app("IDP", "POLICY"));
        when(policyDecisionPoint.evaluate(any(AuthzRequest.class)))
                .thenReturn(AuthzDecision.stepUp("风险偏高", List.of("TOTP")));

        SamlHttpOutcome outcome = initiate();

        assertEquals(403, outcome.status());
        assertTrue(outcome.body().contains("STEP_UP"), outcome.body());
        verify(signingKeyResolver, never()).resolveForSigning(any());
    }

    @Test
    @DisplayName("PDP 没有给出判定时按拒绝处理：无策略命中默认 DENY")
    void missingDecisionFailsClosed() {
        stubHappyPath();
        when(appService.requireByAppCode(TENANT_ID, APP_CODE)).thenReturn(app("IDP", "POLICY"));
        when(policyDecisionPoint.evaluate(any(AuthzRequest.class))).thenReturn(null);

        SamlHttpOutcome outcome = initiate();

        assertEquals(403, outcome.status());
        assertTrue(outcome.body().contains("无判定结果"), outcome.body());
        verify(signingKeyResolver, never()).resolveForSigning(any());
    }

    @Test
    @DisplayName("认不出来的授权模式直接报错，不静默放行")
    void unrecognizedAuthorizationModeFailsClosed() {
        stubHappyPath();
        when(appService.requireByAppCode(TENANT_ID, APP_CODE)).thenReturn(app("IDP", "EVERYONE"));

        SamlHttpOutcome outcome = initiate();

        assertEquals(403, outcome.status());
        assertTrue(outcome.body().contains("授权模式无法识别"), outcome.body());
        assertTrue(outcome.body().contains("EVERYONE"), outcome.body());
        verify(appGrantService, never()).isGranted(any(), any(), any(), any());
        verifyNoInteractions(policyDecisionPoint);
    }

    // ============================== force_authn ==============================

    @Test
    @DisplayName("force_authn 且会话不是刚建立时先登出再送去登录页，参照点是「点击的此刻」")
    void forceAuthnWithStaleSessionForcesRelogin() {
        stubHappyPath();
        logIn(TENANT_ID, LocalDateTime.now().minusHours(2));
        SamlSpEntity forced = sp();
        forced.setForceAuthn(1);
        when(samlSpService.requireActive(SP_ID)).thenReturn(forced);

        SamlHttpOutcome outcome = initiate();

        assertEquals(SamlHttpOutcome.Kind.REDIRECT, outcome.kind());
        assertTrue(outcome.location().startsWith(LOGIN_REDIRECT_PREFIX), outcome.location());
        // 不能断言自造字面量 "SAML_FORCE_AUTHN"：那个值不在 SessionPort.REASONS 里，
        // 会被 SessionService.normalizeReason 静默回落成 USER，
        // 于是「SP 要求强制重新认证而销毁了旧会话」在会话列表与审计里显示成「用户自己点了退出」。
        // 断言必须引用发布出来的常量——SessionReasonVocabularyTest 另外保证词表里的每个常量
        // 都是 normalizeReason 的不动点，两者合起来才等于「这个值一定能原样落库」。
        verify(loginOrchestrator).logout(eq(request), eq(response), eq(SessionPort.REASON_FORCE_AUTHN));
        verify(signingKeyResolver, never()).resolveForSigning(any());
        assertEquals("force_authn_relogin", auditEvent("saml.idp_initiated_rejected").getDetail().get("reason"));
    }

    @Test
    @DisplayName("force_authn 且会话是刚建立的就放行：否则重新登录后回来还是被拒，循环不终止")
    void forceAuthnWithFreshSessionProceeds() {
        stubHappyPath();
        SamlSpEntity forced = sp();
        forced.setForceAuthn(1);
        when(samlSpService.requireActive(SP_ID)).thenReturn(forced);

        assertEquals(200, initiate().status());
        verify(loginOrchestrator, never()).logout(any(), any(), any());
    }

    // ============================== 失败路径的如实报告 ==============================

    @Test
    @DisplayName("失败绝不返回 200，也绝不返回一个会自动提交的空表单")
    void failuresAreNeverASilent200NorAnEmptyAutoSubmitForm() {
        stubHappyPath();
        when(appService.requireByAppCode(TENANT_ID, APP_CODE)).thenReturn(app("SP", "ALL"));

        SamlHttpOutcome outcome = initiate();

        assertEquals(SamlHttpOutcome.Kind.HTML, outcome.kind());
        assertNotEquals(200, outcome.status());
        assertNotNull(outcome.body());
        assertFalse(outcome.body().isBlank());
        assertFalse(outcome.body().contains("onload"), outcome.body());
        assertFalse(outcome.body().contains("SAMLResponse"), outcome.body());
        assertTrue(outcome.body().contains("无法发起单点登录"), outcome.body());
    }

    @Test
    @DisplayName("签名材料没就绪时是 503 的可读错误页，不是 500 也不是空表单")
    void signingMaterialFailureBecomesAReadable503() {
        stubHappyPath();
        SamlSpEntity unsigned = sp();
        unsigned.setSigningKeyId(99L);
        when(samlSpService.requireActive(SP_ID)).thenReturn(unsigned);
        when(signingKeyResolver.resolveForSigning(any(SamlSpEntity.class)))
                .thenThrow(new BizException(ErrorCode.CRYPTO_ERROR, "没有激活的签名密钥"));

        SamlHttpOutcome outcome = initiate();

        assertEquals(503, outcome.status());
        assertTrue(outcome.body().contains("没有激活的签名密钥"), outcome.body());
        assertFalse(outcome.body().contains("SAMLResponse"), outcome.body());
    }

    @Test
    @DisplayName("未预期的运行时异常也是可读的 503：协议端点永不 500")
    void unexpectedFailureNeverBecomesA500() {
        stubHappyPath();
        when(appService.requireByAppCode(TENANT_ID, APP_CODE)).thenThrow(new IllegalStateException("boom"));

        SamlHttpOutcome outcome = initiate();

        assertEquals(503, outcome.status());
        assertTrue(outcome.body().contains("IdP 内部错误"), outcome.body());
        assertFalse(outcome.body().contains("SAMLResponse"), outcome.body());
    }

    // ============================== 审计 ==============================

    @Test
    @DisplayName("签发审计带 appCode 且 inResponseTo 为 null，并且不含断言正文与用户 PII")
    void issuedAssertionIsAuditedWithoutInResponseToAndWithoutTheAssertionBody() {
        stubHappyPath();

        SamlHttpOutcome outcome = initiate();
        AuditEvent event = auditEvent("saml.assertion_issued");

        assertEquals("assert", event.getAction());
        assertEquals(AuditResult.SUCCESS, event.getResult());
        assertEquals(AuditSeverity.INFO, event.getSeverity());
        assertEquals(TENANT_ID, event.getTenantId());
        assertEquals(String.valueOf(SP_ID), event.getTargetId());
        assertEquals(USERNAME, event.getActorName());
        assertTrue(event.getDetail().containsKey("inResponseTo"), "主动响应也要显式记下 inResponseTo 为空");
        assertNull(event.getDetail().get("inResponseTo"));
        assertEquals(APP_CODE, event.getDetail().get("appCode"));
        assertEquals(SP_ENTITY_ID, event.getDetail().get("entityId"));
        assertEquals(QUALIFIED_ISSUER, event.getDetail().get("idpEntityId"));

        String payload = event.canonicalPayload();
        assertFalse(payload.contains("saml:Assertion"), payload);
        assertFalse(payload.contains("alice@example.com"), payload);
        assertFalse(payload.contains(samlResponseOf(outcome).substring(0, 32)), payload);
    }

    @Test
    @DisplayName("拒绝也留审计：事件类型独立、DENIED/WARN，理由挂在应用编码上")
    void rejectionIsAuditedWithTheAppCodeAndReason() {
        stubHappyPath();
        when(appGrantService.isGranted(TENANT_ID, UserPrincipal.TYPE_USER, USER_ID, APP_ID)).thenReturn(false);

        SamlHttpOutcome outcome = initiate();
        AuditEvent event = auditEvent("saml.idp_initiated_rejected");

        assertEquals(403, outcome.status());
        assertEquals("reject", event.getAction());
        assertEquals(AuditResult.DENIED, event.getResult());
        assertEquals(AuditSeverity.WARN, event.getSeverity());
        assertEquals(APP_CODE, event.getDetail().get("appCode"));
        assertEquals("IDP", event.getDetail().get("initiation"));
        assertEquals(String.valueOf(ErrorCode.FORBIDDEN.getCode()), event.getDetail().get("reason"));
        assertTrue(event.getErrorMessage().contains("应用授权"), event.getErrorMessage());
    }

    // ============================== 夹具 ==============================

    private void stubHappyPath() {
        logIn(TENANT_ID, LocalDateTime.now());
        givenTenantResolvable();
        when(appService.requireByAppCode(TENANT_ID, APP_CODE)).thenReturn(app("IDP", "EXPLICIT"));
        when(appGrantService.isGranted(TENANT_ID, UserPrincipal.TYPE_USER, USER_ID, APP_ID)).thenReturn(true);
        stubSpAndSigning();
    }

    /**
     * SP 与签名材料一律按 {@code any()} 打桩，不按夹具实例打桩。
     *
     * <p>多个测试要改 SP 的某一列（acsBinding、defaultRelayState、forceAuthn、signingKeyId），
     * 改完的实例与 {@link #sp()} 就不再 equals；按实例打桩会让 {@code resolveForSigning} 返回 null，
     * 断言失败成一条与被测行为无关的 NPE，看不出到底是哪道闸门放行的。</p>
     */
    private void stubSpAndSigning() {
        when(samlSpService.requireActive(SP_ID)).thenReturn(sp());
        when(samlSpService.attributeMappingOf(any(SamlSpEntity.class)))
                .thenReturn(Map.of("username", "username", "email", "email"));
        when(signingKeyResolver.resolveForSigning(any(SamlSpEntity.class))).thenReturn(material());
    }

    private void givenTenantResolvable() {
        TenantResolver.TenantInfo info =
                new TenantResolver.TenantInfo(TENANT_ID, TENANT_CODE, "Acme", "ACTIVE", false);
        when(tenantResolver.resolveByCode(TENANT_CODE)).thenReturn(Optional.of(info));
        when(tenantResolver.resolveById(TENANT_ID)).thenReturn(Optional.of(info));
    }

    private UserPrincipal logIn(Long tenantId, LocalDateTime lastLoginAt) {
        UserPrincipal principal = UserPrincipal.builder()
                .id(USER_ID)
                .tenantId(tenantId)
                .tenantCode(TENANT_CODE)
                .username(USERNAME)
                .displayName("Alice")
                .email("alice@example.com")
                .mobile("13800000000")
                .principalType(UserPrincipal.TYPE_USER)
                .status("ACTIVE")
                .roleCodes(List.of("EMPLOYEE"))
                .groupCodes(List.of("SALES"))
                .orgIds(List.of(400L))
                .primaryOrgName("Sales")
                .riskScore(0)
                .sessionId(SESSION_ID)
                .lastLoginAt(lastLoginAt)
                .platformAdmin(false)
                .tenantAdmin(false)
                .build();
        SecurityContextHolder.getContext().setAuthentication(new UsernamePasswordAuthenticationToken(
                principal, "n/a", AuthorityUtils.NO_AUTHORITIES));
        return principal;
    }

    private AppEntity app(String ssoInitiation, String authorizationMode) {
        return AppEntity.builder()
                .id(APP_ID)
                .tenantId(TENANT_ID)
                .code(APP_CODE)
                .name("Salesforce")
                .protocol("SAML2")
                .status(AppService.STATUS_ACTIVE)
                .ssoInitiation(ssoInitiation)
                .authorizationMode(authorizationMode)
                .samlSpId(SP_ID)
                .visibleInPortal(1)
                .build();
    }

    private SamlSpEntity sp() {
        return SamlSpEntity.builder()
                .id(SP_ID)
                .tenantId(TENANT_ID)
                .entityId(SP_ENTITY_ID)
                .name("Salesforce")
                .acsUrl(ACS_URL)
                .acsBinding(SamlSpEntity.BINDING_POST)
                .nameIdFormat(SamlConstants.NAMEID_UNSPECIFIED)
                .signAssertion(1)
                .signResponse(0)
                .forceAuthn(0)
                .status(SamlSpEntity.STATUS_ACTIVE)
                .build();
    }

    private SamlSigningKeyResolver.SamlSigningMaterial material() {
        return new SamlSigningKeyResolver.SamlSigningMaterial(null, keyPair.getPrivate(),
                keyPair.getPublic(), certificatePem, SamlConstants.SIG_RSA_SHA256, "kid-1");
    }

    private SamlHttpOutcome initiate() {
        return service.handleIdpInitiatedSso(null, APP_CODE, request, response);
    }

    private SamlHttpOutcome initiateForTenant() {
        return service.handleIdpInitiatedSso(TENANT_CODE, APP_CODE, request, response);
    }

    // ------------------------------------------------------------------ 表单/XML 解析

    private static Document documentOf(SamlHttpOutcome outcome) {
        return SamlXmlSupport.parse(SamlBindingCodec.decodePost(samlResponseOf(outcome)));
    }

    private static String samlResponseOf(SamlHttpOutcome outcome) {
        Matcher matcher = SAML_RESPONSE_INPUT.matcher(outcome.body());
        assertTrue(matcher.find(), "自动提交表单里没有 SAMLResponse: " + outcome.body());
        return unescape(matcher.group(1));
    }

    /** SamlXmlSupport.escapeHtml 会把 = 也转义成 &#61;，解 Base64 之前必须还原。 */
    private static String unescape(String value) {
        return value.replace("&#61;", "=")
                .replace("&quot;", "\"")
                .replace("&#39;", "'")
                .replace("&#96;", "`")
                .replace("&lt;", "<")
                .replace("&gt;", ">")
                .replace("&amp;", "&");
    }

    private static Element assertionOf(Document document) {
        return single(document.getDocumentElement(), SamlConstants.NS_SAML, "Assertion");
    }

    private static Element confirmationDataOf(Element assertion) {
        Element subject = single(assertion, SamlConstants.NS_SAML, "Subject");
        Element confirmation = single(subject, SamlConstants.NS_SAML, "SubjectConfirmation");
        return single(confirmation, SamlConstants.NS_SAML, "SubjectConfirmationData");
    }

    private static Element single(Element parent, String namespace, String localName) {
        Element element = SamlXmlSupport.firstChild(parent, namespace, localName);
        assertNotNull(element, "缺少元素 " + localName);
        return element;
    }

    private AuditEvent auditEvent(String eventType) {
        ArgumentCaptor<AuditEvent> captor = ArgumentCaptor.forClass(AuditEvent.class);
        verify(auditService, atLeastOnce()).record(captor.capture());
        return captor.getAllValues().stream()
                .filter(event -> eventType.equals(event.getEventType()))
                .reduce((first, second) -> second)
                .orElseThrow(() -> new AssertionError("没有记录 " + eventType + " 审计事件，实际记录: "
                        + captor.getAllValues().stream().map(AuditEvent::getEventType).toList()));
    }
}
