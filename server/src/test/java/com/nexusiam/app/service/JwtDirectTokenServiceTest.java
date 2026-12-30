package com.nexusiam.app.service;

import com.nimbusds.jose.crypto.RSASSAVerifier;
import com.nimbusds.jwt.JWTClaimsSet;
import com.nimbusds.jwt.SignedJWT;
import com.nexusiam.app.entity.AppEntity;
import com.nexusiam.app.entity.SigningKeyEntity;
import com.nexusiam.app.oidc.OidcClaimCatalog;
import com.nexusiam.app.support.AppProtocol;
import com.nexusiam.app.support.SigningAlgorithm;
import com.nexusiam.app.vo.JwtDirectTokenVO;
import com.nexusiam.audit.AuditEvent;
import com.nexusiam.audit.AuditResult;
import com.nexusiam.audit.AuditService;
import com.nexusiam.auth.oidc.OidcSubjectResolver;
import com.nexusiam.auth.oidc.TokenClaimService;
import com.nexusiam.authz.support.AppAccessGuard;
import com.nexusiam.common.api.BizException;
import com.nexusiam.common.api.ErrorCode;
import com.nexusiam.common.tenant.TenantContext;
import com.nexusiam.common.tenant.TenantFederationDirectory;
import com.nexusiam.common.util.CodecUtils;
import com.nexusiam.common.util.JsonUtils;
import com.nexusiam.crypto.SmCryptoService;
import com.nexusiam.identity.principal.UserPrincipal;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.springframework.beans.factory.ObjectProvider;
import org.junit.jupiter.api.Test;
import org.mockito.ArgumentCaptor;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.security.oauth2.server.authorization.settings.AuthorizationServerSettings;

import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.interfaces.RSAPublicKey;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.time.Instant;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.verifyNoInteractions;
import static org.mockito.Mockito.when;

/**
 * JWT 直发：一张用当前会话换来的、只代表会话主体的令牌。
 *
 * <p>纯单元测试，不加载 Spring、不连库。三条主线索：</p>
 * <ol>
 *   <li><b>多租户三道校验</b>：应用按<b>生效租户</b>查询（切换租户期间也不得跨租户）、
 *       取回之后再断言归属、最后经 {@code AppAccessGuard} 判定；</li>
 *   <li><b>与 OIDC 令牌的区分</b>：{@code aud} 是应用编码而非 client_id，
 *       且刻意不带 {@code scope} / {@code permissions} / profile 族，
 *       否则接入方会把它当作有授权范围的访问令牌用于鉴权；</li>
 *   <li><b>签名材料</b>：RSA 用 Nimbus 自带的签名器，SM2 走自写的 {@code Sm2JwsSigner}，
 *       两条都必须能用平台对外发布的那把公钥完成验签。</li>
 * </ol>
 *
 * <p>{@code SecurityUtils.requireSameTenant} 在无主体时会把当前租户当成平台租户，
 * 因此这里显式放一个 {@code UserPrincipal} 进 {@code SecurityContext}，与真实请求一致。</p>
 */
class JwtDirectTokenServiceTest {

    private static final long TENANT = 7L;
    private static final long APP_ID = 91L;
    private static final String CODE = "crm-api";
    private static final String ISSUER = "https://iam.example.com";

    /** RSA 与 SM2 各一把真实密钥；生成一次给全部用例用。 */
    private static KeyPair rsaPair;
    private static KeyPair sm2Pair;

    private final SmCryptoService smCryptoService = new SmCryptoService();

    private AppService appService;
    private AppAccessGuard appAccessGuard;
    private SigningKeyService signingKeyService;
    private OidcSubjectResolver subjectResolver;
    private TokenClaimService tokenClaimService;
    private AuditService auditService;
    private JwtDirectTokenService service;

    private UserPrincipal principal;

    @BeforeAll
    static void generateKeys() throws Exception {
        KeyPairGenerator generator = KeyPairGenerator.getInstance("RSA");
        generator.initialize(2048);
        rsaPair = generator.generateKeyPair();
        sm2Pair = new SmCryptoService().generateSm2KeyPair();
    }

    @BeforeEach
    void setUp() {
        appService = mock(AppService.class);
        appAccessGuard = mock(AppAccessGuard.class);
        signingKeyService = mock(SigningKeyService.class);
        subjectResolver = mock(OidcSubjectResolver.class);
        tokenClaimService = mock(TokenClaimService.class);
        auditService = mock(AuditService.class);
        service = new JwtDirectTokenService(appService, appAccessGuard, signingKeyService, subjectResolver,
                tokenClaimService, smCryptoService, auditService,
                AuthorizationServerSettings.builder().issuer(ISSUER).build(), noFederation());

        principal = UserPrincipal.builder()
                .id(42L)
                .uuid("u-42")
                .tenantId(TENANT)
                .tenantCode("acme")
                .username("zhangsan")
                .email("zhangsan@acme.test")
                .principalType(UserPrincipal.TYPE_USER)
                .groupCodes(List.of("g2", "g1"))
                .orgIds(List.of(30L, 10L))
                .build();
        TenantContext.set(TenantContext.Ctx.builder().tenantId(TENANT).build());
        SecurityContextHolder.getContext().setAuthentication(
                new UsernamePasswordAuthenticationToken(principal, null, principal.getAuthorities()));
    }

    @AfterEach
    void tearDown() {
        TenantContext.clear();
        SecurityContextHolder.clearContext();
    }

    // ============================== 成功路径 ==============================

    @Test
    @DisplayName("签发成功：aud 是应用编码、带 nxi_token_type 标记、没有 scope 与 profile 族，且能被对外公钥验签")
    void aSuccessfulIssue() throws Exception {
        stubHappyPath(900);

        JwtDirectTokenVO vo = service.issue(CODE, principal, "10.0.0.8");

        assertEquals("JWT", vo.getTokenType());
        assertEquals(ISSUER, vo.getIssuer());
        assertEquals(CODE, vo.getAudience());
        assertEquals("kid-rsa", vo.getKeyId());
        assertEquals("RS256", vo.getAlgorithm());
        assertEquals(900, vo.getExpiresIn());
        assertNotNull(vo.getJti());
        assertEquals("sub-uuid", vo.getSubject(), "返回值里的 sub 与解析器给出的一致，接入方据此对账");

        SignedJWT jwt = SignedJWT.parse(vo.getToken());
        assertTrue(jwt.verify(new RSASSAVerifier((RSAPublicKey) rsaPair.getPublic())),
                "签名必须能用租户 JWKS 里发布的那把公钥完成验签");
        assertEquals("kid-rsa", jwt.getHeader().getKeyID());
        assertEquals("JWT", jwt.getHeader().getType().toString());

        JWTClaimsSet claims = jwt.getJWTClaimsSet();
        assertEquals(ISSUER, claims.getIssuer());
        assertEquals(List.of(CODE), claims.getAudience(),
                "aud 取应用编码而不是 client_id：JWT 协议不注册客户端，接入方认的是编码");
        // sub 与 OIDC 使用同一个解析器、同一份 subSource：此处刻意用解析器给出的值而不是
        // principal 上已有的 uuid，否则两个协议对同一个主体可能签出两种 sub
        assertEquals("sub-uuid", claims.getSubject(), "sub 由 OidcSubjectResolver 给出，这里不重复解析");
        verify(subjectResolver).resolve(principal, OidcSubjectResolver.SOURCE_ID);
        assertEquals(vo.getJti(), claims.getJWTID());
        assertEquals(OidcClaimCatalog.TOKEN_TYPE_JWT_DIRECT,
                claims.getStringClaim(OidcClaimCatalog.CLAIM_NXI_TOKEN_TYPE));
        assertEquals(TENANT, claims.getLongClaim("tenant_id"));
        assertEquals("acme", claims.getStringClaim("tenant_code"));
        assertEquals(UserPrincipal.TYPE_USER, claims.getStringClaim("principal_type"));
        assertEquals(List.of("crm-admin"), claims.getClaim("roles"));
        assertEquals(List.of("g1", "g2"), claims.getClaim("groups"), "组要排序：同一份身份每次签出的载荷应当一致");
        assertEquals("[10, 30]", String.valueOf(claims.getClaim("org_ids")));
        assertEquals(Duration.ofSeconds(900),
                Duration.between(claims.getIssueTime().toInstant(), claims.getExpirationTime().toInstant()));

        // 与 OIDC access_token 的区分点，逐条断言
        assertNull(claims.getClaim("scope"), "带上 scope 会使其形态等同于一张有授权范围的 OAuth2 访问令牌");
        assertNull(claims.getClaim("permissions"));
        assertNull(claims.getClaim("client_id"));
        assertNull(claims.getClaim("preferred_username"));
        assertNull(claims.getClaim("email"));
        assertNull(claims.getClaim("name"));

        verify(auditService).record(any(AuditEvent.class));
    }

    @Test
    @DisplayName("审计里只有 jti 与 kid，不含令牌本身；令牌是可冒充该用户的凭据")
    void theAuditRecordNeverCarriesTheTokenItself() {
        stubHappyPath(600);

        JwtDirectTokenVO vo = service.issue(CODE, principal, "10.0.0.8");

        AuditEvent event = capturedAudit();
        assertEquals(AuditResult.SUCCESS, event.getResult());
        assertEquals("app.jwt_issued", event.getEventType());
        assertEquals("issue_jwt", event.getAction());
        assertEquals(TENANT, event.getTenantId(), "审计必须落在应用所属租户上");
        assertEquals(String.valueOf(APP_ID), event.getTargetId());
        assertEquals("app:" + CODE, event.getResource());
        assertEquals(vo.getJti(), event.getDetail().get("jti"));
        assertEquals("kid-rsa", event.getDetail().get("kid"));
        assertFalse(event.toString().contains(vo.getToken()),
                "令牌值写入审计等于把一个可冒充用户的凭据复制进 append-only 审计链");
    }

    @Test
    @DisplayName("subSource 按应用配置取，归一化后交给解析器；TTL 也取应用配置")
    void theSubjectSourceAndTtlComeFromTheAppConfiguration() {
        stubHappyPath(120);
        AppEntity app = appEntity();
        app.setJwtConfig(JsonUtils.toJson(new LinkedHashMap<>(Map.of(AppService.CFG_SUB_SOURCE, "uuid"))));
        when(appService.findByAppCode(TENANT, CODE)).thenReturn(app);

        JwtDirectTokenVO vo = service.issue(CODE, principal, "10.0.0.8");

        verify(subjectResolver).resolve(principal, OidcSubjectResolver.SOURCE_UUID);
        assertEquals("sub-uuid", vo.getSubject());
        assertEquals(120, vo.getExpiresIn());
    }

    // ============================== 多租户三道闸 ==============================

    @Test
    @DisplayName("按生效租户查应用：平台管理员切到租户 42 时，绝不去 7 里找同名应用")
    void theLookupUsesTheActingTenant() {
        TenantContext.set(TenantContext.Ctx.builder().tenantId(TENANT).actingTenantId(42L).build());
        when(appService.findByAppCode(42L, CODE)).thenReturn(null);

        BizException error = assertThrows(BizException.class, () -> service.issue(CODE, principal, null));

        assertEquals(ErrorCode.APP_NOT_FOUND.getCode(), error.getCode());
        verify(appService).findByAppCode(42L, CODE);
        verify(appService, never()).findByAppCode(TENANT, CODE);
        // 查不到即结束：取不到应用时不应再查询授权模式或调用签名密钥
        verifyNoInteractions(signingKeyService);
    }

    @Test
    @DisplayName("本租户没有该编码 ⇒ 返回「不存在」，与「其他租户有同名应用」不可区分")
    void anUnknownCodeIsIndistinguishableFromAnotherTenantsApp() {
        when(appService.findByAppCode(TENANT, CODE)).thenReturn(null);

        BizException error = assertThrows(BizException.class, () -> service.issue(CODE, principal, null));

        assertEquals(ErrorCode.APP_NOT_FOUND.getCode(), error.getCode());
        assertTrue(error.getMessage().contains(CODE));
        verifyNoInteractions(auditService, signingKeyService);
    }

    @Test
    @DisplayName("取回的应用不属于当前租户 ⇒ 拒绝签发（切换租户期间的第二道防线）")
    void anAppFromAnotherTenantIsRefusedEvenWhenItIsHandedBack() {
        AppEntity foreign = appEntity();
        foreign.setTenantId(8L);
        when(appService.findByAppCode(TENANT, CODE)).thenReturn(foreign);

        BizException error = assertThrows(BizException.class, () -> service.issue(CODE, principal, null));

        assertEquals(ErrorCode.TENANT_FORBIDDEN.getCode(), error.getCode());
        verifyNoInteractions(signingKeyService);
    }

    @Test
    @DisplayName("平台管理员切换到其他租户也不得签发令牌：令牌里的 tenant_id 取自主体，签发结果将是自相矛盾的身份")
    void aPlatformAdminActingAnotherTenantIsRefused() {
        // 平台管理员自身属于平台租户 0；requireSameTenant 对其直接放行（它防护的是误操作，
        // 而管理员的跨租户视角本身合法），因此必须依赖第四道校验：主体租户与应用租户等值
        principal.setPlatformAdmin(true);
        principal.setTenantId(TenantContext.PLATFORM_TENANT_ID);
        principal.setTenantCode("platform");
        TenantContext.set(TenantContext.Ctx.builder()
                .tenantId(TenantContext.PLATFORM_TENANT_ID).actingTenantId(8L).build());
        AppEntity appOfB = appEntity();
        appOfB.setTenantId(8L);
        when(appService.findByAppCode(8L, CODE)).thenReturn(appOfB);

        BizException error = assertThrows(BizException.class, () -> service.issue(CODE, principal, "10.0.0.8"));

        assertEquals(ErrorCode.TENANT_FORBIDDEN.getCode(), error.getCode());
        AuditEvent event = capturedAudit();
        assertEquals(AuditResult.DENIED, event.getResult(), "跨租户代签是异常事件，不能只在日志里留一行");
        assertEquals(String.valueOf(ErrorCode.TENANT_FORBIDDEN.getCode()), event.getErrorCode());
        // 不应再发起授权判定：这一步已确定该主体不属于租户 B
        verifyNoInteractions(appAccessGuard, signingKeyService);
    }

    @Test
    @DisplayName("取不到主体租户时失败即关闭：租户无法断言，签出的 sub 也没有可解释的租户归属")
    void aPrincipalWithoutTenantIsRefused() {
        UserPrincipal tenantless = UserPrincipal.builder()
                .id(42L)
                .uuid("u-42")
                .username("zhangsan")
                .principalType(UserPrincipal.TYPE_USER)
                .build();
        when(appService.findByAppCode(TENANT, CODE)).thenReturn(appEntity());

        BizException error = assertThrows(BizException.class, () -> service.issue(CODE, tenantless, null));

        assertEquals(ErrorCode.TENANT_FORBIDDEN.getCode(), error.getCode());
        verifyNoInteractions(appAccessGuard, signingKeyService);
    }

    @Test
    @DisplayName("授权模式拒绝时透传 guard 自己的错误码，并落一条 DENIED 审计")
    void aDeniedVerdictKeepsItsOwnErrorCode() {
        when(appService.findByAppCode(TENANT, CODE)).thenReturn(appEntity());
        when(appAccessGuard.check(eq(TENANT), eq(APP_ID), eq(CODE), any(), any(), any(), eq(AppAccessGuard.PEP_JWT)))
                .thenReturn(new AppAccessGuard.Verdict(false, ErrorCode.FORBIDDEN, "没有授权"));

        BizException error = assertThrows(BizException.class, () -> service.issue(CODE, principal, "10.0.0.9"));

        assertEquals(ErrorCode.FORBIDDEN.getCode(), error.getCode());
        AuditEvent event = capturedAudit();
        assertEquals(AuditResult.DENIED, event.getResult());
        assertEquals("app.jwt_denied", event.getEventType());
        assertEquals(String.valueOf(ErrorCode.FORBIDDEN.getCode()), event.getErrorCode());
        verifyNoInteractions(signingKeyService);
    }

    @Test
    @DisplayName("JWT 不是绕过授权模式的额外路径：guard 收到的 PEP 来源就是 JWT")
    void theGuardIsAskedWithTheJwtPepSource() {
        stubHappyPath(600);

        service.issue(CODE, principal, "10.0.0.8");

        verify(appAccessGuard).check(TENANT, APP_ID, CODE, "EXPLICIT", principal, "10.0.0.8",
                AppAccessGuard.PEP_JWT);
    }

    // ============================== 前置条件 ==============================

    @Test
    @DisplayName("非 JWT 协议一律拒绝，并指向其自身的入口")
    void anotherProtocolIsRefusedWithAHintToItsOwnEntry() {
        AppEntity oidc = appEntity();
        oidc.setProtocol(AppProtocol.OIDC.name());
        when(appService.findByAppCode(TENANT, CODE)).thenReturn(oidc);

        BizException error = assertThrows(BizException.class, () -> service.issue(CODE, principal, null));

        assertEquals(ErrorCode.PROTOCOL_UNSUPPORTED.getCode(), error.getCode());
        assertTrue(error.getMessage().contains("/oauth2/token"), error.getMessage());
        verifyNoInteractions(signingKeyService, auditService);
    }

    @Test
    @DisplayName("停用/归档的应用不能签发：状态是运维显式设置的开关")
    void aNonActiveAppCannotIssueTokens() {
        AppEntity disabled = appEntity();
        disabled.setStatus(AppService.STATUS_DISABLED);
        when(appService.findByAppCode(TENANT, CODE)).thenReturn(disabled);

        BizException error = assertThrows(BizException.class, () -> service.issue(CODE, principal, null));

        assertEquals(ErrorCode.OPERATION_NOT_ALLOWED.getCode(), error.getCode());
        assertTrue(error.getMessage().contains(AppService.STATUS_DISABLED), error.getMessage());
        verifyNoInteractions(signingKeyService);
    }

    @Test
    @DisplayName("没有可用签名密钥即报错，不得签发无法验签的令牌")
    void withoutASigningKeyTheIssueFails() {
        when(appService.findByAppCode(TENANT, CODE)).thenReturn(appEntity());
        allowGuard();
        when(appService.jwtTtlSeconds(anyString(), any())).thenReturn(600);
        when(signingKeyService.activeSigningKey(TENANT)).thenReturn(null);

        BizException error = assertThrows(BizException.class, () -> service.issue(CODE, principal, null));

        assertEquals(ErrorCode.CRYPTO_ERROR.getCode(), error.getCode());
        assertTrue(error.getMessage().contains("签名密钥"), error.getMessage());
        // 失败路径不应留下「签发成功」的审计
        verify(auditService, never()).record(any(AuditEvent.class));
    }

    /** 联邦目录缺席：本类断言同租户与平台管理员那几道校验，跨租户一律拒绝，与变更前逐字一致。 */
    @SuppressWarnings("unchecked")
    private static ObjectProvider<TenantFederationDirectory> noFederation() {
        return mock(ObjectProvider.class);
    }

    @Test
    @DisplayName("平台未配置对外地址时不签发：缺少 iss 的令牌接入方无法校验")
    void aBlankIssuerIsRefused() {
        JwtDirectTokenService withoutIssuer = new JwtDirectTokenService(appService, appAccessGuard,
                signingKeyService, subjectResolver, tokenClaimService, smCryptoService, auditService,
                AuthorizationServerSettings.builder().issuer("").build(), noFederation());
        when(appService.findByAppCode(TENANT, CODE)).thenReturn(appEntity());
        allowGuard();
        when(appService.jwtTtlSeconds(anyString(), any())).thenReturn(600);
        when(signingKeyService.activeSigningKey(TENANT)).thenReturn(rsaKey());

        BizException error = assertThrows(BizException.class,
                () -> withoutIssuer.issue(CODE, principal, null));

        assertEquals(ErrorCode.CONFIG_NOT_FOUND.getCode(), error.getCode());
        verifyNoInteractions(auditService);
    }

    // ============================== 委派 ==============================

    @Test
    @DisplayName("委派会话把 act 写进令牌，且 act.sub 与 sub 由同一份实现给出")
    void aDelegatedSessionCarriesTheActClaim() throws Exception {
        stubHappyPath(600);
        UserPrincipal delegated = UserPrincipal.builder()
                .id(42L)
                .uuid("u-42")
                .tenantId(TENANT)
                .tenantCode("acme")
                .username("zhangsan")
                .principalType(UserPrincipal.TYPE_USER)
                .onBehalfOfUserId(9001L)
                .delegationId("d-7")
                .build();
        when(subjectResolver.actSubject(delegated, "ID")).thenReturn("emp-9001");

        JwtDirectTokenVO vo = service.issue(CODE, delegated, null);

        JWTClaimsSet claims = SignedJWT.parse(vo.getToken()).getJWTClaimsSet();
        Map<?, ?> act = (Map<?, ?>) claims.getClaim("act");
        assertNotNull(act, "委派会话必须声明代理关系：不写入时下游会把代理人的调用记为被代理人本人发起");
        assertEquals("emp-9001", act.get("sub"), "act.sub 必须与 sub 同处一个标识空间（RFC 8693）");
        assertEquals("d-7", act.get("delegation_id"));
        // 与 OIDC 分开实现时此处会退化为数字主键：两条签发路径共用 OidcSubjectResolver.actSubject
        verify(subjectResolver).actSubject(delegated, "ID");
    }

    // ============================== 国密 ==============================

    @Test
    @DisplayName("SM2 签名的令牌能用同一把公钥按 NhiJwtVerifier 的口径完成验签")
    void anSm2KeyProducesASignatureTheJwkCanVerify() throws Exception {
        stubHappyPath(600);
        SigningKeyEntity sm2Key = signingKey("kid-sm2", "SM2", "SM2");
        when(signingKeyService.activeSigningKey(TENANT)).thenReturn(sm2Key);
        when(signingKeyService.loadPrivateKey(sm2Key)).thenReturn(sm2Pair.getPrivate());

        JwtDirectTokenVO vo = service.issue(CODE, principal, null);

        SignedJWT jwt = SignedJWT.parse(vo.getToken());
        assertEquals("SM2", jwt.getHeader().getAlgorithm().getName());
        assertEquals("SM2", vo.getAlgorithm());
        assertTrue(smCryptoService.verify(sm2Pair.getPublic(),
                        new String(jwt.getSigningInput(), StandardCharsets.UTF_8),
                        CodecUtils.base64Encode(jwt.getSignature().decode())),
                "Nimbus 不实现 SM2，编码约定必须与 NhiJwtVerifier 的验签分支逐字互逆");
    }

    // ============================== 夹具 ==============================

    private void stubHappyPath(int ttlSeconds) {
        when(appService.findByAppCode(TENANT, CODE)).thenReturn(appEntity());
        allowGuard();
        when(appService.jwtTtlSeconds(anyString(), any())).thenReturn(ttlSeconds);
        when(subjectResolver.resolve(any(UserPrincipal.class), anyString())).thenReturn("sub-uuid");
        when(tokenClaimService.appScopedRoleCodesByAppId(APP_ID, principal)).thenReturn(List.of("crm-admin"));
        SigningKeyEntity key = rsaKey();
        when(signingKeyService.activeSigningKey(TENANT)).thenReturn(key);
        when(signingKeyService.loadPrivateKey(key)).thenReturn(rsaPair.getPrivate());
    }

    private void allowGuard() {
        when(appAccessGuard.check(any(), any(), any(), any(), any(), any(), any()))
                .thenReturn(new AppAccessGuard.Verdict(true, null, null));
    }

    private AuditEvent capturedAudit() {
        ArgumentCaptor<AuditEvent> captor = ArgumentCaptor.forClass(AuditEvent.class);
        verify(auditService).record(captor.capture());
        return captor.getValue();
    }

    private AppEntity appEntity() {
        return AppEntity.builder()
                .id(APP_ID)
                .tenantId(TENANT)
                .code(CODE)
                .name("CRM 接口")
                .protocol(AppProtocol.JWT.name())
                .status(AppService.STATUS_ACTIVE)
                .authorizationMode("EXPLICIT")
                // JWT 协议不注册客户端，此处仍设置一个值：用于证明 aud 不取自它
                .clientId("nxi_shouldNotBeAudience")
                .jwtConfig("{}")
                .build();
    }

    private SigningKeyEntity rsaKey() {
        return signingKey("kid-rsa", "RS256", SigningAlgorithm.KEY_TYPE_RSA);
    }

    private static SigningKeyEntity signingKey(String kid, String algorithm, String keyType) {
        return SigningKeyEntity.builder()
                .id(3L)
                .tenantId(TENANT)
                .kid(kid)
                .algorithm(algorithm)
                .keyType(keyType)
                .keyUsage(SigningKeyService.USAGE_SIGNING)
                .status(SigningKeyService.STATUS_ACTIVE)
                .build();
    }

}
