package com.nexusiam.session;

import com.nexusiam.auth.oidc.OidcSubjectResolver;
import com.nexusiam.common.event.IdentityEventPublisher;
import com.nexusiam.session.impl.SessionPolicyService;
import com.nexusiam.session.impl.SessionProperties;
import com.nexusiam.session.impl.SessionRedisStore;
import com.nexusiam.session.impl.SingleLogoutService;
import com.nexusiam.session.impl.SingleLogoutService.LogoutTarget;
import com.nexusiam.session.impl.SingleLogoutService.SloResult;
import com.nexusiam.session.impl.mapper.SessionPolicyMapper;
import com.nimbusds.jose.JOSEObjectType;
import com.nimbusds.jose.JWSAlgorithm;
import com.nimbusds.jose.JWSHeader;
import com.nimbusds.jose.crypto.MACSigner;
import com.nimbusds.jose.crypto.RSASSASigner;
import com.nimbusds.jose.crypto.RSASSAVerifier;
import com.nimbusds.jose.jwk.JWKSet;
import com.nimbusds.jose.jwk.KeyUse;
import com.nimbusds.jose.jwk.OctetSequenceKey;
import com.nimbusds.jose.jwk.RSAKey;
import com.nimbusds.jose.jwk.gen.RSAKeyGenerator;
import com.nimbusds.jose.jwk.source.ImmutableJWKSet;
import com.nimbusds.jose.jwk.source.JWKSource;
import com.nimbusds.jose.proc.SecurityContext;
import com.nimbusds.jwt.JWTClaimsSet;
import com.nimbusds.jwt.SignedJWT;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.ObjectProvider;
import org.springframework.jdbc.core.JdbcTemplate;

import java.lang.reflect.Field;
import java.net.ConnectException;
import java.nio.charset.StandardCharsets;
import java.time.Instant;
import java.util.ArrayList;
import java.util.Date;
import java.util.HashMap;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.Mockito.mock;

/**
 * OIDC Back-Channel Logout 1.0 §2 的登出令牌：签名密钥、aud、events、jti，以及通知路径的容错行为。
 *
 * <p><b>签名密钥与 aud 属于安全边界，不只是合规项。</b>令牌若用 KEK 派生的 HMAC 密钥签名，
 * RP 无法用 {@code /oauth2/jwks} 里的公钥验签：要么无法接入后端通道登出，要么必须把平台
 * 签名密钥分发给每一个接入应用，而该密钥同时能为任意用户伪造登出令牌。全场共用一张令牌、
 * 或 {@code aud} 不是收件方的 client_id 时，从任一 RP 获取的令牌都能重放到另一个 RP 并被接受。</p>
 *
 * <p>HTTP 调用由子类替换：一个 RP 失败不影响其余 RP 是这条路径最重要的性质，
 * 且必须能在不开 socket 的前提下被覆盖。</p>
 */
class SingleLogoutServiceLogoutTokenTest {

    private static final String EVENT_BACKCHANNEL = "http://schemas.openid.net/event/backchannel-logout";
    private static final String KID = "kid-platform-rsa";
    private static final String ISSUER = "https://iam.example.com";
    private static final long TENANT = 7L;
    private static final String SESSION_ID = "session-abc";
    private static final String SUBJECT = "10086";
    /**
     * 与 {@link #SUBJECT} 指向同一个用户，但两者语义不同，因此刻意保留为两个常量：
     * {@code subject} 是「ID 档的 sub」，同时充当机器会话（{@code userId == null}）的兜底；
     * {@code userId} 是目标应用配了 UUID / EMAIL 档时补查主体的键。
     */
    private static final Long USER_ID = 10086L;
    private static final String FORM_PREFIX = "logout_token=";

    private static RSAKey platformKey;
    private static JWKSource<SecurityContext> platformJwkSource;

    private SessionProperties properties;
    /** 每一次通知记一条 {url, formBody} */
    private List<String[]> sent;
    /** 默认返回 200，可按 url 指定其它行为 */
    private Map<String, Integer> statusByUrl;
    private Set<String> unreachableUrls;

    @BeforeAll
    static void platformSigningKey() throws Exception {
        platformKey = new RSAKeyGenerator(2048).keyID(KID).keyUse(KeyUse.SIGNATURE).generate();
        platformJwkSource = new ImmutableJWKSet<>(new JWKSet(platformKey));
    }

    @BeforeEach
    void setUp() {
        properties = new SessionProperties();
        properties.setSloEnabled(true);
        properties.setSloMode(SingleLogoutService.MODE_BACK_CHANNEL);
        sent = new ArrayList<>();
        statusByUrl = new HashMap<>();
        unreachableUrls = new HashSet<>();
    }

    // ==================== 签名密钥 ====================

    @Test
    @DisplayName("登出令牌用平台 JWKS 里的非对称密钥签名，RP 只拿公钥就能验")
    void logoutTokenIsSignedWithThePlatformAsymmetricKey() throws Exception {
        String token = newService().buildLogoutToken(TENANT, SESSION_ID, SUBJECT, "client-a");

        SignedJWT jwt = SignedJWT.parse(token);
        assertEquals(JWSAlgorithm.RS256, jwt.getHeader().getAlgorithm(),
                "必须是非对称算法：对称签名要求把签名密钥交给每一个接入应用");
        assertEquals(KID, jwt.getHeader().getKeyID(),
                "kid 必须是 /oauth2/jwks 发布的那一个，否则 RP 找不到验签公钥");
        assertEquals(JOSEObjectType.JWT, jwt.getHeader().getType());

        RSAKey published = (RSAKey) platformKey.toPublicJWK();
        assertFalse(published.isPrivate(), "这一条破了，下面那次验签就只是在用私钥自证");
        assertTrue(jwt.verify(new RSASSAVerifier(published.toRSAPublicKey())),
                "RP 仅持有 JWKS 中的公钥，必须可验通");
    }

    @Test
    @DisplayName("JWKS 里同时有对称密钥时，签名绝不挑它")
    void aSymmetricKeyInTheJwksIsNeverUsedForSigning() throws Exception {
        JWKSource<SecurityContext> mixed = new ImmutableJWKSet<>(new JWKSet(List.of(
                symmetricKey(), platformKey)));
        String token = newService(mixed).buildLogoutToken(TENANT, SESSION_ID, SUBJECT, "client-a");

        SignedJWT jwt = SignedJWT.parse(token);
        assertEquals(KID, jwt.getHeader().getKeyID());
        assertEquals(JWSAlgorithm.RS256, jwt.getHeader().getAlgorithm());
    }

    @Test
    @DisplayName("只有对称密钥可用时一张都不发，不退回 HS256")
    void anUnusableSigningKeyIsRecordedAsAFailureInsteadOfFallingBackToHmac() throws Exception {
        JWKSource<SecurityContext> symmetricOnly = new ImmutableJWKSet<>(new JWKSet(symmetricKey()));
        SingleLogoutService service = newService(symmetricOnly);

        SloResult result = service.logout(TENANT, SESSION_ID, SUBJECT, USER_ID, List.of(
                target(1L, "应用A", "client-a", "https://a.example.com/bc-logout"),
                target(2L, "应用B", "client-b", "https://b.example.com/bc-logout")));

        assertTrue(sent.isEmpty(), "签不出非对称令牌时不能把对称令牌发出去");
        assertEquals(0, result.getNotifiedApps());
        assertEquals(2, result.getFailures().size(), "签不出来要按 target 各记一条失败，不能整场登出炸掉");
    }

    // ==================== 声明 ====================

    @Test
    @DisplayName("aud 是收件方自己的 client_id，同一场登出里两个收件方的令牌互不通用")
    void eachRecipientGetsItsOwnTokenWithItsOwnAudience() throws Exception {
        SingleLogoutService service = newService();

        SloResult result = service.logout(TENANT, SESSION_ID, SUBJECT, USER_ID, List.of(
                target(1L, "应用A", "client-a", "https://a.example.com/bc-logout"),
                target(2L, "应用B", "client-b", "https://b.example.com/bc-logout")));

        assertEquals(2, result.getNotifiedApps());
        assertTrue(result.getFailures().isEmpty());
        assertEquals(2, sent.size(), "一个收件客户端一张令牌，就是两次独立的通知");
        List<String> audiences = List.of(
                parseSent(0).getJWTClaimsSet().getAudience().get(0),
                parseSent(1).getJWTClaimsSet().getAudience().get(0));
        assertEquals(List.of("client-a", "client-b"), audiences,
                "aud 必须是这张令牌要发往的那个 RP 的 client_id");
        assertNotEquals(audiences.get(0), audiences.get(1),
                "两个收件方的 aud 相同就意味着从 A 捞到的令牌能在 B 重放");
        assertNotEquals(parseSent(0).getJWTClaimsSet().getJWTID(),
                parseSent(1).getJWTClaimsSet().getJWTID(), "jti 必须唯一，RP 靠它做重放缓存");
    }

    @Test
    @DisplayName("iss / sub / sid / iat / exp / jti 齐全，且被本服务自己的校验接受")
    void everyRequiredClaimIsPresentAndAcceptedByOurOwnVerifier() throws Exception {
        SingleLogoutService service = newService();
        String token = service.buildLogoutToken(TENANT, SESSION_ID, SUBJECT, "client-a");

        JWTClaimsSet claims = SignedJWT.parse(token).getJWTClaimsSet();
        assertEquals(ISSUER, claims.getIssuer(), "iss 必须与发现文档里的 issuer 逐字一致");
        assertEquals(SUBJECT, claims.getSubject());
        assertEquals(SESSION_ID, claims.getStringClaim("sid"), "sub 与 sid 都给，RP 按哪一个找本地会话都能找到");
        assertEquals(List.of("client-a"), claims.getAudience());
        assertNotNull(claims.getIssueTime());
        assertNotNull(claims.getJWTID());
        assertTrue(claims.getExpirationTime().toInstant().isAfter(Instant.now()));

        Map<String, Object> verified = service.verifyLogoutToken(token);
        assertFalse(verified.isEmpty(), "自己签的令牌自己必须验得过");
        assertEquals(ISSUER, verified.get("iss"));
        assertEquals(SUBJECT, verified.get("sub"));
    }

    @Test
    @DisplayName("events 有且只有后端通道登出这一个键，值是空 JSON 对象")
    void eventsCarriesExactlyTheBackChannelLogoutKeyMappedToAnEmptyObject() throws Exception {
        SignedJWT jwt = SignedJWT.parse(newService().buildLogoutToken(TENANT, SESSION_ID, SUBJECT, "client-a"));

        Object events = jwt.getJWTClaimsSet().getClaim("events");
        assertTrue(events instanceof Map<?, ?>, "少了 events，RP 分不清收到的是登出令牌还是 id_token");
        Map<?, ?> eventMap = (Map<?, ?>) events;
        assertEquals(Set.of(EVENT_BACKCHANNEL), eventMap.keySet());
        assertTrue(eventMap.get(EVENT_BACKCHANNEL) instanceof Map<?, ?>, "事件值必须是 JSON 对象，不能是 null 或 true");
        assertTrue(((Map<?, ?>) eventMap.get(EVENT_BACKCHANNEL)).isEmpty(), "规范要求的值是空对象 {}");
    }

    @Test
    @DisplayName("nonce 绝不出现")
    void nonceIsNeverPresent() throws Exception {
        SignedJWT jwt = SignedJWT.parse(newService().buildLogoutToken(TENANT, SESSION_ID, SUBJECT, "client-a"));

        assertNull(jwt.getJWTClaimsSet().getClaim("nonce"), "登出令牌里带 nonce 就是 id_token 冒充");
        assertFalse(jwt.getPayload().toString().contains("nonce"));
    }

    @Test
    @DisplayName("同一个用户连签两张，jti 不能重复")
    void jtiIsUniqueAcrossTwoTokensForTheSameUser() throws Exception {
        SingleLogoutService service = newService();

        String first = SignedJWT.parse(service.buildLogoutToken(TENANT, SESSION_ID, SUBJECT, "client-a"))
                .getJWTClaimsSet().getJWTID();
        String second = SignedJWT.parse(service.buildLogoutToken(TENANT, SESSION_ID, SUBJECT, "client-a"))
                .getJWTClaimsSet().getJWTID();

        assertFalse(first == null || first.isBlank());
        assertNotEquals(first, second, "jti 重复会让 RP 的重放缓存把第二张令牌当成攻击");
    }

    @Test
    @DisplayName("没有收件方 client_id 就拒签，不签一张谁都收不下的令牌")
    void aTokenWithoutARecipientClientIdIsRefused() throws Exception {
        SingleLogoutService service = newService();

        assertThrows(IllegalArgumentException.class,
                () -> service.buildLogoutToken(TENANT, SESSION_ID, SUBJECT, null));
        assertThrows(IllegalArgumentException.class,
                () -> service.buildLogoutToken(TENANT, SESSION_ID, SUBJECT, "  "));
    }

    // ==================== 校验侧 ====================

    @Test
    @DisplayName("拿公开发布的 RSA 公钥当 HMAC 密钥伪造 HS256 令牌，校验必须拒绝")
    void verificationRejectsASymmetricallySignedToken() throws Exception {
        byte[] publicBytes = platformKey.toPublicJWK().toJSONString().getBytes(StandardCharsets.UTF_8);
        SignedJWT forged = new SignedJWT(new JWSHeader.Builder(JWSAlgorithm.HS256).keyID(KID).build(),
                claimsOmitting().build());
        forged.sign(new MACSigner(publicBytes));

        assertTrue(newService().verifyLogoutToken(forged.serialize()).isEmpty(),
                "接受 HS256 就是算法混淆绕过：公钥是公开的，谁都能用它当对称密钥签一张");
    }

    @Test
    @DisplayName("events 缺失、带 nonce、iss 不对、sub 与 sid 全缺、签名不对，一律拒绝")
    void verificationRejectsTokensThatAreNotOurs() throws Exception {
        SingleLogoutService service = newService();

        assertTrue(service.verifyLogoutToken(selfSigned(claimsOmitting("events"))).isEmpty(),
                "没有 events 就只是一张普通 JWT，不是登出令牌");
        assertTrue(service.verifyLogoutToken(selfSigned(claimsOmitting().claim("nonce", "n-0Nc3"))).isEmpty(),
                "带 nonce 的是 id_token，规范明令登出令牌不得携带");
        assertTrue(service.verifyLogoutToken(selfSigned(claimsOmitting("iss")
                .issuer("https://evil.example.com"))).isEmpty());
        assertTrue(service.verifyLogoutToken(selfSigned(claimsOmitting("sub", "sid"))).isEmpty(),
                "sub 与 sid 至少要有一个，否则 RP 不知道该登出谁");
        assertTrue(service.verifyLogoutToken(selfSignedByAnotherKey(claimsOmitting())).isEmpty(),
                "同一个 kid、另一把私钥：签名对不上就必须拒绝");
        assertTrue(service.verifyLogoutToken(" ").isEmpty());
        assertTrue(service.verifyLogoutToken("不是 JWT").isEmpty());
    }

    @Test
    @DisplayName("过期的登出令牌被拒绝")
    void verificationRejectsAnExpiredToken() throws Exception {
        Instant expiredAt = Instant.now().minusSeconds(60);
        JWTClaimsSet.Builder claims = claimsOmitting()
                .issueTime(Date.from(expiredAt.minusSeconds(120)))
                .expirationTime(Date.from(expiredAt));

        assertTrue(newService().verifyLogoutToken(selfSigned(claims)).isEmpty());
    }

    // ==================== 通知路径的容错 ====================

    @Test
    @DisplayName("一个 RP 回 5xx 不影响其余 RP，成功与失败分开记")
    void aRejectedRpDoesNotStopTheOthers() throws Exception {
        statusByUrl.put("https://b.example.com/bc-logout", 503);
        SingleLogoutService service = newService();

        SloResult result = service.logout(TENANT, SESSION_ID, SUBJECT, USER_ID, List.of(
                target(1L, "应用A", "client-a", "https://a.example.com/bc-logout"),
                target(2L, "应用B", "client-b", "https://b.example.com/bc-logout"),
                target(3L, "应用C", "client-c", "https://c.example.com/bc-logout")));

        assertEquals(List.of("https://a.example.com/bc-logout", "https://b.example.com/bc-logout",
                        "https://c.example.com/bc-logout"),
                sent.stream().map(call -> call[0]).toList(), "第二个 RP 拒了之后必须继续通知第三个");
        assertEquals(2, result.getNotifiedApps());
        assertEquals(1, result.getFailures().size());
        assertTrue(result.getFailures().get(0).contains("应用B"), "失败要能看出是哪个应用: " + result.getFailures());
        assertTrue(result.getSkipped().isEmpty());
    }

    @Test
    @DisplayName("一个 RP 连不上（抛异常）也只是它自己一条失败")
    void anUnreachableRpDoesNotStopTheOthers() throws Exception {
        unreachableUrls.add("https://a.example.com/bc-logout");
        SingleLogoutService service = newService();

        SloResult result = service.logout(TENANT, SESSION_ID, SUBJECT, USER_ID, List.of(
                target(1L, "应用A", "client-a", "https://a.example.com/bc-logout"),
                target(2L, "应用B", "client-b", "https://b.example.com/bc-logout")));

        assertEquals(2, sent.size());
        assertEquals(1, result.getNotifiedApps());
        assertEquals(1, result.getFailures().size());
        assertTrue(result.getFailures().get(0).contains("应用A"));
    }

    @Test
    @DisplayName("SAML / CAS 应用没有 client_id，跳过而不是发一张对面验不了的 OIDC 报文")
    void protocolsWithoutAnOAuth2ClientIdAreSkipped() throws Exception {
        SingleLogoutService service = newService();

        SloResult result = service.logout(TENANT, SESSION_ID, SUBJECT, USER_ID, List.of(
                LogoutTarget.builder().appId(11L).appName("Confluence").protocol("SAML2")
                        .backChannelUrl("https://sp.example.com/saml/slo").build(),
                LogoutTarget.builder().appId(12L).appName("Jenkins").protocol("CAS")
                        .backChannelUrl("https://cas.example.com/logout").build(),
                target(13L, "应用A", "client-a", "https://a.example.com/bc-logout")));

        assertTrue(sent.stream().noneMatch(call -> call[0].contains("sp.example.com")),
                "往 SAML 的 SingleLogoutService 端点 POST 表单只会换来一次假的「通知成功」");
        assertTrue(sent.stream().noneMatch(call -> call[0].contains("cas.example.com")));
        assertEquals(1, sent.size());
        assertEquals(1, result.getNotifiedApps());
        assertEquals(2, result.getSkipped().size(), "跳过要留痕，不能静默地什么都不做");
        assertTrue(result.getSkipped().get(0).contains("Confluence"));
        assertTrue(result.getSkipped().get(0).contains("SAML2"));
        assertTrue(result.getFailures().isEmpty(), "「这个协议不走 OIDC 后端通道」不是失败");
    }

    @Test
    @DisplayName("没有登记 backchannel_logout_uri 的 OIDC 应用被跳过，不发往别处")
    void anOidcAppWithoutABackChannelUriIsSkipped() throws Exception {
        SingleLogoutService service = newService();

        SloResult result = service.logout(TENANT, SESSION_ID, SUBJECT, USER_ID, List.of(
                target(1L, "应用A", "client-a", null)));

        assertTrue(sent.isEmpty());
        assertEquals(0, result.getNotifiedApps());
        assertEquals(1, result.getSkipped().size());
        assertTrue(result.getSkipped().get(0).contains("backchannel_logout_uri"));
    }

    @Test
    @DisplayName("SLO 关掉、或一个目标都没有时，什么都不发")
    void disabledSloNotifiesNobody() throws Exception {
        SingleLogoutService service = newService();

        properties.setSloEnabled(false);
        SloResult disabled = service.logout(TENANT, SESSION_ID, SUBJECT, USER_ID, List.of(
                target(1L, "应用A", "client-a", "https://a.example.com/bc-logout")));
        properties.setSloEnabled(true);
        SloResult noTargets = service.logout(TENANT, SESSION_ID, SUBJECT, USER_ID, List.of());

        assertTrue(sent.isEmpty());
        assertEquals(0, disabled.getNotifiedApps());
        assertEquals(0, noTargets.getNotifiedApps());
        assertEquals(SingleLogoutService.MODE_BACK_CHANNEL, noTargets.getMode());
        assertTrue(noTargets.getFailures().isEmpty());
        assertTrue(noTargets.getSkipped().isEmpty());
    }

    // ==================== 夹具 ====================

    private SingleLogoutService newService() throws Exception {
        return newService(platformJwkSource);
    }

    /**
     * HTTP 调用由子类替换，返回预设状态码或直接抛连接异常。
     * 其余环节（选密钥、签令牌、划分成功/失败/跳过）均走生产代码。
     */
    private SingleLogoutService newService(JWKSource<SecurityContext> source) throws Exception {
        SingleLogoutService service = new SingleLogoutService(properties, mock(SessionRedisStore.class), source,
                mock(JdbcTemplate.class),
                // 使用真实解析器而非 mock：本类有一条用例直接断言令牌里的 sub，而 mock 的 resolve
                // 默认返回 null，会使用例以与被测语义无关的原因失败。target 均未配置 subSource，
                // 走默认 ID 档，解析器原样返回 fallback。
                new OidcSubjectResolver(mock(ObjectProvider.class)),
                // 一条策略都不命中 → CONFIG 档，取值全部来自本用例的 properties
                new SessionPolicyService(mock(SessionPolicyMapper.class), properties,
                        mock(IdentityEventPublisher.class), Optional.empty())) {
            @Override
            protected int sendLogoutToken(String url, String formBody, int timeoutMillis) throws Exception {
                sent.add(new String[]{url, formBody});
                if (unreachableUrls.contains(url)) {
                    throw new ConnectException("连接被拒");
                }
                return statusByUrl.getOrDefault(url, 200);
            }
        };
        // base-url 故意带尾斜杠：iss 必须与 SecurityConfig 里那个去掉尾斜杠的 issuer 一致
        inject(service, "baseUrl", ISSUER + "/");
        return service;
    }

    private static LogoutTarget target(long appId, String appName, String clientId, String backChannelUrl) {
        return LogoutTarget.builder()
                .appId(appId)
                .appName(appName)
                .protocol("OIDC")
                .clientId(clientId)
                .backChannelUrl(backChannelUrl)
                .build();
    }

    private SignedJWT parseSent(int index) throws Exception {
        String formBody = sent.get(index)[1];
        assertTrue(formBody.startsWith(FORM_PREFIX), "后端通道就是一个 x-www-form-urlencoded 的 logout_token 参数");
        assertFalse(formBody.length() == FORM_PREFIX.length());
        return SignedJWT.parse(formBody.substring(FORM_PREFIX.length()));
    }

    private static OctetSequenceKey symmetricKey() {
        return new OctetSequenceKey.Builder("0123456789abcdef0123456789abcdef".getBytes(StandardCharsets.UTF_8))
                .keyID("kid-symmetric")
                .keyUse(KeyUse.SIGNATURE)
                .algorithm(JWSAlgorithm.HS256)
                .build();
    }

    /**
     * 一张全部声明均合法的登出令牌，校验侧用例在此基础上移除某一项以验证是否被拒。
     *
     * <p>移除声明靠重建链条而不是 {@code claim(name, null)}：Nimbus 的 Builder 不删键，只写入一个 null 值，
     * 那样测到的是「该项为 null」而不是「该项不存在」。</p>
     */
    private static JWTClaimsSet.Builder claimsOmitting(String... omitted) {
        Set<String> omit = Set.of(omitted);
        Instant now = Instant.now();
        JWTClaimsSet.Builder builder = new JWTClaimsSet.Builder()
                .audience("client-a")
                .issueTime(Date.from(now))
                .expirationTime(Date.from(now.plusSeconds(120)))
                .jwtID("jti-fixture");
        if (!omit.contains("iss")) {
            builder.issuer(ISSUER);
        }
        if (!omit.contains("sub")) {
            builder.subject(SUBJECT);
        }
        if (!omit.contains("sid")) {
            builder.claim("sid", SESSION_ID);
        }
        if (!omit.contains("events")) {
            builder.claim("events", Map.of(EVENT_BACKCHANNEL, Map.of()));
        }
        return builder;
    }

    private static String selfSigned(JWTClaimsSet.Builder claims) throws Exception {
        SignedJWT jwt = new SignedJWT(new JWSHeader.Builder(JWSAlgorithm.RS256)
                .keyID(KID).type(JOSEObjectType.JWT).build(), claims.build());
        jwt.sign(new RSASSASigner(platformKey));
        return jwt.serialize();
    }

    private static String selfSignedByAnotherKey(JWTClaimsSet.Builder claims) throws Exception {
        RSAKey other = new RSAKeyGenerator(2048).keyID(KID).keyUse(KeyUse.SIGNATURE).generate();
        SignedJWT jwt = new SignedJWT(new JWSHeader.Builder(JWSAlgorithm.RS256)
                .keyID(KID).type(JOSEObjectType.JWT).build(), claims.build());
        jwt.sign(new RSASSASigner(other));
        return jwt.serialize();
    }

    /** @Value 注入的字段在单元测试里没有 Spring，只能反射写进去；字段声明在父类上，必须按父类查。 */
    private static void inject(Object target, String name, Object value) throws Exception {
        Field field = SingleLogoutService.class.getDeclaredField(name);
        field.setAccessible(true);
        field.set(target, value);
    }
}
