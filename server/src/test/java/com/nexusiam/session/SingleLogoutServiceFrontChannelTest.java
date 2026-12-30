package com.nexusiam.session;

import com.nexusiam.app.support.AppProtocol;
import com.nexusiam.auth.oidc.OidcSubjectResolver;
import com.nexusiam.common.event.IdentityEventPublisher;
import com.nexusiam.common.util.JsonUtils;
import com.nexusiam.session.impl.SessionPolicyService;
import com.nexusiam.session.impl.SessionProperties;
import com.nexusiam.session.impl.SessionRedisStore;
import com.nexusiam.session.impl.SingleLogoutService;
import com.nexusiam.session.impl.SingleLogoutService.LogoutTarget;
import com.nexusiam.session.impl.SingleLogoutService.SloResult;
import com.nexusiam.session.impl.mapper.SessionPolicyMapper;
import com.nimbusds.jose.jwk.JWKSet;
import com.nimbusds.jose.jwk.KeyUse;
import com.nimbusds.jose.jwk.gen.RSAKeyGenerator;
import com.nimbusds.jose.jwk.source.ImmutableJWKSet;
import com.nimbusds.jose.jwk.source.JWKSource;
import com.nimbusds.jose.proc.SecurityContext;
import com.nimbusds.jwt.SignedJWT;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.EnumSource;
import org.mockito.ArgumentCaptor;
import org.springframework.beans.factory.ObjectProvider;
import org.springframework.jdbc.core.JdbcTemplate;

import java.lang.reflect.Field;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.Mockito.atLeastOnce;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

/**
 * 登出目标的前端地址必须按<b>应用自己的协议</b>推导。
 *
 * <p><b>兜底地址不得跨协议混用。</b>OIDC 的 {@code post_logout_redirect_uris[0]} 不是通用登出地址，
 * 该列的语义是「RP-Initiated Logout 完成之后把浏览器送回哪里」，不是登出端点：
 * 给 SAML / CAS 应用套用一个它们从未登记过的 OIDC 地址，浏览器只会被送到一个登录回调页；
 * 内置客户端的这一列被 {@code DataBootstrap} 填成平台自身的 base-url，
 * 通知会发往平台自己，而外部表现仍为「登出成功」。</p>
 *
 * <p>断言读的是解析出的目标与发出的 SQL，不是数据库结果：本测试固定的是
 * 「每个协议取哪一列作为登出端点」这条映射关系。</p>
 */
class SingleLogoutServiceFrontChannelTest {

    private static final long TENANT = 7L;
    private static final long APP_ID = 101L;
    private static final String SESSION_ID = "session-1";
    private static final String PRINCIPAL = "zhangsan";
    private static final String HOME_URL = "https://app.example.com/portal";
    private static final String LOGOUT_MARKER = "?nexusiam_logout=1";
    private static final String TOKEN_PARAM = "logout_token=";
    private static final String ISSUER = "https://iam.example.com";

    private static JWKSource<SecurityContext> jwkSource;

    private JdbcTemplate jdbcTemplate;
    private SessionRedisStore redisStore;
    private SessionProperties properties;
    /** 懒建并复用的被测实例，见 {@link #service()} */
    private SingleLogoutService service;
    /** nxi_app 行数据，各用例按需补充列 */
    private Map<String, Object> appRow;
    private List<Map<String, Object>> clientRows;
    private List<Map<String, Object>> samlRows;
    private List<Map<String, Object>> casRows;

    @BeforeAll
    static void platformSigningKey() throws Exception {
        jwkSource = new ImmutableJWKSet<>(new JWKSet(
                new RSAKeyGenerator(2048).keyID("kid-front-channel").keyUse(KeyUse.SIGNATURE).generate()));
    }

    @BeforeEach
    void setUp() {
        properties = new SessionProperties();
        jdbcTemplate = mock(JdbcTemplate.class);
        redisStore = mock(SessionRedisStore.class);
        when(redisStore.appsOf(SESSION_ID)).thenReturn(List.of(APP_ID));
        appRow = new HashMap<>();
        appRow.put("id", APP_ID);
        appRow.put("name", "测试应用");
        clientRows = new ArrayList<>();
        samlRows = new ArrayList<>();
        casRows = new ArrayList<>();
        // 回落反查那几条 SQL 一律返回空：本测试只关心「一个 app_id 会被解析成什么样的登出目标」
        when(jdbcTemplate.queryForList(anyString(), any(Object[].class))).thenAnswer(call -> {
            String sql = call.getArgument(0);
            if (sql.contains("FROM nxi_app WHERE")) {
                return List.of(appRow);
            }
            if (sql.contains("FROM nxi_saml_sp")) {
                return samlRows;
            }
            if (sql.contains("FROM nxi_cas_service")) {
                return casRows;
            }
            if (sql.contains("FROM oauth2_registered_client")) {
                return clientRows;
            }
            return List.of();
        });
    }

    // ==================== 逐协议 ====================

    @Test
    @DisplayName("OIDC：用注册客户端登记的 backchannel / frontchannel 登出端点")
    void oidcUsesItsRegisteredLogoutEndpoints() {
        appRow.put("protocol", "OIDC");
        appRow.put("client_id", "sample-oidc-app");
        appRow.put("home_url", HOME_URL);
        clientRows.add(Map.of("client_settings", JsonUtils.toJson(Map.of(
                "backchannel_logout_uri", "https://app.example.com/bc-logout",
                "frontchannel_logout_uri", "https://app.example.com/fc-logout"))));

        LogoutTarget target = onlyTarget();

        assertEquals("OIDC", target.getProtocol());
        assertEquals("sample-oidc-app", target.getClientId());
        assertEquals("https://app.example.com/bc-logout", target.getBackChannelUrl());
        assertEquals("https://app.example.com/fc-logout", target.getFrontChannelUrl(),
                "前端地址必须是登记的前端登出端点，不是 post_logout_redirect_uris");
    }

    @Test
    @DisplayName("OIDC：SAS 内部写法的键名与 nxi_app.jwt_config 里的显式登记也认")
    void oidcAlsoAcceptsTheSpringAuthorizationServerKeyNames() {
        appRow.put("protocol", "OAUTH2_PROXY");
        appRow.put("client_id", "oauth2-proxy");
        clientRows.add(Map.of("client_settings", JsonUtils.toJson(Map.of(
                "settings.client.backchannel-logout-uri", "https://proxy.example.com/bc-logout"))));
        appRow.put("jwt_config", JsonUtils.toJson(Map.of(
                "frontchannelLogoutUri", "https://proxy.example.com/fc-logout")));

        LogoutTarget target = onlyTarget();

        assertEquals("https://proxy.example.com/bc-logout", target.getBackChannelUrl());
        assertEquals("https://proxy.example.com/fc-logout", target.getFrontChannelUrl());
    }

    @Test
    @DisplayName("post_logout_redirect_uris 一次都不查，也不拿它当登出地址")
    void postLogoutRedirectUrisAreNeverConsulted() {
        appRow.put("protocol", "OIDC");
        appRow.put("client_id", "sample-oidc-app");
        clientRows.add(Map.of("client_settings", JsonUtils.toJson(Map.of(
                "settings.client.post-logout-redirect-uris", List.of(ISSUER + "/")))));

        assertTrue(service().resolveTargets(TENANT, SESSION_ID, PRINCIPAL).isEmpty(),
                "既没有登记登出端点、也没有 home_url，就该一个目标都不给，而不是拿别的列去猜");

        ArgumentCaptor<String> captor = ArgumentCaptor.forClass(String.class);
        verify(jdbcTemplate, atLeastOnce()).queryForList(captor.capture(), any(Object[].class));
        assertTrue(captor.getAllValues().stream().noneMatch(sql -> sql.contains("post_logout_redirect_uris")),
                "这一列是「登出后把浏览器送回哪儿」，不该再出现在任何一条 SQL 里: " + captor.getAllValues());
    }

    @Test
    @DisplayName("SAML2：前后端都用 SP 元数据里登记的 SingleLogoutService 地址")
    void samlUsesTheSpSingleLogoutServiceUrl() {
        appRow.put("protocol", "SAML");
        appRow.put("saml_sp_id", 55L);
        appRow.put("home_url", HOME_URL);
        samlRows.add(Map.of("name", "Confluence",
                "slo_url", "https://sp.example.com/saml/slo",
                "acs_url", "https://sp.example.com/saml/acs"));

        LogoutTarget target = onlyTarget();

        assertEquals("SAML2", target.getProtocol(), "库里的历史写法 SAML 要归一到枚举值");
        assertEquals("https://sp.example.com/saml/slo", target.getBackChannelUrl());
        assertEquals("https://sp.example.com/saml/slo", target.getFrontChannelUrl(),
                "SP 登记的登出端点本来就是浏览器端点，不该退回应用主页");
        assertNull(target.getClientId(), "SAML 应用没有 OAuth2 client_id");
    }

    @Test
    @DisplayName("CAS：用服务登记里的 logout_url")
    void casUsesTheRegisteredLogoutUrl() {
        appRow.put("protocol", "CAS");
        appRow.put("cas_service_id", 77L);
        appRow.put("home_url", HOME_URL);
        casRows.add(Map.of("name", "Jenkins", "logout_url", "https://cas-app.example.com/logout"));

        LogoutTarget target = onlyTarget();

        assertEquals("CAS", target.getProtocol());
        assertEquals("https://cas-app.example.com/logout", target.getBackChannelUrl());
        assertEquals("https://cas-app.example.com/logout", target.getFrontChannelUrl());
        assertNull(target.getClientId(), "CAS 应用没有 OAuth2 client_id");
    }

    @ParameterizedTest
    @EnumSource(AppProtocol.class)
    @DisplayName("八个协议逐个过：没有协议专属端点时前端回落到应用主页，后端宁缺毋滥")
    void everyProtocolFallsBackToTheAppHomepageWhenItHasNoEndpointOfItsOwn(AppProtocol protocol) {
        appRow.put("protocol", protocol.name());
        appRow.put("home_url", HOME_URL);
        if (protocol.requiresClientCredential()) {
            appRow.put("client_id", "client-of-" + protocol.name());
        }

        LogoutTarget target = onlyTarget();

        assertEquals(protocol.name(), target.getProtocol());
        assertEquals(HOME_URL + LOGOUT_MARKER, target.getFrontChannelUrl(),
                protocol + ": home_url 是应用自己的门户主页，协议中立，对任何协议都是合法兜底");
        assertNull(target.getBackChannelUrl(),
                protocol + ": 没登记登出端点就没有后端通道，不能拿主页去 POST 一张登出令牌");
        if (protocol.requiresClientCredential()) {
            assertEquals("client-of-" + protocol.name(), target.getClientId());
        } else {
            assertNull(target.getClientId(), protocol + ": 这个协议不签发 client_id，就不该有一个");
        }
    }

    @Test
    @DisplayName("非 OIDC 协议也能在应用配置里显式登记登出端点，且优先于主页兜底")
    void jwtConfigCanCarryExplicitLogoutEndpoints() {
        appRow.put("protocol", "JWT");
        appRow.put("home_url", HOME_URL);
        appRow.put("jwt_config", JsonUtils.toJson(Map.of(
                "backchannelLogoutUri", "https://app.example.com/jwt/bc-logout",
                "frontchannelLogoutUri", "https://app.example.com/jwt/fc-logout")));

        LogoutTarget target = onlyTarget();

        assertEquals("https://app.example.com/jwt/bc-logout", target.getBackChannelUrl());
        assertEquals("https://app.example.com/jwt/fc-logout", target.getFrontChannelUrl());
    }

    @Test
    @DisplayName("主页本身带查询串时用 & 拼接标记参数")
    void aHomepageWithAnExistingQueryGetsAnAmpersand() {
        appRow.put("protocol", "PROXY");
        appRow.put("home_url", "https://app.example.com/portal?lang=zh");

        assertEquals("https://app.example.com/portal?lang=zh&nexusiam_logout=1",
                onlyTarget().getFrontChannelUrl());
    }

    @Test
    @DisplayName("库里的协议是脏值时按通用规则处理，并原样保留该值")
    void anUnrecognisedProtocolFallsBackToTheGenericRule() {
        appRow.put("protocol", "LDAP");
        appRow.put("home_url", HOME_URL);

        LogoutTarget target = onlyTarget();

        assertEquals("LDAP", target.getProtocol(), "识别不了就保留原值，别硬套一个协议名上去");
        assertNull(target.getClientId());
        assertEquals(HOME_URL + LOGOUT_MARKER, target.getFrontChannelUrl());
        assertNull(target.getBackChannelUrl());
    }

    @Test
    @DisplayName("既没有协议专属端点也没有主页时，不返回任何目标")
    void anAppWithNothingProtocolAppropriateIsDropped() {
        appRow.put("protocol", "API");
        appRow.put("client_id", "api-client");

        assertTrue(service().resolveTargets(TENANT, SESSION_ID, PRINCIPAL).isEmpty(),
                "没有可去的地方就不该编一个出来");
    }

    @Test
    @DisplayName("元数据查询都手写租户条件（本项目没有租户拦截器）")
    void everyMetadataQueryCarriesTheTenantCondition() {
        appRow.put("protocol", "SAML2");
        appRow.put("saml_sp_id", 55L);
        samlRows.add(Map.of("slo_url", "https://sp.example.com/saml/slo"));
        service().resolveTargets(TENANT, SESSION_ID, PRINCIPAL);

        appRow.put("protocol", "CAS");
        appRow.put("cas_service_id", 77L);
        casRows.add(Map.of("logout_url", "https://cas-app.example.com/logout"));
        service().resolveTargets(TENANT, SESSION_ID, PRINCIPAL);

        List<String> sqls = capturedSql();
        assertTenantScoped(sqls, "FROM nxi_app WHERE");
        assertTenantScoped(sqls, "FROM nxi_saml_sp");
        assertTenantScoped(sqls, "FROM nxi_cas_service");
    }

    // ==================== FRONT_CHANNEL 模式 ====================

    @Test
    @DisplayName("FRONT_CHANNEL：只有持有 OAuth2 client_id 的应用才带上属于它自己的那张登出令牌")
    void frontChannelUrlsCarryALogoutTokenOnlyForOAuth2Clients() throws Exception {
        properties.setSloMode(SingleLogoutService.MODE_FRONT_CHANNEL);

        SloResult result = service().logout(TENANT, SESSION_ID, "10086", 10086L, List.of(
                LogoutTarget.builder().appId(1L).appName("OIDC 应用").protocol("OIDC").clientId("client-a")
                        .frontChannelUrl("https://app.example.com/fc-logout").build(),
                LogoutTarget.builder().appId(2L).appName("Confluence").protocol("SAML2")
                        .frontChannelUrl("https://sp.example.com/saml/slo").build()));

        assertEquals(2, result.getNotifiedApps());
        assertTrue(result.getFailures().isEmpty());
        assertTrue(result.getSkipped().isEmpty());

        String oidcUrl = result.getFrontChannelUrls().get(0);
        assertTrue(oidcUrl.startsWith("https://app.example.com/fc-logout?" + TOKEN_PARAM), oidcUrl);
        SignedJWT jwt = SignedJWT.parse(oidcUrl.substring(oidcUrl.indexOf(TOKEN_PARAM) + TOKEN_PARAM.length()));
        assertEquals(List.of("client-a"), jwt.getJWTClaimsSet().getAudience(),
                "挂上去的必须是发给这个应用自己的那张令牌");

        assertEquals("https://sp.example.com/saml/slo", result.getFrontChannelUrls().get(1),
                "SAML 的登出地址不能挂一个 OIDC 登出令牌，那是两种协议的报文");
    }

    @Test
    @DisplayName("FRONT_CHANNEL：没有前端地址的应用被跳过并留痕，不编一个地址出来")
    void frontChannelModeSkipsAppsWithoutAFrontChannelUrl() {
        properties.setSloMode(SingleLogoutService.MODE_FRONT_CHANNEL);

        SloResult result = service().logout(TENANT, SESSION_ID, "10086", 10086L, List.of(
                LogoutTarget.builder().appId(1L).appName("API 应用").protocol("API").clientId("api-client")
                        .backChannelUrl("https://api.example.com/bc-logout").build(),
                LogoutTarget.builder().appId(2L).appName("OIDC 应用").protocol("OIDC").clientId("client-a")
                        .frontChannelUrl("https://app.example.com/fc-logout").build()));

        assertEquals(1, result.getNotifiedApps());
        assertEquals(1, result.getFrontChannelUrls().size());
        assertEquals(1, result.getSkipped().size());
        assertTrue(result.getSkipped().get(0).contains("API 应用"), result.getSkipped().toString());
        assertTrue(result.getFailures().isEmpty(), "没有前端地址不是失败，是有意跳过");
    }

    // ==================== 夹具 ====================

    /**
     * 每个用例懒建一个实例并复用：{@code SingleLogoutService} 的字段初始化会创建一个 JDK
     * {@code HttpClient}（自带一条 selector 线程），单次 {@code onlyTarget()} 中重复创建没有必要。
     */
    private SingleLogoutService service() {
        if (service == null) {
            service = new SingleLogoutService(properties, redisStore, jwkSource, jdbcTemplate,
                    // 使用真实解析器而非 mock：mock 的 resolve 默认返回 null，会把令牌里的 sub 静默变成 null。
                    // 本类的 target 都没配 subSource，走默认 ID 档，解析器原样返回 fallback。
                    new OidcSubjectResolver(mock(ObjectProvider.class)),
                    // 一条策略都不命中 → CONFIG 档，取值全部来自本用例的 properties
                    new SessionPolicyService(mock(SessionPolicyMapper.class), properties,
                            mock(IdentityEventPublisher.class), Optional.empty()));
            try {
                Field field = SingleLogoutService.class.getDeclaredField("baseUrl");
                field.setAccessible(true);
                field.set(service, ISSUER);
            } catch (ReflectiveOperationException e) {
                throw new IllegalStateException("无法写入 @Value 字段 baseUrl", e);
            }
        }
        return service;
    }

    private LogoutTarget onlyTarget() {
        List<LogoutTarget> targets = service().resolveTargets(TENANT, SESSION_ID, PRINCIPAL);
        assertEquals(1, targets.size(), "本该恰好解析出一个登出目标，实际是: " + targets);
        return targets.get(0);
    }

    private List<String> capturedSql() {
        ArgumentCaptor<String> captor = ArgumentCaptor.forClass(String.class);
        verify(jdbcTemplate, atLeastOnce()).queryForList(captor.capture(), any(Object[].class));
        return captor.getAllValues().stream().map(sql -> sql.replaceAll("\\s+", " ")).toList();
    }

    private static void assertTenantScoped(List<String> sqls, String table) {
        String sql = sqls.stream()
                .filter(candidate -> candidate.contains(table))
                .findFirst()
                .orElseThrow(() -> new AssertionError("没有查到 " + table + " 的语句，实际发出的 SQL 是: " + sqls));
        assertTrue(sql.contains("tenant_id"), table + " 的查询必须带租户条件: " + sql);
    }
}
