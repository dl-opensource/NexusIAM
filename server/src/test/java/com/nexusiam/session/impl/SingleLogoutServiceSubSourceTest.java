package com.nexusiam.session.impl;

import com.nexusiam.auth.oidc.OidcSubjectResolver;
import com.nexusiam.common.event.IdentityEventPublisher;
import com.nexusiam.identity.principal.UserPrincipal;
import com.nexusiam.identity.spi.UserDirectoryPort;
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
import org.springframework.beans.factory.ObjectProvider;
import org.springframework.jdbc.core.JdbcTemplate;

import java.lang.reflect.Field;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.times;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.verifyNoInteractions;
import static org.mockito.Mockito.when;

/**
 * 固定「登出令牌的 {@code sub} 必须与该应用 id_token 里的 {@code sub} 同值」这一约束。
 *
 * <p>{@code sub} 按应用可配后，「一个 subject 字符串用于所有 target」不再成立：
 * 同一个用户可能同时登录一个 ID 档应用和一个 UUID 档应用，管理员执行强制下线时两张登出令牌的 sub
 * 必须各自与该应用签发的 id_token 对齐。不对齐的后果不是报错，而是<b>静默失效</b>：
 * POST 照常发出、照常收到 200、控制台照常记录一次「通知成功」，
 * 而 RP 按 sub 索引本地会话时无法命中，该用户的浏览器会话仍然存在。</p>
 *
 * <p>放在 {@code session.impl} 包内而不是与另三个 SLO 测试并列在 {@code session} 包：
 * {@link SingleLogoutService#subjectFor} 是包可见的，它是该约束的唯一决定点，
 * 必须可由同包测试直接覆盖，而不是只从 {@code logout} 的输出反推。</p>
 *
 * <p>解析器使用<b>真</b>实例而非 mock：本类断言的正是令牌里 sub 的值，
 * mock 的 {@code resolve} 默认返回 null，会使每条用例以与被测语义无关的原因失败。</p>
 */
class SingleLogoutServiceSubSourceTest {

    private static final String ISSUER = "https://iam.example.com";
    private static final long TENANT = 7L;
    private static final String SESSION_ID = "session-abc";
    /** ID 档的 sub，同时是机器会话（{@code userId == null}）的兜底取值。 */
    private static final String SUBJECT = "10086";
    private static final Long USER_ID = 10086L;
    private static final String UUID = "3f9a1c7b6d5e4f20817a6b5c4d3e2f10";
    private static final String EMAIL = "zhangsan@acme.test";
    private static final String FORM_PREFIX = "logout_token=";

    private static JWKSource<SecurityContext> jwkSource;

    private SessionProperties properties;
    private JdbcTemplate jdbcTemplate;
    private SessionRedisStore redisStore;
    private UserDirectoryPort directory;
    private ObjectProvider<UserDirectoryPort> directoryProvider;
    /** 每一次通知记一条 {url, formBody} */
    private List<String[]> sent;

    @BeforeAll
    static void platformSigningKey() throws Exception {
        jwkSource = new ImmutableJWKSet<>(new JWKSet(
                new RSAKeyGenerator(2048).keyID("kid-platform-rsa").keyUse(KeyUse.SIGNATURE).generate()));
    }

    @BeforeEach
    void setUp() {
        properties = new SessionProperties();
        properties.setSloEnabled(true);
        properties.setSloMode(SingleLogoutService.MODE_BACK_CHANNEL);
        jdbcTemplate = mock(JdbcTemplate.class);
        redisStore = mock(SessionRedisStore.class);
        directory = mock(UserDirectoryPort.class);
        directoryProvider = mock(ObjectProvider.class);
        sent = new ArrayList<>();
        // 刻意不在此处桩掉目录：有两条用例断言的正是「一次都未查询」，
        // 桩必须下移到需要它的用例中，那两条断言才不依赖 Mockito 的调用记账细节
        when(redisStore.appsOf(SESSION_ID)).thenReturn(List.of());
    }

    // ==================== 三档并排 ====================

    @Test
    @DisplayName("ID / UUID / EMAIL 三个 target 的登出令牌 sub 各不相同，且各自对上它那个应用的档")
    void threeTiersGetThreeDifferentSubjects() throws Exception {
        stubDirectory();
        SingleLogoutService service = newService();

        SloResult result = service.logout(TENANT, SESSION_ID, SUBJECT, USER_ID, List.of(
                backChannel(1L, "应用A", "client-a", null),
                backChannel(2L, "应用B", "client-b", OidcSubjectResolver.SOURCE_UUID),
                // 小写带空格：buildTarget 已经归一化过一次，这里是第二道防线
                backChannel(3L, "应用C", "client-c", "  email ")));

        assertEquals(3, result.getNotifiedApps());
        assertTrue(result.getFailures().isEmpty(), "失败清单: " + result.getFailures());
        assertEquals(List.of("client-a", "client-b", "client-c"), sentAudiences(),
                "先确认三张令牌各自归属，后续 sub 断言才成立");
        assertEquals(List.of(SUBJECT, UUID, EMAIL), sentSubjects(),
                "三档必须各自产出对应档位的 sub。全部相同表示 subSource 未被读取，"
                        + "此时单点登出对非默认档应用静默失效：POST 正常发送并返回 200，但 RP 按 sub 无法定位会话");
        assertEquals(3, distinct(sentSubjects()).size(), "两个收件方收到相同 sub 将导致令牌可互相重放");
    }

    @Test
    @DisplayName("全是默认档时，身份目录一次都不查——这是绝大多数部署的样子，不能为它付一次库的代价")
    void everyTargetOnTheDefaultTierCostsNoDirectoryLookupAtAll() throws Exception {
        SingleLogoutService service = newService();

        SloResult result = service.logout(TENANT, SESSION_ID, SUBJECT, USER_ID, List.of(
                backChannel(1L, "应用A", "client-a", null),
                backChannel(2L, "应用B", "client-b", ""),
                backChannel(3L, "应用C", "client-c", OidcSubjectResolver.SOURCE_ID)));

        assertEquals(3, result.getNotifiedApps());
        assertEquals(List.of(SUBJECT, SUBJECT, SUBJECT), sentSubjects());
        verifyNoInteractions(directory, directoryProvider);
    }

    @Test
    @DisplayName("机器会话（userId 为 null）原样使用调用方给的 subject，不去查一个根本不存在的人")
    void aMachineSessionKeepsTheSubjectItWasGiven() throws Exception {
        SingleLogoutService service = newService();

        SloResult result = service.logout(TENANT, SESSION_ID, "agent:ci-deploy", null, List.of(
                backChannel(1L, "应用A", "client-a", OidcSubjectResolver.SOURCE_UUID),
                backChannel(2L, "应用B", "client-b", OidcSubjectResolver.SOURCE_EMAIL)));

        assertEquals(2, result.getNotifiedApps());
        assertEquals(List.of("agent:ci-deploy", "agent:ci-deploy"), sentSubjects(),
                "机器凭据没有 nxi_user 行，UUID / EMAIL 档对它无意义；用查不到的 userId 去补查只是一次无效查询");
        verifyNoInteractions(directory, directoryProvider);
    }

    @Test
    @DisplayName("同一档有多个 target 时只解析一次（memo 生效）")
    void theSameTierIsResolvedOnceNoMatterHowManyTargetsUseIt() throws Exception {
        stubDirectory();
        SingleLogoutService service = newService();

        SloResult result = service.logout(TENANT, SESSION_ID, SUBJECT, USER_ID, List.of(
                backChannel(1L, "应用A", "client-a", OidcSubjectResolver.SOURCE_UUID),
                backChannel(2L, "应用B", "client-b", OidcSubjectResolver.SOURCE_EMAIL),
                backChannel(3L, "应用C", "client-c", OidcSubjectResolver.SOURCE_UUID),
                backChannel(4L, "应用D", "client-d", OidcSubjectResolver.SOURCE_EMAIL)));

        assertEquals(4, result.getNotifiedApps());
        assertEquals(List.of(UUID, EMAIL, UUID, EMAIL), sentSubjects());
        // 两档各一次，不是四个 target 四次
        verify(directory, times(2)).findById(TENANT, USER_ID);
    }

    @Test
    @DisplayName("目录查不到用户时回落 ID 档的 sub，登出照常发送——sub 不准确优于不登出")
    void anUnloadablePrincipalFallsBackInsteadOfSkippingTheNotification() throws Exception {
        when(directoryProvider.getIfAvailable()).thenReturn(directory);
        when(directory.findById(TENANT, USER_ID)).thenReturn(Optional.empty());
        SingleLogoutService service = newService();

        SloResult result = service.logout(TENANT, SESSION_ID, SUBJECT, USER_ID, List.of(
                backChannel(1L, "应用A", "client-a", OidcSubjectResolver.SOURCE_UUID)));

        assertEquals(1, result.getNotifiedApps(), "取不到主体不是失败的理由：会话已经终止是既成事实");
        assertTrue(result.getFailures().isEmpty());
        assertEquals(List.of(SUBJECT), sentSubjects());
    }

    // ==================== 前端通道走同一条解析 ====================

    @Test
    @DisplayName("前端通道地址上挂的那张登出令牌，sub 与后端通道同一套解析")
    void frontChannelTokensCarryTheSameSubjectAsBackChannelWould() throws Exception {
        stubDirectory();
        properties.setSloMode(SingleLogoutService.MODE_FRONT_CHANNEL);
        SingleLogoutService service = newService();

        SloResult result = service.logout(TENANT, SESSION_ID, SUBJECT, USER_ID, List.of(
                frontChannel(1L, "应用A", "client-a", "https://a.example.com/logout", null),
                frontChannel(2L, "应用B", "client-b", "https://b.example.com/logout?x=1",
                        OidcSubjectResolver.SOURCE_UUID)));

        assertEquals(2, result.getNotifiedApps());
        assertEquals(List.of(SUBJECT, UUID), subjectsOf(result.getFrontChannelUrls()),
                "前端通道那条路径不得绕过 sub 解析：否则地址上挂的令牌仍是数字主键，"
                        + "而那个应用的 id_token 里已经是 uuid");
    }

    // ==================== subSource 的来源 ====================

    @Test
    @DisplayName("target 的 subSource 取自 nxi_app.jwt_config，并且在装配时就归一化")
    void theSubSourceIsReadFromJwtConfigAndNormalizedOnTheWayIn() {
        assertEquals(OidcSubjectResolver.SOURCE_UUID,
                resolvedTarget("{\"subSource\":\"uuid\",\"backchannelLogoutUri\":\"https://a.example.com/bc\"}")
                        .getSubSource(),
                "库里的值原样带进来，归一化交给 buildTarget：让 subjectFor 去猜大小写等于两处各写一份词表");
        assertEquals("EMAIL",
                resolvedTarget("{\"subSource\":\"  EMAIL  \",\"backchannelLogoutUri\":\"https://a.example.com/bc\"}")
                        .getSubSource());
        assertEquals(OidcSubjectResolver.SOURCE_ID,
                resolvedTarget("{\"backchannelLogoutUri\":\"https://a.example.com/bc\"}").getSubSource(),
                "没配就是默认档，绝不能是 null：subjectFor 要拿它当 memo 的键");
        assertEquals(OidcSubjectResolver.SOURCE_ID,
                resolvedTarget("{\"subSource\":\"USERNAME\",\"backchannelLogoutUri\":\"https://a.example.com/bc\"}")
                        .getSubSource(),
                "认不出来的值回落默认档，不能让一个错字把整场登出变成一次 NPE");
    }

    @Test
    @DisplayName("从库里解析出来的 target，subSource 一路带到令牌里")
    void aTargetResolvedFromTheDatabaseCarriesItsSubSourceAllTheWayIntoTheToken() throws Exception {
        stubDirectory();
        LogoutTarget target = resolvedTarget(
                "{\"subSource\":\"UUID\",\"backchannelLogoutUri\":\"https://a.example.com/bc\"}");
        SingleLogoutService service = newService();

        service.logout(TENANT, SESSION_ID, SUBJECT, USER_ID, List.of(target));

        assertEquals(List.of(UUID), sentSubjects(),
                "这一条把两半接起来：buildTarget 读配置 + subjectFor 解析。"
                        + "任何一半断了，上面那些手搓 target 的用例都还是绿的");
    }

    // ==================== 夹具 ====================

    private void stubDirectory() {
        when(directoryProvider.getIfAvailable()).thenReturn(directory);
        when(directory.findById(TENANT, USER_ID)).thenReturn(Optional.of(UserPrincipal.builder()
                .id(USER_ID)
                .uuid(UUID)
                .tenantId(TENANT)
                .tenantCode("acme")
                .username("zhangsan")
                .email(EMAIL)
                .build()));
    }

    /** HTTP 调用由子类替换；选密钥、解析 sub、签令牌、划分成功/失败/跳过均走生产代码。 */
    private SingleLogoutService newService() {
        SingleLogoutService service = new SingleLogoutService(properties, redisStore, jwkSource, jdbcTemplate,
                new OidcSubjectResolver(directoryProvider), configTierPolicy()) {
            @Override
            protected int sendLogoutToken(String url, String formBody, int timeoutMillis) {
                sent.add(new String[]{url, formBody});
                return 200;
            }
        };
        inject(service, "baseUrl", ISSUER + "/");
        return service;
    }

    /**
     * 不命中任何策略的解析器：mapper 返回 null，解析落到 CONFIG 档，取值全部来自本用例的
     * {@code properties}，与直接读取全局配置的行为一致。
     */
    private SessionPolicyService configTierPolicy() {
        return new SessionPolicyService(mock(SessionPolicyMapper.class), properties,
                mock(IdentityEventPublisher.class), Optional.empty());
    }

    /** 使 {@code resolveTargets} 只返回一个应用，以便将 jwt_config 与解析出的 target 一一对应。 */
    private LogoutTarget resolvedTarget(String jwtConfig) {
        when(redisStore.appsOf(SESSION_ID)).thenReturn(List.of(1L));
        when(jdbcTemplate.queryForList(anyString(), any(Object[].class))).thenAnswer(call -> {
            String sql = call.getArgument(0);
            if (!sql.contains("FROM nxi_app")) {
                return List.of();
            }
            Map<String, Object> row = new HashMap<>();
            row.put("id", 1L);
            row.put("name", "应用A");
            row.put("protocol", "OIDC");
            row.put("client_id", "client-a");
            row.put("jwt_config", jwtConfig);
            return List.of(row);
        });
        List<LogoutTarget> targets = newService().resolveTargets(TENANT, SESSION_ID, "zhangsan");
        assertEquals(1, targets.size(), "这个应用本该被解析成一个可通知的 target，实际拿到: " + targets);
        return targets.get(0);
    }

    private static LogoutTarget backChannel(long appId, String appName, String clientId, String subSource) {
        return LogoutTarget.builder()
                .appId(appId)
                .appName(appName)
                .protocol("OIDC")
                .clientId(clientId)
                .backChannelUrl("https://" + clientId + ".example.com/bc-logout")
                .subSource(subSource)
                .build();
    }

    private static LogoutTarget frontChannel(long appId, String appName, String clientId, String url,
                                             String subSource) {
        return LogoutTarget.builder()
                .appId(appId)
                .appName(appName)
                .protocol("OIDC")
                .clientId(clientId)
                .frontChannelUrl(url)
                .subSource(subSource)
                .build();
    }

    private List<String> sentAudiences() throws Exception {
        List<String> audiences = new ArrayList<>();
        for (String[] call : sent) {
            assertTrue(call[1].startsWith(FORM_PREFIX), "后端通道就是一个 urlencoded 的 logout_token 参数");
            audiences.add(SignedJWT.parse(call[1].substring(FORM_PREFIX.length()))
                    .getJWTClaimsSet().getAudience().get(0));
        }
        return audiences;
    }

    private List<String> sentSubjects() throws Exception {
        List<String> subjects = new ArrayList<>();
        for (String[] call : sent) {
            subjects.add(SignedJWT.parse(call[1].substring(FORM_PREFIX.length()))
                    .getJWTClaimsSet().getSubject());
        }
        return subjects;
    }

    /** 前端通道的令牌挂在地址的 {@code logout_token} 参数上，地址本身可能已带有其它查询参数。 */
    private static List<String> subjectsOf(List<String> urls) throws Exception {
        List<String> subjects = new ArrayList<>();
        for (String url : urls) {
            int at = url.indexOf(FORM_PREFIX);
            assertNotEquals(-1, at, "前端通道地址上没有登出令牌: " + url);
            subjects.add(SignedJWT.parse(url.substring(at + FORM_PREFIX.length()))
                    .getJWTClaimsSet().getSubject());
        }
        return subjects;
    }

    private static List<String> distinct(List<String> values) {
        return values.stream().distinct().toList();
    }

    /** {@code @Value} 注入的字段在单元测试里没有 Spring，只能通过反射写入。 */
    private static void inject(Object target, String name, Object value) {
        try {
            Field field = SingleLogoutService.class.getDeclaredField(name);
            field.setAccessible(true);
            field.set(target, value);
        } catch (ReflectiveOperationException e) {
            throw new IllegalStateException("注入 " + name + " 失败", e);
        }
    }
}
