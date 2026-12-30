package com.nexusiam.session;

import com.nexusiam.auth.oidc.OidcSubjectResolver;
import com.nexusiam.session.impl.SessionPolicyService;
import com.nexusiam.session.impl.SessionProperties;
import com.nexusiam.session.impl.SessionRedisStore;
import com.nexusiam.session.impl.SingleLogoutService;
import com.nimbusds.jose.jwk.JWKSet;
import com.nimbusds.jose.jwk.KeyUse;
import com.nimbusds.jose.jwk.gen.RSAKeyGenerator;
import com.nimbusds.jose.jwk.source.ImmutableJWKSet;
import com.nimbusds.jose.jwk.source.JWKSource;
import com.nimbusds.jose.proc.SecurityContext;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.mockito.ArgumentCaptor;
import org.springframework.beans.factory.ObjectProvider;
import org.springframework.jdbc.core.JdbcTemplate;

import java.util.List;
import java.util.Map;

import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.Mockito.atLeastOnce;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

/**
 * 单点登出「回落反查用户授权过哪些应用」的 SQL 形状（纯 Mockito，无 Spring 上下文/DB）。
 *
 * <p><b>回落 JOIN 必须经 {@code oauth2_registered_client} 两跳中转。</b>
 * {@code registered_client_id} 存的是 {@code oauth2_registered_client.id}，即
 * {@code OidcClientRegistrar} 用 {@code CodecUtils.uuid()} 生成的 SAS 内部主键，
 * 形如 {@code 5a19cea99cf1403eb0564c4c07bae62f}；而 {@code nxi_app.client_id} 是
 * {@code sample-oidc-app} 这样的字符串。直接写
 * {@code JOIN nxi_app ON nxi_app.client_id = oauth2_authorization.registered_client_id}
 * 时两者永不相等，JOIN 命中数恒为 0。</p>
 *
 * <p>该错误不会以异常形式暴露：整段包在 {@code catch (Exception e) { log.debug }} 里，
 * JOIN 不命中不抛异常，只返回空集合，因此 Redis 索引缺失时 SLO 通知不到任何应用，
 * 外部表现仅为部分应用未收到登出通知，没有线索指向这条 SQL。</p>
 *
 * <p>断言读的是 SQL 文本而不是结果集：本测试表达的是「这两张表必须经哪个列关联」，
 * 用预设返回值断言无法发现 SQL 中的关联错误。</p>
 */
class SingleLogoutServiceTest {

    private static final long TENANT = 7L;
    private static final String SESSION_ID = "session-1";
    private static final String PRINCIPAL = "zhangsan";

    private static JWKSource<SecurityContext> jwkSource;

    private JdbcTemplate jdbcTemplate;
    private SessionRedisStore redisStore;
    private SingleLogoutService service;

    @BeforeAll
    static void platformSigningKey() throws Exception {
        // 这五个用例只走 SQL 反查、不签令牌，但构造器要求一个真的 JWKSource；整类只生成一次
        jwkSource = new ImmutableJWKSet<>(new JWKSet(
                new RSAKeyGenerator(2048).keyID("kid-反查用例").keyUse(KeyUse.SIGNATURE).generate()));
    }

    @BeforeEach
    void setUp() {
        jdbcTemplate = mock(JdbcTemplate.class);
        redisStore = mock(SessionRedisStore.class);
        when(redisStore.appsOf(SESSION_ID)).thenReturn(List.of());
        when(jdbcTemplate.queryForList(anyString(), any(Object[].class))).thenReturn(List.of());
        service = new SingleLogoutService(mock(SessionProperties.class), redisStore, jwkSource, jdbcTemplate,
                // 使用真实解析器而非 mock：mock 的 resolve 默认返回 null，会把 sub 静默变成 null，
                // 而本类固定的是 SQL 形状，不应同时改变取值语义。subSource 缺省即 ID 档，原样返回 fallback。
                new OidcSubjectResolver(mock(ObjectProvider.class)),
                // 本类只固定 resolveTargets 的 SQL 形状，不走 logout，策略解析器用不到
                mock(SessionPolicyService.class));
    }

    @Test
    @DisplayName("反查必须经 oauth2_registered_client 两跳中转，不能拿 SAS 内部主键去比 client_id")
    void reverseLookupJoinsThroughTheRegisteredClientTable() {
        service.resolveTargets(TENANT, SESSION_ID, PRINCIPAL);

        String sql = sqlAgainst("oauth2_authorization");
        assertTrue(sql.contains("JOIN oauth2_registered_client"),
                "少了这一跳就永远匹配不上：registered_client_id 是 UUID，nxi_app.client_id 是字符串");
        assertTrue(sql.contains("rc.id = a.registered_client_id"),
                "关联列必须是注册客户端表的主键，不是它的 client_id 列");
        assertFalse(sql.contains("p.client_id = a.registered_client_id"),
                "这正是原来那条恒为空的写法，不能再出现");
    }

    @Test
    @DisplayName("台账优先：它按 (tenant_id, user_id) 有索引，而 principal_name 无索引且是可改的登录名")
    void ledgerIsConsultedBeforeTheUnindexedPrincipalNameScan() {
        // 台账那一步先从会话行取 user_id；取不到则按设计直接回落，不访问台账表。
        // 这里必须先把 SQL 赋给一个显式的 String 局部变量：getArgument 是泛型方法，
        // 而 String.valueOf 有 valueOf(char[]) 重载，直接套一层会让推断选中它，
        // 运行时抛出的 ClassCastException 被 queryOne 的 catch 捕获，桩即静默失效
        when(jdbcTemplate.queryForList(anyString(), any(Object[].class))).thenAnswer(call -> {
            String sql = call.getArgument(0);
            return sql.contains("nxi_session") ? List.of(Map.of("user_id", 42L)) : List.of();
        });

        service.resolveTargets(TENANT, SESSION_ID, PRINCIPAL);

        String sessionSql = sqlAgainst("nxi_session");
        assertTrue(sessionSql.contains("user_id"), "要先从会话行取出 user_id 才能查台账");
        String ledgerSql = sqlAgainst("nxi_oidc_token_record");
        assertTrue(ledgerSql.contains("tenant_id = ?"), "台账查询必须带租户条件，本项目没有租户拦截器");
        assertTrue(ledgerSql.contains("user_id = ?"),
                "按 user_id 而不是 principal_name：登录名可改可复用，用户改个名就静默失配");
        assertTrue(ledgerSql.contains("app_id IS NOT NULL"));
    }

    @Test
    @DisplayName("台账命中时不再回落去扫 oauth2_authorization")
    void ledgerHitShortCircuitsTheFallback() {
        when(jdbcTemplate.queryForList(anyString(), any(Object[].class))).thenAnswer(call -> {
            String sql = call.getArgument(0);
            if (sql.contains("nxi_session")) {
                return List.of(Map.of("user_id", 42L));
            }
            if (sql.contains("nxi_oidc_token_record")) {
                return List.of(Map.of("app_id", 900L));
            }
            return List.of();
        });

        List<SingleLogoutService.LogoutTarget> targets = service.resolveTargets(TENANT, SESSION_ID, PRINCIPAL);

        ArgumentCaptor<String> captor = ArgumentCaptor.forClass(String.class);
        verify(jdbcTemplate, atLeastOnce()).queryForList(captor.capture(), any(Object[].class));
        assertFalse(captor.getAllValues().stream().anyMatch(sql -> sql.contains("oauth2_authorization")),
                "台账已经给出答案，就不该再去扫那张 principal_name 无索引的表");
        // 900 这个应用在 nxi_app 里查不到（桩返回空），因此没有可用的登出端点
        assertTrue(targets.isEmpty());
    }

    @Test
    @DisplayName("principalName 为空时不发那条全表扫")
    void blankPrincipalSkipsTheFallbackScan() {
        service.resolveTargets(TENANT, SESSION_ID, "  ");

        ArgumentCaptor<String> captor = ArgumentCaptor.forClass(String.class);
        verify(jdbcTemplate, atLeastOnce()).queryForList(captor.capture(), any(Object[].class));
        assertFalse(captor.getAllValues().stream().anyMatch(sql -> sql.contains("oauth2_authorization")));
    }

    @Test
    @DisplayName("查询抛异常时静默降级为空清单，不让单点登出整体失败")
    void lookupFailureDegradesToAnEmptyList() {
        when(jdbcTemplate.queryForList(anyString(), any(Object[].class)))
                .thenThrow(new IllegalStateException("库炸了"));

        assertTrue(service.resolveTargets(TENANT, SESSION_ID, PRINCIPAL).isEmpty());
    }

    /** 取出第一条命中该表的 SQL，并归一空白，使断言不依赖排版。 */
    private String sqlAgainst(String table) {
        List<String> all = capturedSql();
        return all.stream()
                .filter(sql -> sql.contains(table))
                .findFirst()
                .orElseThrow(() -> new AssertionError("没有查到 " + table + " 的语句，实际发出的 SQL 是: " + all));
    }

    private List<String> capturedSql() {
        ArgumentCaptor<String> captor = ArgumentCaptor.forClass(String.class);
        verify(jdbcTemplate, atLeastOnce()).queryForList(captor.capture(), any(Object[].class));
        return captor.getAllValues().stream().map(sql -> sql.replaceAll("\\s+", " ")).toList();
    }
}
