package com.nexusiam.sync.connector;

import com.nexusiam.sync.SyncConstants;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.NullAndEmptySource;
import org.junit.jupiter.params.provider.ValueSource;

import javax.naming.AuthenticationException;
import javax.naming.CommunicationException;
import javax.naming.Context;
import javax.naming.NamingEnumeration;
import javax.naming.NamingException;
import javax.naming.PartialResultException;
import javax.naming.TimeLimitExceededException;
import javax.naming.directory.BasicAttributes;
import javax.naming.directory.SearchControls;
import javax.naming.directory.SearchResult;
import javax.naming.ldap.LdapContext;
import java.util.ArrayList;
import java.util.Hashtable;
import java.util.Iterator;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.when;

/**
 * 域口令 bind 校验的安全不变量（mock 的 {@link LdapContext} 模拟一台真目录，无 Spring / 无 DB / 不出网）。
 *
 * <p>这条路径与同步拉取的根本区别：同步读错用户只是数据脏，这里认错用户即<b>账号接管</b>。
 * 因此逐条固定四件事——空口令在连接之前就被拒（AD 对「DN 正确 + 空密码」的 simple bind 返回成功，
 * 即 unauthenticated bind）；DN 只来自搜索结果，绝不用用户名拼；过滤器值走 JNDI 参数化占位符，
 * 用户名里的 {@code *)(} 不进过滤器文本；命中不恰好一条即判失败，不取第一条。
 * 超时、连不上、bind 被拒、只拿到部分结果，一律是「认证失败」而不是放行或 500。</p>
 */
class LdapConnectorPasswordBindTest {

    private static final String BASE_DN = "dc=example,dc=com";
    /** 刻意与「uid=用户名 + baseDn」拼出来的形状不同：拼 DN 的实现会在这里当场露馅。 */
    private static final String SEARCHED_DN = "cn=Alice Liddell,ou=people," + BASE_DN;
    private static final String USERNAME = "alice";
    private static final String EMAIL = "alice@example.com";
    private static final String PASSWORD = "S3cret-pass";
    /** LDAP 注入载荷：拼字符串的实现会把它变成「匹配任意条目」的过滤器。 */
    private static final String INJECTION = "*)(uid=*))(|(uid=*";

    private StubLdapConnector connector;
    private LdapContext searchCtx;
    private int searchContextsOpened;
    private NamingException connectFailure;
    private NamingException searchFailure;
    private NamingException bindFailure;
    private boolean partialAfterFirst;
    /** 按搜索次序给出的命中结果；缺省为空，即「目录里查无此人」。 */
    private final List<List<SearchResult>> searchResults = new ArrayList<>();
    private final List<String> searchedFilters = new ArrayList<>();
    private final List<String> searchedBases = new ArrayList<>();
    private final List<Object[]> searchedArgs = new ArrayList<>();
    private final List<SearchControls> searchedControls = new ArrayList<>();
    private final List<String> boundDns = new ArrayList<>();
    private final List<String> boundPasswords = new ArrayList<>();

    @BeforeEach
    void setUp() throws NamingException {
        connector = new StubLdapConnector();
        searchCtx = mock(LdapContext.class);
        when(searchCtx.search(anyString(), anyString(), any(Object[].class), any(SearchControls.class)))
                .thenAnswer(invocation -> {
                    searchedBases.add(invocation.getArgument(0));
                    searchedFilters.add(invocation.getArgument(1));
                    searchedArgs.add(invocation.getArgument(2));
                    searchedControls.add(invocation.getArgument(3));
                    if (searchFailure != null) {
                        throw searchFailure;
                    }
                    int index = searchedFilters.size() - 1;
                    List<SearchResult> hits = index < searchResults.size() ? searchResults.get(index) : List.of();
                    return partialAfterFirst ? new PartialEntries(hits) : new Entries(hits);
                });
    }

    /** 两个连接入口都覆写掉：搜索连接与用户 bind 连接都不出网。 */
    private final class StubLdapConnector extends LdapConnector {

        @Override
        protected LdapContext openContext(SourceConfig cfg) {
            searchContextsOpened++;
            if (connectFailure != null) {
                throw ConnectorException.connectFailed("连不上目录", connectFailure);
            }
            return searchCtx;
        }

        @Override
        protected LdapContext openBindContext(SourceConfig cfg, String dn, String rawPassword) throws NamingException {
            boundDns.add(dn);
            boundPasswords.add(rawPassword);
            if (bindFailure != null) {
                throw bindFailure;
            }
            return mock(LdapContext.class);
        }
    }

    // ============================== 空口令 ==============================

    @ParameterizedTest
    @NullAndEmptySource
    @ValueSource(strings = {"   ", "\t\n"})
    @DisplayName("空 / 纯空白 / null 口令：连 LDAP 都不连，直接判失败")
    void blankPasswordNeverOpensAConnection(String password) {
        searchResults.add(List.of(entry(SEARCHED_DN)));

        assertFalse(connector.verifyPassword(config(), USERNAME, EMAIL, password));

        assertEquals(0, searchContextsOpened, "AD 对「DN 正确 + 空密码」的 simple bind 返回成功，挡在连接之前才有效");
        assertTrue(boundDns.isEmpty());
        assertTrue(searchedFilters.isEmpty());
    }

    // ============================== 过滤器参数化 ==============================

    @Test
    @DisplayName("用户名里的 *)( 只作为绑定参数出现，绝不进过滤器文本")
    void filterValueIsParameterizedNotConcatenated() {
        searchResults.add(List.of(entry(SEARCHED_DN)));

        assertTrue(connector.verifyPassword(config(), INJECTION, EMAIL, PASSWORD));

        String filter = searchedFilters.get(0);
        assertFalse(filter.contains(INJECTION), "拼字符串就是 LDAP 注入：这段载荷会把过滤器变成匹配任意条目");
        assertTrue(filter.contains("{0}"), "值必须留在占位符上，由 JNDI 自己转义");
        assertArrayEquals(new Object[]{INJECTION}, searchedArgs.get(0));
    }

    @Test
    @DisplayName("叠加源自己的 userFilter，并按源配置的属性口径搜索")
    void configuredFilterAndAttributesAreHonoured() {
        SourceConfig cfg = config();
        cfg.getConfig().put("userFilter", "(objectClass=inetOrgPerson)");
        cfg.getConfig().put("usernameAttributes", List.of("sAMAccountName"));
        searchResults.add(List.of(entry(SEARCHED_DN)));

        assertTrue(connector.verifyPassword(cfg, USERNAME, EMAIL, PASSWORD));

        String filter = searchedFilters.get(0);
        assertTrue(filter.startsWith("(&"), "userFilter 与匹配条件必须是 AND，少了它就等于在整个 baseDn 里认人");
        assertTrue(filter.contains("(objectClass=inetOrgPerson)"));
        assertTrue(filter.contains("(sAMAccountName={0})"));
        assertFalse(filter.contains("(uid={0})"), "源配了属性口径就不再套用默认那四个");
    }

    @Test
    @DisplayName("搜索只取 DN：countLimit=2 才能分辨「恰好一条」与「多条」，且沿用源的读超时")
    void searchControlsAreBoundedAndAttributeFree() {
        searchResults.add(List.of(entry(SEARCHED_DN)));

        connector.verifyPassword(config(), USERNAME, EMAIL, PASSWORD);

        SearchControls controls = searchedControls.get(0);
        assertEquals(2, controls.getCountLimit());
        assertEquals(8765, controls.getTimeLimit());
        assertEquals(SearchControls.SUBTREE_SCOPE, controls.getSearchScope());
        assertArrayEquals(new String[]{"1.1"}, controls.getReturningAttributes());
        assertEquals(List.of(BASE_DN), searchedBases, "搜索必须落在源自己的 baseDn 下");
    }

    // ============================== DN 来源与命中条数 ==============================

    @Test
    @DisplayName("bind 用的 DN 来自搜索结果，不是拿用户名拼出来的")
    void bindDnComesFromSearchResultNotFromUsername() {
        searchResults.add(List.of(entry(SEARCHED_DN)));

        assertTrue(connector.verifyPassword(config(), USERNAME, EMAIL, PASSWORD));

        assertEquals(List.of(SEARCHED_DN), boundDns);
        assertFalse(boundDns.contains("uid=" + USERNAME + "," + BASE_DN),
                "拼出来的 DN 可能指向另一个人，那就是账号接管");
        assertEquals(List.of(PASSWORD), boundPasswords);
    }

    @Test
    @DisplayName("命中多条：判失败且不 bind，不取第一条")
    void multipleHitsFailClosedWithoutBinding() {
        searchResults.add(List.of(entry(SEARCHED_DN), entry("cn=Bob,ou=people," + BASE_DN)));

        assertFalse(connector.verifyPassword(config(), USERNAME, EMAIL, PASSWORD));

        assertTrue(boundDns.isEmpty(), "重名目录里取第一条等于随机认人");
    }

    @Test
    @DisplayName("查无此人：判失败且不 bind")
    void noHitFailsClosedWithoutBinding() {
        assertFalse(connector.verifyPassword(config(), USERNAME, EMAIL, PASSWORD));

        assertTrue(boundDns.isEmpty());
    }

    @Test
    @DisplayName("用户名档命中多条即整体失败，不退到邮箱档换一个人认")
    void ambiguousUsernameDoesNotFallBackToEmail() {
        searchResults.add(List.of(entry(SEARCHED_DN), entry("cn=Bob,ou=people," + BASE_DN)));
        searchResults.add(List.of(entry("cn=Carol,ou=people," + BASE_DN)));

        assertFalse(connector.verifyPassword(config(), USERNAME, EMAIL, PASSWORD));

        assertEquals(1, searchedFilters.size(), "退到邮箱档就等于换一个人认");
        assertTrue(boundDns.isEmpty());
    }

    @Test
    @DisplayName("用户名档查不到才用邮箱档，且两档各自独立搜索")
    void emailIsUsedOnlyWhenUsernameMisses() {
        searchResults.add(List.of());
        searchResults.add(List.of(entry(SEARCHED_DN)));

        assertTrue(connector.verifyPassword(config(), USERNAME, EMAIL, PASSWORD));

        assertEquals(2, searchedFilters.size());
        assertTrue(searchedFilters.get(0).contains("(uid={0})"));
        assertTrue(searchedFilters.get(1).contains("(mail={0})"));
        assertArrayEquals(new Object[]{USERNAME}, searchedArgs.get(0));
        assertArrayEquals(new Object[]{EMAIL}, searchedArgs.get(1));
        assertEquals(List.of(SEARCHED_DN), boundDns);
    }

    @Test
    @DisplayName("用户名命中就不再搜邮箱：两档合成一个 OR 会让 A 的邮箱命中 B 的 uid")
    void usernameHitSkipsEmailSearch() {
        searchResults.add(List.of(entry(SEARCHED_DN)));

        assertTrue(connector.verifyPassword(config(), USERNAME, EMAIL, PASSWORD));

        assertEquals(1, searchedFilters.size());
    }

    // ============================== fail-closed ==============================

    @Test
    @DisplayName("搜索超时：判认证失败，不 bind、不抛出去")
    void searchTimeoutFailsClosed() {
        searchFailure = new TimeLimitExceededException("搜索超时");

        assertFalse(connector.verifyPassword(config(), USERNAME, EMAIL, PASSWORD));

        assertTrue(boundDns.isEmpty());
    }

    @Test
    @DisplayName("连不上 DC：判认证失败，不是 500 也不是放行")
    void connectFailureFailsClosed() {
        connectFailure = new CommunicationException("连接被拒");

        assertFalse(connector.verifyPassword(config(), USERNAME, EMAIL, PASSWORD));

        assertTrue(boundDns.isEmpty());
    }

    @Test
    @DisplayName("bind 被目录拒绝（口令错）：判认证失败")
    void bindRejectionFailsClosed() {
        searchResults.add(List.of(entry(SEARCHED_DN)));
        bindFailure = new AuthenticationException("[LDAP: error code 49 - Invalid Credentials]");

        assertFalse(connector.verifyPassword(config(), USERNAME, EMAIL, PASSWORD));

        assertEquals(List.of(SEARCHED_DN), boundDns, " DN 已经定位到了，失败发生在 bind 这一步");
    }

    @Test
    @DisplayName("只拿到部分结果（AD referral 没跟完）：判失败，同步能容忍的这里不能")
    void partialResultFailsClosed() {
        partialAfterFirst = true;
        searchResults.add(List.of(entry(SEARCHED_DN)));

        assertFalse(connector.verifyPassword(config(), USERNAME, EMAIL, PASSWORD));

        assertTrue(boundDns.isEmpty(), "「恰好一条」可能只是没读完的假象");
    }

    // ============================== 连接环境 ==============================

    @Test
    @DisplayName("用户 bind 沿用同步那套 URL 与超时口径，只把认证主体换成搜索出来的 DN")
    void bindEnvReusesSyncTimeoutsAndSearchedDn() {
        Hashtable<String, Object> env = connector.bindEnv(config(), SEARCHED_DN, PASSWORD);

        assertEquals("simple", env.get(Context.SECURITY_AUTHENTICATION));
        assertEquals(SEARCHED_DN, env.get(Context.SECURITY_PRINCIPAL));
        assertEquals(PASSWORD, env.get(Context.SECURITY_CREDENTIALS));
        assertEquals("ldap://127.0.0.1:389", env.get(Context.PROVIDER_URL));
        assertEquals("4321", env.get("com.sun.jndi.ldap.connect.timeout"));
        assertEquals("8765", env.get("com.sun.jndi.ldap.read.timeout"));
        assertFalse(env.containsValue("svc-secret"), "服务账号的 bindPassword 不该出现在用户 bind 上");
    }

    @Test
    @DisplayName("用户 bind 不跟 referral：跟下去等于把刚输入的域口令重放到另一台主机")
    void userBindNeverFollowsReferrals() {
        assertEquals("ignore", connector.bindEnv(config(), SEARCHED_DN, PASSWORD).get(Context.REFERRAL));
        // 同步那条路不受影响，仍然沿用源里配置的 referral 口径
        assertEquals("follow", connector.buildEnv(config()).get(Context.REFERRAL));
    }

    // ============================== 桩目录 ==============================

    private static SearchResult entry(String dn) {
        BasicAttributes attributes = new BasicAttributes();
        attributes.put("uid", USERNAME);
        SearchResult result = new SearchResult(dn, null, attributes);
        result.setNameInNamespace(dn);
        return result;
    }

    private static SourceConfig config() {
        Map<String, Object> raw = new LinkedHashMap<>();
        raw.put("url", "ldap://127.0.0.1:389");
        raw.put("baseDn", BASE_DN);
        raw.put("bindDn", "cn=svc-iam,ou=services," + BASE_DN);
        raw.put("bindPassword", "svc-secret");
        raw.put("connectTimeoutMs", 4321);
        raw.put("readTimeoutMs", 8765);
        return SourceConfig.builder()
                .sourceId(21L)
                .tenantId(1L)
                .type(SyncConstants.TYPE_LDAP)
                .config(raw)
                .build();
    }

    /** 用真的枚举而不是 mock：hasMore/next/close 的语义要如实走一遍。 */
    private static class Entries implements NamingEnumeration<SearchResult> {

        private final Iterator<SearchResult> iterator;

        Entries(List<SearchResult> entries) {
            this.iterator = entries.iterator();
        }

        @Override
        public boolean hasMore() throws NamingException {
            return iterator.hasNext();
        }

        @Override
        public SearchResult next() throws NamingException {
            return iterator.next();
        }

        @Override
        public void close() {
            // 桩结果集无需释放资源
        }

        @Override
        public boolean hasMoreElements() {
            return iterator.hasNext();
        }

        @Override
        public SearchResult nextElement() {
            return iterator.next();
        }
    }

    /** 交出第一条之后抛 PartialResultException：AD 跟随 referral 时的真实形状。 */
    private static final class PartialEntries extends Entries {

        private boolean first = true;

        PartialEntries(List<SearchResult> entries) {
            super(entries);
        }

        @Override
        public boolean hasMore() throws NamingException {
            if (first) {
                first = false;
                return super.hasMore();
            }
            throw new PartialResultException("referral 未跟随完");
        }
    }
}