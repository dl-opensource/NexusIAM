package com.nexusiam.sync.connector;

import com.nexusiam.common.util.JsonUtils;
import com.nexusiam.sync.SyncConstants;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.mockito.ArgumentCaptor;

import javax.naming.NamingEnumeration;
import javax.naming.NamingException;
import javax.naming.OperationNotSupportedException;
import javax.naming.directory.Attributes;
import javax.naming.directory.BasicAttributes;
import javax.naming.directory.SearchControls;
import javax.naming.directory.SearchResult;
import javax.naming.ldap.Control;
import javax.naming.ldap.LdapContext;
import javax.naming.ldap.PagedResultsResponseControl;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Iterator;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.doAnswer;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.times;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

/**
 * LDAP 逐页拉取的不变量：分页 cookie 绑在连接上，所以上下文必须存活过页边界（mock 的
 * {@link LdapContext} 模拟一台真目录服务器，无 Spring / 无 DB / 不出网）。
 *
 * <p>RFC 2696 的 cookie 是服务端状态句柄，OpenLDAP 与 AD 都把它绑在建立它的那条连接上。
 * 因此 LDAP 不能像 HTTP 连接器那样「每页重连 + 带上游标」：一旦上下文在页边界被关掉再重建，
 * 服务端要么判非法 cookie 直接报错，要么<b>从第一页重来</b>——后者是静默的，
 * 任务会一直翻不完（引擎翻到 5000 轮上限才停），或者反复落地同一批用户而后续用户永远读不到，
 * 而引擎随后拿这份不完整的枚举做删除判定，会把还在目录里的用户停用掉。
 * 这里的桩目录按「请求控件里的 cookie = 已读偏移」来切页，<b>新连接一律从偏移 0 开始</b>，
 * 正是真实服务端的语义：连接被重建就会读到重复条目，断言并集无重无漏即可当场发现。</p>
 *
 * <p>同时固定另外四件事：</p>
 * <ul>
 *   <li><b>组织阶段读完必须再报一轮 hasMore</b> —— 组织与用户是两次独立枚举，
 *       组织读完那一轮若报「读完」，用户不会被拉取，删除判定却已经按全量生效；</li>
 *   <li><b>服务端拒绝分页控件时回退简单搜索</b> —— 请求控件是上下文级的，
 *       不清掉就回退，同一个被拒绝的控件会被再发一次，而这一次无人处理，整轮同步直接失败；</li>
 *   <li><b>会话按身份源隔离且有上限</b> —— 连接器是单例 bean，两个身份源共用一条上下文
 *       就会把 A 租户的用户读进 B 租户；被取消的任务不会通知连接器，没有上限与清扫即构成连接泄漏；</li>
 *   <li><b>水位只前进不后退</b>，以及游标经 JSON 往返后阶段标记仍然成立
 *       （{@code orgsDone} 丢失就会把组织阶段重跑一遍，用户永远读不到）。</li>
 * </ul>
 */
class LdapConnectorPagingTest {

    private static final String BASE_DN = "dc=example,dc=com";
    private static final String ORG_FILTER = "(objectClass=organizationalUnit)";
    private static final String USER_FILTER = "(objectClass=person)";
    private static final String OLD = "20260101000000Z";
    private static final String MID = "20260201000000Z";
    private static final String NEW = "20260301000000Z";
    private static final long SOURCE = 21L;

    private StubLdapConnector connector;

    /** 按创建顺序记下的上下文：一次分页枚举只该开一条连接。 */
    private final List<LdapContext> opened = new ArrayList<>();
    /** 被连接器关掉的上下文：会话回收与阶段收尾都走 close()。 */
    private final List<LdapContext> closed = new ArrayList<>();
    /** 每条上下文最近一次收到的请求控件（cookie 与页大小都从这里解）。 */
    private final Map<LdapContext, Control[]> lastRequest = new LinkedHashMap<>();
    /** 每条上下文按顺序收到的请求 cookie，空串表示第一页。 */
    private final Map<LdapContext, List<String>> requestCookies = new LinkedHashMap<>();
    private final Map<LdapContext, Control[]> lastResponse = new LinkedHashMap<>();
    private final Map<Long, List<SearchResult>> orgsBySource = new LinkedHashMap<>();
    private final Map<Long, List<SearchResult>> usersBySource = new LinkedHashMap<>();
    private List<SearchResult> defaultOrgs = List.of();
    private List<SearchResult> defaultUsers = List.of();
    /** 服务端拒绝分页控件：用来验回退路径。 */
    private boolean rejectPagedControl;

    @BeforeEach
    void setUp() {
        connector = new StubLdapConnector();
    }

    /** {@code openContext} 是唯一的连接入口，覆写它即可把整条分页路径跑在桩目录上。 */
    private final class StubLdapConnector extends LdapConnector {

        @Override
        protected LdapContext openContext(SourceConfig cfg) {
            return newContext(cfg.getSourceId());
        }
    }

    // ============================== 连接活过页边界 ==============================

    @Test
    @DisplayName("组织两页 + 用户两页共四轮：每条连接活过页边界，cookie 逐页续翻，并集无重无漏")
    void pagedContextSurvivesPageBoundariesAndPhases() throws NamingException {
        defaultOrgs = List.of(orgEntry("dev"), orgEntry("ops"), orgEntry("sales"));
        defaultUsers = List.of(userEntry("u1", MID), userEntry("u2", NEW), userEntry("u3", OLD));
        SourceConfig cfg = config(SOURCE, 2);

        PullResult orgs1 = connector.pullFull(cfg, null);
        assertEquals(List.of("ou=dev," + BASE_DN, "ou=ops," + BASE_DN), orgIds(orgs1));
        assertTrue(orgs1.safeUsers().isEmpty(), "组织阶段还没读完，用户不该提前出现");
        assertTrue(orgs1.isHasMore());
        assertEquals(1, opened.size(), "一页一条连接就等于 cookie 失效，服务端会从第一页重来");
        verify(opened.get(0), never()).close();
        assertNull(orgs1.getCursor().getCookie(), "cookie 绑在连接上，不该被写进可持久化的游标");

        PullResult orgs2 = connector.pullFull(cfg, persisted(orgs1.getCursor()));
        assertEquals(List.of("ou=sales," + BASE_DN), orgIds(orgs2));
        assertTrue(orgs2.isHasMore(), "组织读完了但用户还没开始：这一轮报「读完」会使用户完全不被拉取");
        verify(opened.get(0), times(1)).close();
        assertEquals(List.of("", "2"), requestCookies.get(opened.get(0)),
                "第二页必须带上第一页响应里的 cookie，而且是在同一条连接上");

        PullResult users1 = connector.pullFull(cfg, persisted(orgs2.getCursor()));
        assertEquals(List.of("uuid-u1", "uuid-u2"), userIds(users1));
        assertTrue(users1.safeOrgs().isEmpty());
        assertTrue(users1.isHasMore());
        assertEquals(2, opened.size(), "阶段推进才换连接：组织与用户是两次独立枚举");
        assertEquals(NEW, users1.getWatermark());

        PullResult users2 = connector.pullFull(cfg, persisted(users1.getCursor()));
        assertEquals(List.of("uuid-u3"), userIds(users2));
        assertFalse(users2.isHasMore(), "用户枚举真正结束的那一轮才报「读完」");
        assertEquals(NEW, users2.getWatermark(), "本页时间戳更旧，水位不许倒退");
        assertEquals(2, opened.size(), "用户阶段的两页共用同一条连接");
        verify(opened.get(1), times(1)).close();
        assertEquals(List.of("", "2"), requestCookies.get(opened.get(1)));

        assertEquals(List.of(0, 1, 2), sortNos(orgs1, orgs2), "组织排序号跨页连续，否则组织树顺序每页都从头开始");
    }

    // ============================== 服务端不支持分页控件 ==============================

    @Test
    @DisplayName("分页控件被拒：先清空请求控件再回退简单搜索，一次交出本阶段全部条目")
    void rejectedPagedControlFallsBackToASimpleSearch() throws NamingException {
        rejectPagedControl = true;
        defaultOrgs = List.of(orgEntry("dev"), orgEntry("ops"), orgEntry("sales"));
        defaultUsers = List.of(userEntry("u1", MID), userEntry("u2", NEW), userEntry("u3", OLD));
        SourceConfig cfg = config(SOURCE, 2);
        cfg.getConfig().put("maxRecords", 1000);

        PullResult orgs = connector.pullFull(cfg, null);
        assertEquals(3, orgs.safeOrgs().size(), "回退那一页就是本阶段的全部");
        assertTrue(orgs.isHasMore(), "组织读完还要转入用户阶段");

        PullResult users = connector.pullFull(cfg, persisted(orgs.getCursor()));
        assertEquals(List.of("uuid-u1", "uuid-u2", "uuid-u3"), userIds(users));
        assertFalse(users.isHasMore());
        assertEquals(NEW, users.getWatermark());
        assertEquals(2, opened.size());

        LdapContext orgCtx = opened.get(0);
        ArgumentCaptor<Control[]> controls = ArgumentCaptor.forClass(Control[].class);
        verify(orgCtx, times(2)).setRequestControls(controls.capture());
        assertEquals(1, controls.getAllValues().get(0).length);
        assertEquals(LdapPagedControl.OID_LDAPV3, controls.getAllValues().get(0)[0].getID());
        assertEquals(0, controls.getAllValues().get(1).length,
                "被拒绝的控件是上下文级的：不清掉，回退的简单搜索会带着它再被拒一次，而这一次没人接");
        ArgumentCaptor<SearchControls> searches = ArgumentCaptor.forClass(SearchControls.class);
        verify(orgCtx, times(1)).search(eq(BASE_DN), eq(ORG_FILTER), searches.capture());
        assertEquals(1000, searches.getValue().getCountLimit(), "回退搜索用 maxRecords 限制规模");
    }

    // ============================== 会话按身份源隔离 ==============================

    @Test
    @DisplayName("两个身份源交错翻页：各用各的连接与目录，A 租户的人不会读进 B 租户")
    void sessionsAreIsolatedPerSource() {
        orgsBySource.put(SOURCE, List.of(orgEntry("dev"), orgEntry("ops"), orgEntry("sales")));
        usersBySource.put(SOURCE, List.of(userEntry("u1", MID), userEntry("u2", NEW), userEntry("u3", OLD)));
        orgsBySource.put(22L, List.of(orgEntry("fin"), orgEntry("hr")));
        usersBySource.put(22L, List.of(userEntry("b1", NEW), userEntry("b2", MID)));
        SourceConfig mine = config(SOURCE, 2);
        SourceConfig other = config(22L, 2);

        PullResult a1 = connector.pullFull(mine, null);
        PullResult b1 = connector.pullFull(other, null);
        PullResult a2 = connector.pullFull(mine, persisted(a1.getCursor()));
        PullResult b2 = connector.pullFull(other, persisted(b1.getCursor()));
        PullResult a3 = connector.pullFull(mine, persisted(a2.getCursor()));
        PullResult a4 = connector.pullFull(mine, persisted(a3.getCursor()));

        assertEquals(List.of("ou=fin," + BASE_DN, "ou=hr," + BASE_DN), orgIds(b1));
        assertEquals(List.of("uuid-b1", "uuid-b2"), userIds(b2));
        assertFalse(b2.isHasMore());
        assertEquals(List.of("ou=dev," + BASE_DN, "ou=ops," + BASE_DN, "ou=sales," + BASE_DN),
                concat(orgIds(a1), orgIds(a2)));
        assertEquals(List.of("uuid-u1", "uuid-u2", "uuid-u3"), concat(userIds(a3), userIds(a4)));
        assertFalse(a4.isHasMore());
        assertEquals(4, opened.size(), "两个身份源 × 两个阶段 = 四条连接，互不共用");
    }

    // ============================== 被遗弃会话的上限 ==============================

    @Test
    @DisplayName("33 个身份源各开一页：最旧的那条连接被回收，被回收的身份源续翻时从第一页重来")
    void abandonedSessionsAreCappedAndRestartFromTheFirstPage() throws NamingException {
        defaultOrgs = List.of(orgEntry("dev"), orgEntry("ops"), orgEntry("sales"));
        defaultUsers = List.of(userEntry("u1", MID), userEntry("u2", NEW), userEntry("u3", OLD));
        List<PullCursor> cursors = new ArrayList<>();
        for (int i = 0; i < 33; i++) {
            // 每个身份源都只翻第一页就「被取消」：引擎不会通知连接器，会话留在注册表里
            cursors.add(connector.pullFull(config(1000L + i, 2), null).getCursor());
        }
        assertEquals(33, opened.size());
        List<Integer> closed = new ArrayList<>();
        for (int i = 0; i < 32; i++) {
            if (wasClosed(opened.get(i))) {
                closed.add(i);
            }
        }
        assertEquals(1, closed.size(), "存活会话上限是 32：没有上限，被取消的任务会把连接一直挂到进程退出");

        int evicted = closed.get(0);
        PullResult resumed = connector.pullFull(config(1000L + evicted, 2), persisted(cursors.get(evicted)));
        assertEquals(List.of("ou=dev," + BASE_DN, "ou=ops," + BASE_DN), orgIds(resumed),
                "连接随会话一起失效，续翻只能从第一页重来；落地是幂等 upsert，代价只是 readCount 偏大");
        assertTrue(resumed.isHasMore());
        assertEquals(34, opened.size());
    }

    // ============================== 桩目录 ==============================

    /**
     * 一条上下文就是一台桩目录服务器：按请求控件里的 cookie（已读偏移）与页大小切下一页，
     * 并把下一页的偏移放进响应控件。<b>偏移存在上下文自己身上</b>，新连接从 0 开始——
     * 这正是 RFC 2696 在 OpenLDAP / AD 上的语义。
     */
    private LdapContext newContext(Long sourceId) {
        LdapContext ctx = mock(LdapContext.class);
        opened.add(ctx);
        lastRequest.put(ctx, new Control[0]);
        requestCookies.put(ctx, new ArrayList<>());
        try {
            doAnswer(invocation -> {
                closed.add(ctx);
                return null;
            }).when(ctx).close();
            doAnswer(invocation -> {
                Control[] controls = invocation.getArgument(0);
                if (rejectPagedControl && controls.length > 0) {
                    throw new OperationNotSupportedException("服务端不支持分页控件");
                }
                lastRequest.put(ctx, controls);
                requestCookies.get(ctx).add(new String(cookieOf(controls), StandardCharsets.UTF_8));
                return null;
            }).when(ctx).setRequestControls(any(Control[].class));
            when(ctx.search(anyString(), anyString(), any(SearchControls.class))).thenAnswer(invocation -> {
                String filter = invocation.getArgument(1);
                SearchControls controls = invocation.getArgument(2);
                List<SearchResult> all = ORG_FILTER.equals(filter) ? orgs(sourceId) : users(sourceId);
                Control[] request = lastRequest.get(ctx);
                int offset = offsetOf(cookieOf(request));
                // 简单搜索用 countLimit 表达规模，分页搜索用请求控件里的页大小
                int size = controls.getCountLimit() > 0 ? (int) controls.getCountLimit() : pageSizeOf(request);
                int end = Math.min(offset + size, all.size());
                byte[] next = end >= all.size()
                        ? new byte[0]
                        : String.valueOf(end).getBytes(StandardCharsets.UTF_8);
                lastResponse.put(ctx, new Control[]{pagedResponse(next)});
                return new Entries(new ArrayList<>(all.subList(offset, end)));
            });
            when(ctx.getResponseControls()).thenAnswer(invocation -> lastResponse.get(ctx));
        } catch (NamingException e) {
            throw new IllegalStateException(e);
        }
        return ctx;
    }

    private List<SearchResult> orgs(Long sourceId) {
        return orgsBySource.getOrDefault(sourceId, defaultOrgs);
    }

    private List<SearchResult> users(Long sourceId) {
        return usersBySource.getOrDefault(sourceId, defaultUsers);
    }

    private boolean wasClosed(LdapContext ctx) {
        return closed.contains(ctx);
    }

    /** 响应控件：{@code SEQUENCE { INTEGER resultSize, OCTET STRING cookie }}，空 cookie 表示最后一页。 */
    private static Control pagedResponse(byte[] cookie) {
        byte[] integer = {0x02, 0x01, 0x00};
        byte[] octet = new byte[2 + cookie.length];
        octet[0] = 0x04;
        octet[1] = (byte) cookie.length;
        System.arraycopy(cookie, 0, octet, 2, cookie.length);
        byte[] inner = concat(integer, octet);
        byte[] value = new byte[2 + inner.length];
        value[0] = 0x30;
        value[1] = (byte) inner.length;
        System.arraycopy(inner, 0, value, 2, inner.length);
        try {
            // PagedResultsResponseControl 是 final 类，mock 不了，但构造器是公开的：造一个真的
            return new PagedResultsResponseControl(PagedResultsResponseControl.OID, false, value);
        } catch (IOException e) {
            throw new IllegalStateException("构造分页响应控件失败", e);
        }
    }

    private static byte[] concat(byte[] first, byte[] second) {
        byte[] joined = new byte[first.length + second.length];
        System.arraycopy(first, 0, joined, 0, first.length);
        System.arraycopy(second, 0, joined, first.length, second.length);
        return joined;
    }

    // 请求控件的 BER 由测试自己解，不复用 LdapPagedControl：编解码器写错时不能自己证明自己
    private static byte[] cookieOf(Control[] controls) {
        byte[] value = encoded(controls);
        if (value == null) {
            return new byte[0];
        }
        int pos = 2 + 2 + (value[3] & 0xFF);
        int length = value[pos + 1] & 0xFF;
        return Arrays.copyOfRange(value, pos + 2, pos + 2 + length);
    }

    private static int pageSizeOf(Control[] controls) {
        byte[] value = encoded(controls);
        if (value == null) {
            return Integer.MAX_VALUE;
        }
        int length = value[3] & 0xFF;
        int size = 0;
        for (int i = 0; i < length; i++) {
            size = (size << 8) | (value[4 + i] & 0xFF);
        }
        return size;
    }

    private static byte[] encoded(Control[] controls) {
        return controls == null || controls.length == 0 ? null : controls[0].getEncodedValue();
    }

    private static int offsetOf(byte[] cookie) {
        return cookie.length == 0 ? 0 : Integer.parseInt(new String(cookie, StandardCharsets.UTF_8));
    }

    /** 一页条目。用真的枚举而不是 mock：drain() 的 hasMore/next/close 语义要如实走一遍。 */
    private static final class Entries implements NamingEnumeration<SearchResult> {

        private final Iterator<SearchResult> iterator;

        private Entries(List<SearchResult> entries) {
            this.iterator = entries.iterator();
        }

        @Override
        public boolean hasMore() {
            return iterator.hasNext();
        }

        @Override
        public SearchResult next() {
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

    // ============================== 条目与配置 ==============================

    private static SearchResult orgEntry(String ou) {
        BasicAttributes attributes = new BasicAttributes();
        attributes.put("ou", ou);
        attributes.put("entryUUID", "uuid-ou-" + ou);
        return entry("ou=" + ou + "," + BASE_DN, attributes);
    }

    private static SearchResult userEntry(String uid, String modifyTimestamp) {
        BasicAttributes attributes = new BasicAttributes();
        attributes.put("uid", uid);
        attributes.put("entryUUID", "uuid-" + uid);
        attributes.put("cn", uid);
        attributes.put("mail", uid + "@example.com");
        if (modifyTimestamp != null) {
            attributes.put("modifyTimestamp", modifyTimestamp);
        }
        return entry("uid=" + uid + ",ou=dev," + BASE_DN, attributes);
    }

    private static SearchResult entry(String dn, Attributes attributes) {
        SearchResult result = new SearchResult(dn, null, attributes);
        result.setNameInNamespace(dn);
        return result;
    }

    private static SourceConfig config(long sourceId, int pageSize) {
        Map<String, Object> config = new LinkedHashMap<>();
        config.put("url", "ldap://127.0.0.1:389");
        config.put("baseDn", BASE_DN);
        config.put("pageSize", pageSize);
        return SourceConfig.builder()
                .sourceId(sourceId)
                .tenantId(1L)
                .type(SyncConstants.TYPE_LDAP)
                .config(config)
                .build();
    }

    /** 模拟游标被持久化后再读回来：阶段标记与排序号必须原样存活。 */
    private static PullCursor persisted(PullCursor cursor) {
        PullCursor revived = JsonUtils.parse(JsonUtils.toJson(cursor), PullCursor.class);
        assertNotNull(revived, "游标必须能原样序列化再读回，续跑那一轮拿到的就是这一份");
        return revived;
    }

    private static List<String> orgIds(PullResult result) {
        List<String> ids = new ArrayList<>();
        for (SourceOrg org : result.safeOrgs()) {
            ids.add(org.getExternalId());
        }
        return ids;
    }

    private static List<String> userIds(PullResult result) {
        List<String> ids = new ArrayList<>();
        for (SourceUser user : result.safeUsers()) {
            ids.add(user.getExternalId());
        }
        return ids;
    }

    private static List<Integer> sortNos(PullResult... results) {
        List<Integer> sortNos = new ArrayList<>();
        for (PullResult result : results) {
            for (SourceOrg org : result.safeOrgs()) {
                sortNos.add(org.getSortNo());
            }
        }
        return sortNos;
    }

    private static List<String> concat(List<String> first, List<String> second) {
        List<String> joined = new ArrayList<>(first);
        joined.addAll(second);
        return joined;
    }
}