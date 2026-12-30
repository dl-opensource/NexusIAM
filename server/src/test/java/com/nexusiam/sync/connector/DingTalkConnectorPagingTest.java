package com.nexusiam.sync.connector;

import com.nexusiam.common.util.JsonUtils;
import com.nexusiam.sync.SyncConstants;
import com.sun.net.httpserver.HttpExchange;
import com.sun.net.httpserver.HttpServer;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.springframework.data.redis.core.StringRedisTemplate;
import org.springframework.data.redis.core.ValueOperations;
import org.springframework.http.HttpHeaders;

import java.io.IOException;
import java.io.InputStream;
import java.net.InetSocketAddress;
import java.nio.charset.StandardCharsets;
import java.time.Instant;
import java.util.ArrayList;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.when;

/**
 * 钉钉通讯录逐页拉取的不变量（真 HTTP 服务喂 canned 响应，无 Spring / 无 DB / 不出网）。
 *
 * <p>一次 {@code pullFull} 把整家企业读进内存并回 {@code hasMore=false} 时，引擎的取消检查点、
 * 进度落库与分布式锁续期全都发生在<b>页边界</b>上，没有页即这三件事一起失效：
 * 一个 5 万人的目录是一次不可中断的 HTTP 长 burst，任务计数在整轮结束前恒为 0，
 * 锁到期后另一个节点会并发执行同一个身份源。所以这里覆盖的不是「能否读到用户」，而是
 * <b>翻页确实发生、且没有丢失数据</b>：</p>
 * <ul>
 *   <li><b>并集等于全量、无重无漏</b> —— 跨部门的用户只在他第一次出现那一轮落地一次，
 *       去重集合一旦在续跑那一轮失效，同一个用户会被重复落地；而漏页是静默的：
 *       引擎随后拿这份不完整的枚举做删除判定，会把还在源里的用户停用掉；</li>
 *   <li><b>{@code hasMore} 恰好在真正读完那一轮变假</b>：早报一轮，剩下的用户本轮不会被读，
 *       却已经被当成「枚举完毕」；晚报一轮则永远翻不完；</li>
 *   <li><b>水位只前进不后退</b> —— 后面一页带着更旧的时间戳时把水位推回去，
 *       下一次增量就会重读或跳过错误的时间窗；</li>
 *   <li><b>一轮的请求数有上限</b> —— 空部门连着跳过是为了不浪费引擎循环，
 *       但跳过必须有封顶，否则「一轮」又变回一次不可取消的长 burst；</li>
 *   <li><b>游标经 JSON 往返后仍能续翻</b> —— 持久化会把 {@code Set} 变成数组，
 *       只认 {@code Set} 的去重 helper 在第二轮抛 {@code ClassCastException}，整个任务失败。</li>
 * </ul>
 *
 * <p>断言落在<b>服务端实际收到的请求序列</b>上：这是「分页确实发生」最直接的证据，
 * 只断言返回的行数无法区分「逐页读」与「一次读完再切片」。</p>
 */
class DingTalkConnectorPagingTest {

    private static final Instant OLD = Instant.parse("2026-01-01T00:00:00Z");
    private static final Instant MID = Instant.parse("2026-02-01T00:00:00Z");
    private static final Instant NEW = Instant.parse("2026-03-01T00:00:00Z");

    private HttpServer server;
    private DingTalkConnector connector;

    /** 服务端收到的业务请求，按顺序：{@code listsub:部门} / {@code user/list:部门|游标}。 */
    private final List<String> calls = Collections.synchronizedList(new ArrayList<>());
    /** 「部门|游标」→ 该页的 result 载荷。没有条目的组合返回空页。 */
    private final Map<String, Map<String, Object>> userPages = new LinkedHashMap<>();
    /** 部门 id → 子部门列表（部门树只在第一轮展开）。 */
    private final Map<Long, List<Map<String, Object>>> children = new LinkedHashMap<>();

    @BeforeEach
    @SuppressWarnings("unchecked")
    void setUp() throws IOException {
        server = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
        server.createContext("/", this::handle);
        server.setExecutor(null);
        server.start();

        StringRedisTemplate redis = mock(StringRedisTemplate.class);
        ValueOperations<String, String> ops = mock(ValueOperations.class);
        when(redis.opsForValue()).thenReturn(ops);
        // 令牌直接命中缓存：本类要证的是翻页，混进 /gettoken 只会让请求序列更难读
        when(ops.get(anyString())).thenReturn("TK");
        connector = new LocalConnector(redis);
    }

    @AfterEach
    void tearDown() {
        server.stop(0);
    }

    /**
     * 只放开出站地址闸这一处。
     *
     * <p>{@code OutboundAddressPolicy} 无条件拒绝环回地址（即便 allowPrivate=true），
     * 所以进程内的真 HTTP 服务走正常路径连不上。守卫本身的规则由
     * {@code SyncEndpointGuardTest} 与 {@code SyncOutboundRedirectTest} 负责，
     * 这里覆写的是测试替身的闸口，生产判定一字未改。</p>
     */
    private static final class LocalConnector extends DingTalkConnector {

        private LocalConnector(StringRedisTemplate redis) {
            super(redis);
        }

        @Override
        protected void guardEndpoint(String url, String label) {
            // 测试专用：允许连到本进程内的环回服务
        }
    }

    // ============================== 逐页拉取 ==============================

    @Test
    @DisplayName("三个部门四页读完：并集无重无漏，hasMore 恰好在最后一轮变假，部门树只在第一轮展开")
    void successiveRoundsCoverTheWholeDirectoryExactlyOnce() {
        givenChildren(1L, List.of(dept(10L, "研发部"), dept(20L, "市场部")));
        // 根部门为空：空部门连着跳过，不额外消耗一次引擎循环
        givenUsers(1L, 0L, false, 0L);
        givenUsers(10L, 0L, true, 2L,
                user("u1", MID, 10L), user("u2", NEW, 10L));
        // 第二页没有任何时间戳：水位必须沿用上一轮推进到的值，不能被抹回 null
        givenUsers(10L, 2L, false, 0L, user("u3", null, 10L, 20L));
        // u3 跨部门重复出现，u4 的时间戳比已推进的水位更旧
        givenUsers(20L, 0L, false, 0L, user("u3", NEW, 10L, 20L), user("u4", OLD, 20L));
        SourceConfig cfg = config(2);

        PullResult first = connector.pullFull(cfg, null);
        assertEquals(List.of("u1", "u2"), ids(first), "第一轮只交出一个部门的一页");
        assertEquals(3, first.safeOrgs().size(), "根部门 + 两个子部门");
        assertTrue(first.isHasMore());
        assertEquals(5, first.getReadCount(), "2 个用户 + 3 个组织");
        assertEquals(NEW.toString(), first.getWatermark());

        PullResult second = connector.pullFull(cfg, persisted(first.getCursor()));
        assertEquals(List.of("u3"), ids(second));
        assertTrue(second.safeOrgs().isEmpty(), "部门树只在第一轮交出：后续轮次再交一遍会被引擎重复落地");
        assertTrue(second.isHasMore());
        assertEquals(NEW.toString(), second.getWatermark(), "本页一条时间戳都没有，水位不许被抹回去");

        PullResult third = connector.pullFull(cfg, persisted(second.getCursor()));
        assertEquals(List.of("u4"), ids(third), "u3 已在上一轮落地，跨部门重复出现只算一次");
        assertFalse(third.isHasMore(), "最后一个部门读完的那一轮才报「读完」");
        assertEquals(NEW.toString(), third.getWatermark(), "本页时间戳更旧，水位不许倒退");

        // 请求序列：部门树三次（根 + 两个子部门），用户四次，顺序与页边界一一对应
        assertEquals(List.of("listsub:1", "listsub:10", "listsub:20",
                "user/list:1|0", "user/list:10|0", "user/list:10|2", "user/list:20|0"), calls);
        SourceUser crossDept = second.safeUsers().get(0);
        assertEquals(List.of("10", "20"), crossDept.safeOrgExternalIds(),
                "去重保留的是第一次出现那一行，它的 dept_id_list 必须是完整的，否则该用户的第二个部门归属就丢失");
    }

    @Test
    @DisplayName("单部门上限命中即视为该部门读完：不再翻它的下一页，也不占用别的部门的配额")
    void perDepartmentRecordCapEndsThatDepartment() {
        givenChildren(1L, List.of(dept(10L, "研发部"), dept(20L, "市场部")));
        givenUsers(1L, 0L, false, 0L);
        givenUsers(10L, 0L, true, 2L, user("u1", MID, 10L), user("u2", NEW, 10L));
        givenUsers(10L, 2L, false, 0L, user("uX", NEW, 10L));
        givenUsers(20L, 0L, false, 0L, user("u3", NEW, 20L));
        Map<String, Object> config = new LinkedHashMap<>();
        config.put("maxRecordsPerDept", 2);
        SourceConfig cfg = config(2, config);

        PullResult first = connector.pullFull(cfg, null);
        assertEquals(List.of("u1", "u2"), ids(first));
        assertTrue(first.isHasMore());

        PullResult second = connector.pullFull(cfg, persisted(first.getCursor()));
        assertEquals(List.of("u3"), ids(second));
        assertFalse(second.isHasMore());
        assertFalse(calls.contains("user/list:10|2"),
                "管理员给的单部门上限命中后还要继续翻页，等于这个上限完全未生效");
    }

    // ============================== 一轮的请求预算 ==============================

    @Test
    @DisplayName("26 个空部门：第一轮恰好 20 次请求就交还控制权，第二轮补完剩下的 6 个")
    void emptyDepartmentsCannotDrainTheWholeDirectoryInOneRound() {
        List<Map<String, Object>> departments = new ArrayList<>();
        for (int i = 0; i < 25; i++) {
            departments.add(dept(100L + i, "部门" + i));
        }
        givenChildren(1L, departments);
        SourceConfig cfg = config(100);

        int before = userCalls();
        PullResult first = connector.pullFull(cfg, null);
        assertEquals(20, userCalls() - before, "一轮的请求预算是 20：超了就是又把整轮变成不可取消的长 burst");
        assertTrue(first.safeUsers().isEmpty());
        assertTrue(first.isHasMore(), "还没读完就必须报 hasMore，否则引擎会拿这半份枚举做删除判定");
        assertNull(first.getWatermark(), "半路的一轮不许就地取 now 当水位：那会让下一次增量跳过还没读到的人");
        assertEquals(26, first.safeOrgs().size());

        PullResult second = connector.pullFull(cfg, persisted(first.getCursor()));
        assertEquals(6, userCalls() - before - 20);
        assertFalse(second.isHasMore());
        assertEquals(26, userCalls(), "每个部门恰好读一次，不重读");
        assertNotNull(second.getWatermark(), "真的读完了才把水位推到当前时刻");
    }

    @Test
    @DisplayName("服务端 has_more 为真但 next_cursor 不推进：判定为该部门读完，不无限重发同一页")
    void aStalledServerCursorTerminatesInsteadOfSpinning() {
        givenChildren(1L, List.of(dept(10L, "研发部"), dept(20L, "市场部")));
        givenUsers(1L, 0L, false, 0L);
        givenUsers(10L, 0L, true, 0L, user("u1", NEW, 10L));
        givenUsers(20L, 0L, false, 0L, user("u2", NEW, 20L));
        SourceConfig cfg = config(2);

        PullResult first = connector.pullFull(cfg, null);
        assertEquals(List.of("u1"), ids(first));
        assertTrue(first.isHasMore());

        PullResult second = connector.pullFull(cfg, persisted(first.getCursor()));
        assertEquals(List.of("u2"), ids(second));
        assertFalse(second.isHasMore());
        assertEquals(3, userCalls(), "同一页被重发就会一直翻到引擎的 5000 轮上限，任务永远结束不了");
    }

    // ============================== 装配 ==============================

    private void handle(HttpExchange exchange) throws IOException {
        String path = exchange.getRequestURI().getPath();
        Map<String, Object> payload;
        try (InputStream in = exchange.getRequestBody()) {
            payload = JsonUtils.toMap(new String(in.readAllBytes(), StandardCharsets.UTF_8));
        }
        switch (path) {
            case "/topapi/v2/department/listsub" -> {
                long deptId = number(payload.get("dept_id"));
                calls.add("listsub:" + deptId);
                respond(exchange, ok("result", children.getOrDefault(deptId, List.of())));
            }
            case "/topapi/v2/user/list" -> {
                long deptId = number(payload.get("dept_id"));
                long cursor = number(payload.get("cursor"));
                calls.add("user/list:" + deptId + "|" + cursor);
                Map<String, Object> page = userPages.get(deptId + "|" + cursor);
                respond(exchange, ok("result", page == null ? emptyPage() : page));
            }
            default -> respond(exchange, ok("result", List.of()));
        }
    }

    private static Map<String, Object> emptyPage() {
        Map<String, Object> page = new LinkedHashMap<>();
        page.put("list", List.of());
        page.put("has_more", false);
        page.put("next_cursor", 0);
        return page;
    }

    private static Map<String, Object> ok(String key, Object value) {
        Map<String, Object> body = new LinkedHashMap<>();
        body.put("errcode", 0);
        body.put("errmsg", "ok");
        body.put(key, value);
        return body;
    }

    private static void respond(HttpExchange exchange, Map<String, Object> body) throws IOException {
        byte[] bytes = JsonUtils.toJson(body).getBytes(StandardCharsets.UTF_8);
        exchange.getResponseHeaders().set(HttpHeaders.CONTENT_TYPE, "application/json");
        exchange.sendResponseHeaders(200, bytes.length);
        exchange.getResponseBody().write(bytes);
        exchange.close();
    }

    private static long number(Object value) {
        return value instanceof Number n ? n.longValue() : 0L;
    }

    private static Map<String, Object> dept(long id, String name) {
        Map<String, Object> dept = new LinkedHashMap<>();
        dept.put("dept_id", id);
        dept.put("name", name);
        dept.put("order", 0);
        return dept;
    }

    private void givenChildren(long parentDeptId, List<Map<String, Object>> childDepts) {
        children.put(parentDeptId, List.copyOf(childDepts));
    }

    @SafeVarargs
    private final void givenUsers(long deptId, long cursor, boolean hasMore, long nextCursor,
                                  Map<String, Object>... users) {
        Map<String, Object> page = new LinkedHashMap<>();
        page.put("list", List.of(users));
        page.put("has_more", hasMore);
        page.put("next_cursor", nextCursor);
        userPages.put(deptId + "|" + cursor, page);
    }

    private static Map<String, Object> user(String userid, Instant hiredAt, Long... deptIds) {
        Map<String, Object> user = new LinkedHashMap<>();
        user.put("userid", userid);
        user.put("name", userid);
        user.put("dept_id_list", List.of(deptIds));
        if (hiredAt != null) {
            user.put("hired_date", hiredAt.toEpochMilli());
        }
        return user;
    }

    private int userCalls() {
        synchronized (calls) {
            return (int) calls.stream().filter(call -> call.startsWith("user/list:")).count();
        }
    }

    private static List<String> ids(PullResult result) {
        List<String> ids = new ArrayList<>();
        for (SourceUser user : result.safeUsers()) {
            ids.add(user.getExternalId());
        }
        return ids;
    }

    /** 模拟游标被持久化后再读回来：{@code Set} 会变成 {@code List}，数字会变成 {@code Integer}。 */
    private static PullCursor persisted(PullCursor cursor) {
        PullCursor revived = JsonUtils.parse(JsonUtils.toJson(cursor), PullCursor.class);
        assertNotNull(revived, "游标必须能原样序列化再读回，续跑那一轮拿到的就是这一份");
        return revived;
    }

    private String url() {
        return "http://127.0.0.1:" + server.getAddress().getPort();
    }

    private SourceConfig config(int pageSize) {
        return config(pageSize, new LinkedHashMap<>());
    }

    private SourceConfig config(int pageSize, Map<String, Object> extra) {
        Map<String, Object> config = new LinkedHashMap<>();
        config.put("baseUrl", url());
        config.put("appKey", "AK");
        config.put("appSecret", "AS");
        config.put("pageSize", pageSize);
        config.putAll(extra);
        return SourceConfig.builder()
                .sourceId(11L)
                .tenantId(1L)
                .type(SyncConstants.TYPE_DINGTALK)
                .config(config)
                .build();
    }
}