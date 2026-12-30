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
import java.net.URLDecoder;
import java.nio.charset.StandardCharsets;
import java.time.Instant;
import java.util.ArrayList;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.when;

/**
 * 企业微信通讯录两种枚举模式的逐页不变量（真 HTTP 服务喂 canned 响应，无 Spring / 无 DB / 不出网）。
 *
 * <p>两种模式的「一页」含义不同，因此失效方式也不同：</p>
 * <ul>
 *   <li><b>简单成员列表</b>（{@code /user/list}）没有分页参数，一页就是<b>一个部门</b>。
 *       一次调用拉完全部部门时，引擎的取消检查点、进度落库与锁续期全在页边界上，
 *       没有页即三件事一起失效；部门归属包含在成员行的 {@code department} 里，
 *       跨部门的用户重复出现时若去重失效就会被落地两遍；</li>
 *   <li><b>新版 {@code /user/list_id} + {@code /user/get}</b> 一页是<b>一批 id</b>，
 *       一页 id 上限 10000，每个 id 还要再取一次详情。不设请求预算时一轮能发出上万次串行请求，
 *       「一轮」又变回一次不可中断的长 burst；id 清单与已取到的位置必须留在游标里，
 *       否则续跑那一轮会重新拉 id，前面已取过的详情需重复获取。</li>
 * </ul>
 *
 * <p>另外三件静默丢数据的事同样在这里固定：<b>水位只前进不后退</b>（后退会让下一次增量读错时间窗）、
 * <b>详情里没有部门时用 id 页给出的首个部门兜底</b>（不兜底则该用户的组织归属丢失）、
 * <b>游标经 JSON 往返后去重仍然成立</b>（{@code Set} 变成数组，只认 {@code Set} 的 helper 会抛
 * {@code ClassCastException}，整个任务在第二轮失败）。</p>
 *
 * <p>断言落在服务端实际收到的请求序列上：只统计返回行数无法区分「逐页读」与「一次读完再切片」。</p>
 */
class WeComConnectorPagingTest {

    private static final Instant OLD = Instant.parse("2026-01-01T00:00:00Z");
    private static final Instant MID = Instant.parse("2026-02-01T00:00:00Z");
    private static final Instant NEW = Instant.parse("2026-03-01T00:00:00Z");

    private HttpServer server;
    private WeComConnector connector;

    /** 服务端收到的业务请求，按顺序。 */
    private final List<String> calls = Collections.synchronizedList(new ArrayList<>());
    private final List<Map<String, Object>> departments = new ArrayList<>();
    /** 部门 id → 简单成员列表的成员行。 */
    private final Map<Long, List<Map<String, Object>>> usersByDept = new LinkedHashMap<>();
    /** list_id 的游标（首页用空串）→ 该页 result 载荷。 */
    private final Map<String, Map<String, Object>> idPages = new LinkedHashMap<>();
    /** userid → /user/get 的详情字段。 */
    private final Map<String, Map<String, Object>> details = new LinkedHashMap<>();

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
        when(ops.get(anyString())).thenReturn("TK");
        connector = new LocalConnector(redis);
    }

    @AfterEach
    void tearDown() {
        server.stop(0);
    }

    /**
     * 只放开出站地址闸这一处：{@code OutboundAddressPolicy} 无条件拒绝环回地址，
     * 进程内的真 HTTP 服务走正常路径连不上。守卫规则本身由 {@code SyncEndpointGuardTest} 与
     * {@code SyncOutboundRedirectTest} 负责，生产判定一字未改。
     */
    private static final class LocalConnector extends WeComConnector {

        private LocalConnector(StringRedisTemplate redis) {
            super(redis);
        }

        @Override
        protected void guardEndpoint(String url, String label) {
            // 测试专用：允许连到本进程内的环回服务
        }
    }

    // ============================== 简单成员列表：一轮一个部门 ==============================

    @Test
    @DisplayName("简单成员列表：一轮推进一个部门，跨部门重复的人只落地一次，水位不被后面的页推回去")
    void simpleApiAdvancesOneDepartmentPerRound() {
        departments.add(dept(1L, 0L, "总部"));
        departments.add(dept(10L, 1L, "研发部"));
        departments.add(dept(20L, 1L, "市场部"));
        departments.add(dept(30L, 1L, "财务部"));
        usersByDept.put(1L, List.of());
        usersByDept.put(10L, List.of(member("u1", MID, 10L), member("u2", NEW, 10L, 20L)));
        // u2 跨部门重复；u3 这一行没有 update_time
        usersByDept.put(20L, List.of(member("u2", NEW, 10L, 20L), member("u3", null, 20L)));
        usersByDept.put(30L, List.of(member("u4", OLD, 30L)));
        SourceConfig cfg = config(100, false);

        PullResult first = connector.pullFull(cfg, null);
        assertEquals(List.of("u1", "u2"), ids(first));
        assertEquals(4, first.safeOrgs().size(), "部门一次拉全，只在第一轮交出");
        assertTrue(first.isHasMore());
        assertEquals(NEW.toString(), first.getWatermark());

        PullResult second = connector.pullFull(cfg, persisted(first.getCursor()));
        assertEquals(List.of("u3"), ids(second), "u2 已落地过，第二个部门里重复出现不再交一遍");
        assertTrue(second.safeOrgs().isEmpty());
        assertTrue(second.isHasMore());
        assertEquals(NEW.toString(), second.getWatermark(), "本页没有时间戳，水位不许被抹回 null");

        PullResult third = connector.pullFull(cfg, persisted(second.getCursor()));
        assertEquals(List.of("u4"), ids(third));
        assertFalse(third.isHasMore(), "最后一个部门读完那一轮才报「读完」");
        assertEquals(NEW.toString(), third.getWatermark(), "本页时间戳更旧，水位不许倒退");

        assertEquals(List.of("department/list", "user/list:1|0", "user/list:10|0",
                "user/list:20|0", "user/list:30|0"), calls);
        assertEquals(List.of("10", "20"), first.safeUsers().get(1).safeOrgExternalIds(),
                "去重保留的是第一次出现那一行，它的 department 必须完整，否则该用户的第二个部门归属就丢失");
    }

    @Test
    @DisplayName("26 个空部门：第一轮恰好 20 次请求就交还控制权，第二轮补完剩下的 6 个")
    void simpleApiEmptyDepartmentsRespectTheRequestBudget() {
        departments.add(dept(1L, 0L, "总部"));
        for (int i = 0; i < 25; i++) {
            departments.add(dept(100L + i, 1L, "部门" + i));
        }
        SourceConfig cfg = config(100, false);

        PullResult first = connector.pullFull(cfg, null);
        assertEquals(20, count("user/list:"), "一轮的请求预算是 20：超了就又变成不可取消的长 burst");
        assertTrue(first.safeUsers().isEmpty());
        assertTrue(first.isHasMore(), "没读完就必须报 hasMore，否则引擎会拿这半份枚举做删除判定");
        assertNull(first.getWatermark(), "半路的一轮不许就地取 now 当水位");
        assertEquals(26, first.safeOrgs().size());

        PullResult second = connector.pullFull(cfg, persisted(first.getCursor()));
        assertFalse(second.isHasMore());
        assertEquals(26, count("user/list:"), "每个部门恰好读一次");
        assertNotNull(second.getWatermark(), "真的读完了才把水位推到当前时刻");
    }

    // ============================== 新版 list_id + get ==============================

    @Test
    @DisplayName("list_id 模式：三页 id 逐个取详情，详情缺部门时用 id 页的首个部门兜底，水位不倒退")
    void listIdApiThreadsItsCursorAcrossRounds() {
        departments.add(dept(1L, 0L, "总部"));
        departments.add(dept(10L, 1L, "研发部"));
        departments.add(dept(20L, 1L, "市场部"));
        givenIdPage("", "C1", id("a", 10L), id("b", 10L), id("c", 20L));
        givenIdPage("C1", "C2", id("d", 10L), id("e", 20L), id("f", 10L));
        givenIdPage("C2", null, id("g", 20L));
        details.put("a", detail("a", MID, 10L));
        details.put("b", detail("b", NEW, 10L));
        details.put("c", detail("c", OLD, 20L));
        details.put("d", detail("d", null, 10L));
        details.put("e", detail("e", null, 20L));
        details.put("f", detail("f", null, 10L));
        // g 的详情里没有 department：id 页给出的首个部门是它唯一的归属证据
        Map<String, Object> withoutDept = detail("g", OLD);
        details.put("g", withoutDept);
        SourceConfig cfg = config(3, true);

        PullResult first = connector.pullFull(cfg, null);
        assertEquals(List.of("a", "b", "c"), ids(first));
        assertEquals(3, first.safeOrgs().size());
        assertTrue(first.isHasMore());
        assertEquals(NEW.toString(), first.getWatermark());

        PullResult second = connector.pullFull(cfg, persisted(first.getCursor()));
        assertEquals(List.of("d", "e", "f"), ids(second));
        assertTrue(second.safeOrgs().isEmpty());
        assertTrue(second.isHasMore());
        assertEquals(NEW.toString(), second.getWatermark(), "本页没有时间戳，沿用已推进到的水位");

        PullResult third = connector.pullFull(cfg, persisted(second.getCursor()));
        assertEquals(List.of("g"), ids(third));
        assertFalse(third.isHasMore(), "id 与详情都取完的那一轮才报「读完」");
        assertEquals(NEW.toString(), third.getWatermark(), "本页时间戳更旧，水位不许倒退");
        assertEquals(List.of("20"), third.safeUsers().get(0).safeOrgExternalIds(),
                "详情里没有部门时不兜底，该用户的组织归属就完全丢失");

        assertEquals(List.of("department/list", "list_id:", "get:a", "get:b", "get:c",
                "list_id:C1", "get:d", "get:e", "get:f", "list_id:C2", "get:g"), calls);
    }

    @Test
    @DisplayName("一页 41 个 id：详情按 19/20/2 分三轮取完，id 清单留在游标里不重拉，重复 id 不重复落地")
    void listIdApiSpendsItsRequestBudgetOnDetailsAndResumesFromTheCursor() {
        departments.add(dept(1L, 0L, "总部"));
        List<Map<String, Object>> idRows = new ArrayList<>();
        for (int i = 0; i < 40; i++) {
            idRows.add(id(String.format("u%02d", i), 10L));
        }
        // 第 21 个 id 与第一个重复：续跑那一轮的去重集合是从 JSON 数组重建的，必须仍然认得它
        idRows.add(20, id("u00", 10L));
        givenIdPage("", null, idRows);
        for (int i = 0; i < 40; i++) {
            String userid = String.format("u%02d", i);
            details.put(userid, detail(userid, NEW, 10L));
        }
        SourceConfig cfg = config(10000, true);

        PullResult first = connector.pullFull(cfg, null);
        assertEquals(19, ids(first).size(), "1 次 list_id + 19 次详情 = 一轮 20 次请求");
        assertEquals(19, count("get:"));
        assertTrue(first.isHasMore(), "id 还没取完就必须报 hasMore");

        PullResult second = connector.pullFull(cfg, persisted(first.getCursor()));
        assertEquals(19, ids(second).size(), "20 次详情里有一个是重复 id，只落地 19 个");
        assertEquals(39, count("get:"));
        assertEquals(1, count("list_id:"), "id 清单留在游标里，续跑那一轮不该重新拉 id");
        assertTrue(second.isHasMore());

        PullResult third = connector.pullFull(cfg, persisted(second.getCursor()));
        assertEquals(List.of("u38", "u39"), ids(third));
        assertEquals(41, count("get:"));
        assertEquals(1, count("list_id:"));
        assertFalse(third.isHasMore());

        List<String> union = new ArrayList<>(ids(first));
        union.addAll(ids(second));
        union.addAll(ids(third));
        assertEquals(40, union.size(), "40 个人的目录一个不漏");
        assertEquals(40, Set.copyOf(union).size(), "并集里不许有重复：重复落地会把同一个人改写两遍");
        assertEquals(NEW.toString(), third.getWatermark());
    }

    // ============================== 装配 ==============================

    private void handle(HttpExchange exchange) throws IOException {
        String path = exchange.getRequestURI().getPath();
        Map<String, String> query = query(exchange);
        switch (path) {
            case "/department/list" -> {
                calls.add("department/list");
                respond(exchange, body(Map.of("department", List.copyOf(departments))));
            }
            case "/user/list" -> {
                long deptId = Long.parseLong(query.getOrDefault("department_id", "0"));
                calls.add("user/list:" + deptId + "|" + query.getOrDefault("fetch_child", "?"));
                respond(exchange, body(Map.of("userlist", usersByDept.getOrDefault(deptId, List.of()))));
            }
            case "/user/list_id" -> {
                Map<String, Object> payload;
                try (InputStream in = exchange.getRequestBody()) {
                    payload = JsonUtils.toMap(new String(in.readAllBytes(), StandardCharsets.UTF_8));
                }
                String cursor = payload.get("cursor") == null ? "" : String.valueOf(payload.get("cursor"));
                calls.add("list_id:" + cursor);
                Map<String, Object> page = idPages.get(cursor);
                respond(exchange, body(Map.of("result", page == null ? Map.of("userid_list", List.of()) : page)));
            }
            case "/user/get" -> {
                String userid = query.getOrDefault("userid", "");
                calls.add("get:" + userid);
                Map<String, Object> detail = details.getOrDefault(userid, Map.of("userid", userid));
                respond(exchange, body(detail));
            }
            default -> respond(exchange, body(Map.of()));
        }
    }

    private static Map<String, String> query(HttpExchange exchange) {
        Map<String, String> query = new LinkedHashMap<>();
        String raw = exchange.getRequestURI().getRawQuery();
        if (raw == null) {
            return query;
        }
        for (String pair : raw.split("&")) {
            int eq = pair.indexOf('=');
            if (eq > 0) {
                query.put(URLDecoder.decode(pair.substring(0, eq), StandardCharsets.UTF_8),
                        URLDecoder.decode(pair.substring(eq + 1), StandardCharsets.UTF_8));
            }
        }
        return query;
    }

    /** errcode/errmsg 之外的字段原样带上：/user/get 的详情就是响应体本身去掉这两个键。 */
    private static Map<String, Object> body(Map<String, Object> fields) {
        Map<String, Object> body = new LinkedHashMap<>();
        body.put("errcode", 0);
        body.put("errmsg", "ok");
        body.putAll(fields);
        return body;
    }

    private static void respond(HttpExchange exchange, Map<String, Object> body) throws IOException {
        byte[] bytes = JsonUtils.toJson(body).getBytes(StandardCharsets.UTF_8);
        exchange.getResponseHeaders().set(HttpHeaders.CONTENT_TYPE, "application/json");
        exchange.sendResponseHeaders(200, bytes.length);
        exchange.getResponseBody().write(bytes);
        exchange.close();
    }

    private static Map<String, Object> dept(long id, long parentId, String name) {
        Map<String, Object> dept = new LinkedHashMap<>();
        dept.put("id", id);
        dept.put("parentid", parentId);
        dept.put("name", name);
        dept.put("order", 0);
        return dept;
    }

    private static Map<String, Object> member(String userid, Instant updatedAt, Long... deptIds) {
        Map<String, Object> member = new LinkedHashMap<>();
        member.put("userid", userid);
        member.put("name", userid);
        member.put("department", List.of(deptIds));
        member.put("status", 1);
        if (updatedAt != null) {
            member.put("update_time", updatedAt.toEpochMilli());
        }
        return member;
    }

    private static Map<String, Object> detail(String userid, Instant updatedAt, Long... deptIds) {
        return member(userid, updatedAt, deptIds);
    }

    private static Map<String, Object> id(String userid, long deptId) {
        Map<String, Object> id = new LinkedHashMap<>();
        id.put("userid", userid);
        id.put("department", List.of(deptId));
        return id;
    }

    @SafeVarargs
    private final void givenIdPage(String cursor, String nextCursor, Map<String, Object>... ids) {
        givenIdPage(cursor, nextCursor, List.of(ids));
    }

    private void givenIdPage(String cursor, String nextCursor, List<Map<String, Object>> ids) {
        Map<String, Object> page = new LinkedHashMap<>();
        page.put("userid_list", ids);
        if (nextCursor != null) {
            page.put("next_cursor", nextCursor);
        }
        idPages.put(cursor, page);
    }

    private int count(String prefix) {
        synchronized (calls) {
            return (int) calls.stream().filter(call -> call.startsWith(prefix)).count();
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

    private SourceConfig config(int pageSize, boolean useListIdApi) {
        Map<String, Object> config = new LinkedHashMap<>();
        config.put("baseUrl", url());
        config.put("corpId", "CORP");
        config.put("corpSecret", "SECRET");
        config.put("pageSize", pageSize);
        config.put("useListIdApi", useListIdApi);
        return SourceConfig.builder()
                .sourceId(12L)
                .tenantId(1L)
                .type(SyncConstants.TYPE_WECOM)
                .config(config)
                .build();
    }
}