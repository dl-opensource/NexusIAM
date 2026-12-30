package com.nexusiam.sync.connector;

import com.nexusiam.common.util.JsonUtils;
import com.nexusiam.sync.SyncConstants;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.sql.Connection;
import java.sql.PreparedStatement;
import java.sql.ResultSet;
import java.sql.ResultSetMetaData;
import java.sql.SQLException;
import java.sql.Statement;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.atomic.AtomicInteger;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.ArgumentMatchers.anyInt;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.Mockito.doAnswer;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.when;

/**
 * 数据库身份源逐页交出用户时的不变量（桩连接 + 桩结果集，无 Spring / 无 DB / 不出网）。
 *
 * <p>夹具沿用 {@code DatabaseConnectorInboundTest} 的那一套「SQL → 行」桩连接，
 * 但覆盖目标不同：那一类验证「一份映射能否读出值」，这一类验证<b>翻页不会丢失数据</b>。
 * 读侧 SQL 是管理员给的任意 SELECT，不能套方言相关的 LIMIT/OFFSET，所以分页靠保持
 * {@link ResultSet} 继续读取、连接与结果集按 sourceId 存活过页边界。由此产生三条只有引擎口径才能解释的约束，
 * 每一条被破坏都是静默的数据损坏：</p>
 * <ul>
 *   <li><b>{@code rolePermissionsRead} 只在第一轮为真</b> —— 引擎的 {@code applyRolePermissions}
 *       在 {@code relationsRead && !dryRun} 时会把「本次任务已落地、但这一页里没有关系的角色」
 *       全部清成零权限。后续用户页若也报 true，第二页就会清除第一页刚绑好的角色权限，
 *       页数越多清除越彻底，而任务显示成功；</li>
 *   <li><b>配了用户组织关系查询时用户不分页</b> —— 引擎的 {@code mergeUserOrgRelations}
 *       只把关系并到<i>同一个 PullResult 里</i>的用户上。用户一旦分页，第二页起的用户拿不到关系表给出的部门，
 *       退回用户行上那个粗粒度的部门列，兼职归属整批丢失；</li>
 *   <li><b>新任务必须从第一行重读</b> —— 上一个任务被取消时会话仍停在中间位置，
 *       第一轮不丢弃它，新任务就会从该位置继续读，前面几页的用户本轮不会被同步，
 *       而全量同步的删除判定却按「枚举完毕」生效，把他们停用掉。</li>
 * </ul>
 *
 * <p>另外固定：五类辅助查询只在第一轮执行、后续轮次不发出任何 SQL（结果集仍打开）、
 * 每轮行数不超过 pageSize、maxRecords 命中即收尾、水位只前进不后退，
 * 以及游标经 JSON 往返后 {@code db.usersStarted} 阶段标记仍然成立。</p>
 */
class DatabaseConnectorPagingTest {

    private static final String USER_QUERY = "SELECT * FROM v_user";
    private static final String ORG_QUERY = "SELECT * FROM v_org";
    private static final String ROLE_QUERY = "SELECT * FROM v_role";
    private static final String PERMISSION_QUERY = "SELECT * FROM v_perm";
    private static final String ROLE_PERMISSION_QUERY = "SELECT * FROM v_rp";
    private static final String USER_ORG_QUERY = "SELECT * FROM v_user_org";
    private static final String USERS_STARTED = "db.usersStarted";
    private static final String OLD = "2026-01-01T00:00:00Z";
    private static final String MID = "2026-02-01T00:00:00Z";
    private static final String NEW = "2026-03-01T00:00:00Z";

    // ============================== 逐页交出用户 ==============================

    @Test
    @DisplayName("5 个用户按 2/2/1 分三轮：辅助查询与 rolePermissionsRead 只在第一轮，后续轮次一句 SQL 都不发")
    void laterUserPagesNeverReReportRolePermissionsRead() {
        StubConnector connector = new StubConnector();
        connector.given(USER_QUERY,
                user("E1", "alice", NEW), user("E2", "bob", MID),
                user("E3", "carol", null), user("E4", "dave", null), user("E5", "erin", OLD));
        connector.given(ORG_QUERY, row("id", "D1", "dept_name", "研发部"));
        connector.given(ROLE_QUERY, row("id", "R1", "role_code", "FINANCE", "role_name", "财务"));
        connector.given(PERMISSION_QUERY, row("id", "P1", "perm_code", "user:read"));
        connector.given(ROLE_PERMISSION_QUERY, row("role_id", "R1", "perm_id", "P1", "effect", "ALLOW"));
        SourceConfig cfg = config(2, ROLE_PERMISSION_QUERY);

        int mark = connector.mark();
        PullResult first = connector.pullFull(cfg, null);
        assertEquals(List.of("E1", "E2"), ids(first), "第一轮只交出 pageSize 行");
        assertTrue(first.isRolePermissionsRead(), "第一轮真的执行了关系查询，引擎据此才会清掉上游已收回的绑定");
        assertEquals(1, first.safeOrgs().size());
        assertEquals(1, first.safeRoles().size());
        assertEquals(1, first.safePermissions().size());
        assertEquals(1, first.safeRolePermissions().size());
        assertEquals(6, first.getReadCount());
        assertTrue(first.isHasMore());
        assertEquals(NEW, first.getWatermark());
        assertEquals(List.of(ORG_QUERY, PERMISSION_QUERY, ROLE_QUERY, ROLE_PERMISSION_QUERY, USER_QUERY),
                connector.executedSince(mark), "五类辅助查询与第一页用户都在第一轮");
        assertEquals(Boolean.TRUE, first.getCursor().getState().get(USERS_STARTED));

        mark = connector.mark();
        PullResult second = connector.pullFull(cfg, persisted(first.getCursor()));
        assertEquals(List.of("E3", "E4"), ids(second));
        assertFalse(second.isRolePermissionsRead(),
                "后续用户页报 true，引擎会把第一轮刚绑好的角色权限清成零权限，而任务显示成功");
        assertTrue(second.safeOrgs().isEmpty());
        assertTrue(second.safeRoles().isEmpty());
        assertTrue(second.safePermissions().isEmpty());
        assertTrue(second.safeRolePermissions().isEmpty());
        assertTrue(second.isHasMore());
        assertEquals(NEW, second.getWatermark(), "本页一条时间戳都没有，水位不许被抹回去");
        assertEquals(List.of(), connector.executedSince(mark),
                "结果集还开着：后续轮次重新执行 SQL 就等于从第一行重读，前面的人会被落地两遍");

        mark = connector.mark();
        PullResult third = connector.pullFull(cfg, persisted(second.getCursor()));
        assertEquals(List.of("E5"), ids(third));
        assertFalse(third.isRolePermissionsRead());
        assertFalse(third.isHasMore(), "结果集读完那一轮才报「读完」");
        assertEquals(NEW, third.getWatermark(), "本页时间戳更旧，水位不许倒退");
        assertEquals(List.of(), connector.executedSince(mark));
        assertFalse(third.getCursor().getState().containsKey(USERS_STARTED), "用户读完就清掉阶段标记");
        assertEquals(1, connector.connections.size(), "六类查询与后续页共用一条连接");
        assertEquals(List.of(connector.connections.get(0)), connector.closed, "读完即收尾，连接不留到进程退出");
    }

    // ============================== 配了关系查询时用户不分页 ==============================

    @Test
    @DisplayName("配了用户组织关系查询：5 个用户一次交完，关系与它指向的用户必须在同一个 PullResult 里")
    void usersAreNotPaginatedWhenARelationQueryIsConfigured() {
        StubConnector connector = new StubConnector();
        connector.given(USER_QUERY,
                user("E1", "alice", NEW), user("E2", "bob", MID), user("E3", "carol", MID),
                user("E4", "dave", MID), user("E5", "erin", MID));
        connector.given(USER_ORG_QUERY,
                row("emp_id", "E1", "dept_id", "D1"), row("emp_id", "E2", "dept_id", "D1"),
                row("emp_id", "E3", "dept_id", "D2"), row("emp_id", "E4", "dept_id", "D2"),
                row("emp_id", "E5", "dept_id", "D3"));
        SourceConfig cfg = config(2, null);
        cfg.getConfig().put("userOrgQuery", USER_ORG_QUERY);

        PullResult result = connector.pullFull(cfg, null);

        assertEquals(List.of("E1", "E2", "E3", "E4", "E5"), ids(result),
                "pageSize=2 也要一次交完：分页会让第二页起的用户拿不到关系表给出的部门");
        assertFalse(result.isHasMore());
        assertEquals(5, result.safeUserOrgs().size());
        Set<String> landed = new LinkedHashSet<>(ids(result));
        for (SourceUserOrg relation : result.safeUserOrgs()) {
            assertTrue(landed.contains(relation.userKey()),
                    "引擎只把关系并到同一个 PullResult 里的用户上，关系指向的用户不在这一份结果里即等于这条归属丢失");
        }
        assertTrue(landed.contains("E4") && landed.contains("E5"),
                "若按 pageSize 分页，这两个人会落在第三页，而关系行只在第一轮交出");
        assertEquals(10, result.getReadCount());
        assertEquals(1, connector.connections.size());
        assertEquals(List.of(connector.connections.get(0)), connector.closed);
    }

    // ============================== 行数上限 ==============================

    @Test
    @DisplayName("每轮不超过 pageSize 行；maxRecords 命中即收尾，不再翻下一页")
    void perRoundRowsAndMaxRecordsAreBothHonoured() {
        StubConnector connector = new StubConnector();
        List<Map<String, Object>> rows = new ArrayList<>();
        for (int i = 1; i <= 10; i++) {
            rows.add(user("E" + i, "user" + i, MID));
        }
        connector.given(USER_QUERY, rows);
        SourceConfig cfg = config(3, null);
        cfg.getConfig().put("maxRecords", 4);

        PullResult first = connector.pullFull(cfg, null);
        assertEquals(List.of("E1", "E2", "E3"), ids(first));
        assertTrue(first.isHasMore());

        PullResult second = connector.pullFull(cfg, persisted(first.getCursor()));
        assertEquals(List.of("E4"), ids(second), "读到第 4 行就命中上限，这一轮只交出剩下的那一行");
        assertFalse(second.isHasMore());
        assertEquals(MID, second.getWatermark());
        assertFalse(second.getCursor().getState().containsKey(USERS_STARTED));
        assertEquals(List.of(connector.connections.get(0)), connector.closed, "截断也要收尾，不能把连接挂着");
    }

    // ============================== 被取消的任务留下的会话 ==============================

    @Test
    @DisplayName("上一个任务停在半路被取消：新任务第一轮丢弃旧会话，从第一行重读而不是接着上次那半路")
    void aNewJobRestartsFromTheFirstRowInsteadOfResumingTheAbandonedOne() {
        StubConnector connector = new StubConnector();
        connector.given(USER_QUERY,
                user("E1", "alice", NEW), user("E2", "bob", MID),
                user("E3", "carol", MID), user("E4", "dave", MID), user("E5", "erin", MID));
        connector.given(ROLE_PERMISSION_QUERY, row("role_id", "R1", "perm_id", "P1", "effect", "ALLOW"));
        SourceConfig cfg = config(2, ROLE_PERMISSION_QUERY);

        PullResult abandoned = connector.pullFull(cfg, null);
        assertEquals(List.of("E1", "E2"), ids(abandoned));
        assertTrue(abandoned.isHasMore(), "任务在这里被取消：引擎只是停止翻页，不会通知连接器");
        assertEquals(List.of(), connector.closed, "取消时会话还留在注册表里，这正是需要清扫与丢弃的原因");

        int mark = connector.mark();
        PullResult restarted = connector.pullFull(cfg, null);

        assertEquals(List.of("E1", "E2"), ids(restarted),
                "接着上次的中间位置读，前两个用户这一轮完全不会被同步，而删除判定却按「枚举完毕」生效");
        assertTrue(restarted.isRolePermissionsRead(), "新任务的第一轮要重新交出关系行");
        assertEquals(2, connector.connections.size(), "旧连接被丢弃，新任务另开一条");
        assertEquals(List.of(connector.connections.get(0)), connector.closed);
        assertTrue(connector.executedSince(mark).contains(USER_QUERY), "新任务重新执行用户查询，从第一行开始");
    }

    // ============================== 桩连接 ==============================

    /**
     * 桩连接器：把「SQL → 结果集行」的表喂给连接器，并记下真正执行过的每一句 SQL、开过与关过的连接。
     *
     * <p>与 {@code DatabaseConnectorInboundTest} 的桩同一套口径：没有对应条目的 SQL 返回空结果集，
     * 而不是抛异常——「这一类没配就不读」是正常路径。差别在于这里额外记录连接与执行次数，
     * 因为「后续轮次一句 SQL 都不发」正是分页靠存活结果集实现的证据。</p>
     */
    private static final class StubConnector extends DatabaseConnector {

        private final Map<String, List<Map<String, Object>>> rowsBySql = new LinkedHashMap<>();
        private final List<String> executed = new ArrayList<>();
        private final List<Connection> connections = new ArrayList<>();
        private final List<Connection> closed = new ArrayList<>();

        @SafeVarargs
        final void given(String sql, Map<String, Object>... rows) {
            rowsBySql.put(sql, List.of(rows));
        }

        final void given(String sql, List<Map<String, Object>> rows) {
            rowsBySql.put(sql, List.copyOf(rows));
        }

        int mark() {
            return executed.size();
        }

        List<String> executedSince(int mark) {
            return List.copyOf(executed.subList(mark, executed.size()));
        }

        @Override
        protected Connection openConnection(SourceConfig cfg) {
            Connection connection = mock(Connection.class);
            connections.add(connection);
            try {
                doAnswer(invocation -> {
                    closed.add(connection);
                    return null;
                }).when(connection).close();
                Statement statement = mock(Statement.class);
                when(connection.createStatement()).thenReturn(statement);
                when(statement.executeQuery(anyString())).thenAnswer(invocation -> {
                    String sql = invocation.getArgument(0);
                    executed.add(sql);
                    // resultSet 自己也要打桩，必须先建完再返回：留在 when(...) 的参数位上会撞进
                    // 一次未完成的打桩，Mockito 报 UnfinishedStubbingException
                    return resultSet(rowsBySql.getOrDefault(sql, List.of()));
                });
                when(connection.prepareStatement(anyString())).thenAnswer(invocation -> {
                    String sql = invocation.getArgument(0);
                    executed.add(sql);
                    ResultSet rs = resultSet(rowsBySql.getOrDefault(sql, List.of()));
                    PreparedStatement prepared = mock(PreparedStatement.class);
                    when(prepared.executeQuery()).thenReturn(rs);
                    return prepared;
                });
            } catch (SQLException e) {
                throw new IllegalStateException(e);
            }
            return connection;
        }
    }

    /**
     * 按列序号取值的一行行结果集；列名取各行键的并集，保持首次出现的顺序。
     *
     * <p>游标是<b>有状态</b>的：{@code next()} 一直往前走，正是「结果集活过页边界」这件事的载体。
     * 每轮新建一个结果集就会从头重读，断言并集无重无漏即可当场抓住。</p>
     */
    private static ResultSet resultSet(List<Map<String, Object>> rows) throws SQLException {
        List<String> columns = new ArrayList<>();
        for (Map<String, Object> row : rows) {
            for (String key : row.keySet()) {
                if (!columns.contains(key)) {
                    columns.add(key);
                }
            }
        }
        ResultSet rs = mock(ResultSet.class);
        ResultSetMetaData meta = mock(ResultSetMetaData.class);
        when(rs.getMetaData()).thenReturn(meta);
        when(meta.getColumnCount()).thenReturn(columns.size());
        for (int i = 0; i < columns.size(); i++) {
            when(meta.getColumnLabel(i + 1)).thenReturn(columns.get(i));
        }
        AtomicInteger cursor = new AtomicInteger(-1);
        when(rs.next()).thenAnswer(invocation -> cursor.incrementAndGet() < rows.size());
        when(rs.getObject(anyInt())).thenAnswer(invocation -> {
            int index = invocation.getArgument(0);
            int row = cursor.get();
            if (row < 0 || row >= rows.size()) {
                return null;
            }
            return rows.get(row).get(columns.get(index - 1));
        });
        return rs;
    }

    // ============================== 夹具 ==============================

    private static Map<String, Object> row(Object... nameThenValue) {
        Map<String, Object> row = new LinkedHashMap<>();
        for (int i = 0; i < nameThenValue.length; i += 2) {
            row.put(String.valueOf(nameThenValue[i]), nameThenValue[i + 1]);
        }
        return row;
    }

    private static Map<String, Object> user(String externalId, String username, String lastModified) {
        Map<String, Object> row = row("employee_no", externalId, "login_name", username);
        if (lastModified != null) {
            row.put("updated_at", lastModified);
        }
        return row;
    }

    /** 走历史键那条路径：本类关注的是分页与轮次形状，不是统一块的列映射。 */
    private static SourceConfig config(int pageSize, String rolePermissionQuery) {
        Map<String, Object> config = new LinkedHashMap<>();
        config.put("userQuery", USER_QUERY);
        config.put("orgQuery", ORG_QUERY);
        config.put("roleQuery", ROLE_QUERY);
        config.put("permissionQuery", PERMISSION_QUERY);
        if (rolePermissionQuery != null) {
            config.put("rolePermissionQuery", rolePermissionQuery);
        }
        config.put("pageSize", pageSize);
        return SourceConfig.builder()
                .sourceId(7L)
                .tenantId(1L)
                .type(DatabaseConnector.TYPE_DATABASE)
                .config(config)
                .build();
    }

    private static List<String> ids(PullResult result) {
        List<String> ids = new ArrayList<>();
        for (SourceUser user : result.safeUsers()) {
            ids.add(user.getExternalId());
        }
        return ids;
    }

    /** 模拟游标被持久化后再读回来：阶段标记必须原样存活，否则后续轮次会被当成第一轮重跑辅助查询。 */
    private static PullCursor persisted(PullCursor cursor) {
        PullCursor revived = JsonUtils.parse(JsonUtils.toJson(cursor), PullCursor.class);
        assertNotNull(revived, "游标必须能原样序列化再读回，续跑那一轮拿到的就是这一份");
        return revived;
    }
}