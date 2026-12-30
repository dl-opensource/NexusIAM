package com.nexusiam.sync.connector;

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
import java.util.List;
import java.util.Map;
import java.util.concurrent.atomic.AtomicInteger;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.ArgumentMatchers.anyInt;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.when;

/**
 * 入站读取路径的测试：从 {@code config.objects} 一直到六类归一化对象。
 *
 * <p>{@code openConnection} 是 {@code protected}，用一个桩连接即可驱动整条路径
 * （{@code pull} 需要一条真连接，而服务端 classpath 上没有内存库）。
 * 覆盖五类会静默出错的情形：</p>
 * <ul>
 *   <li><b>身份兜底的层级</b>：编码兜底只在「{@code externalId} 这一列没映射」时生效。
 *       行级兜底会让同一张表混着两套身份口径，匹配不上就再建一个重复角色，多出的授权没有报错；</li>
 *   <li><b>存量配置的行为不变</b> —— 历史键那条路径永远把内置候选的全部字段放进列映射，
 *       因此兜底不该对它生效；</li>
 *   <li><b>下拉里给了、后端却没读的字段</b>：{@code parentCode} 若只写出站，
 *       管理员按下拉选了它，整棵组织树就都挂到根上；</li>
 *   <li><b>关系两端缺一即跳过</b>，以及 {@code rolePermissionsRead} 这个能力位 ——
 *       引擎靠它区分「没配关系查询」与「源里一条关系都没有」，判错就会把租户的全部角色清空成零权限；</li>
 *   <li><b>同一份映射能否真的读出值</b>：取不到值不报错而是静默丢弃。{@code uuid} 读不回来时
 *       客户方存下的回指键永远对不上；客户库把列名统一成大写时，
 *       只按精确名取值会让整批角色因为缺 {@code code} 被跳过。</li>
 * </ul>
 */
class DatabaseConnectorInboundTest {

    private static final String USER_QUERY = "SELECT * FROM v_user";

    /**
     * 桩连接器：把「SQL → 结果集行」的表喂给连接器，并记下真正执行过的每一句 SQL。
     *
     * <p>没有对应条目的 SQL 返回一个空结果集，而不是抛异常 —— 「这一类没配就不读」是正常路径，
     * 让桩对未预期的语句报错会把「刻意不配」与「配错了」混成一件事。</p>
     */
    private static final class StubConnector extends DatabaseConnector {

        private final Map<String, List<Map<String, Object>>> rowsBySql = new LinkedHashMap<>();
        private final List<String> executed = new ArrayList<>();

        @SafeVarargs
        final void given(String sql, Map<String, Object>... rows) {
            rowsBySql.put(sql, List.of(rows));
        }

        List<String> executed() {
            return List.copyOf(executed);
        }

        @Override
        protected Connection openConnection(SourceConfig cfg) {
            Connection connection = mock(Connection.class);
            try {
                Statement statement = mock(Statement.class);
                when(connection.createStatement()).thenReturn(statement);
                when(statement.executeQuery(anyString())).thenAnswer(invocation -> {
                    String sql = invocation.getArgument(0);
                    executed.add(sql);
                    // resultSet 自己也要打桩，必须先建完再返回：留在 when(...) 的参数位上会撞进
                    // 一次未完成的打桩，Mockito 报 UnfinishedStubbingException
                    ResultSet rs = resultSet(rowsBySql.getOrDefault(sql, List.of()));
                    return rs;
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

    /** 按列序号取值的一行行结果集；列名取各行键的并集，保持首次出现的顺序。 */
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

    private static Map<String, Object> row(Object... nameThenValue) {
        Map<String, Object> row = new LinkedHashMap<>();
        for (int i = 0; i < nameThenValue.length; i += 2) {
            row.put(String.valueOf(nameThenValue[i]), nameThenValue[i + 1]);
        }
        return row;
    }

    private static Map<String, Object> block(String table, Object key, Map<String, String> mapping) {
        Map<String, Object> block = new LinkedHashMap<>();
        block.put("table", table);
        block.put("primaryKeyColumn", key);
        block.put("columnMapping", new LinkedHashMap<String, Object>(mapping));
        return block;
    }

    private static Map<String, String> mapping(String... fieldThenColumn) {
        Map<String, String> mapping = new LinkedHashMap<>();
        for (int i = 0; i < fieldThenColumn.length; i += 2) {
            mapping.put(fieldThenColumn[i], fieldThenColumn[i + 1]);
        }
        return mapping;
    }

    /** 用户这一类是必填的读取来源，因此每个夹具都带上它；关注其它对象时让它返回零行。 */
    private static SourceConfig config(Map<String, Object> objects) {
        Map<String, Object> config = new LinkedHashMap<>();
        config.put("userQuery", USER_QUERY);
        if (objects != null) {
            config.put(ObjectSyncConfig.KEY_OBJECTS, objects);
        }
        return sourceConfig(config);
    }

    /** 整份配置原样交给连接器，用于「只有历史键、没有 objects」那类存量写法。 */
    private static SourceConfig sourceConfig(Map<String, Object> config) {
        return SourceConfig.builder()
                .sourceId(7L)
                .tenantId(1L)
                .type(DatabaseConnector.TYPE_DATABASE)
                .config(config)
                .build();
    }

    private static Map<String, Object> objects(String objectType, Map<String, Object> block) {
        Map<String, Object> objects = new LinkedHashMap<>();
        objects.put(objectType, block);
        return objects;
    }

    // ============================== 身份兜底 ==============================

    @Test
    @DisplayName("角色块只映射编码时：拿编码当外部标识，SELECT 由表名与映射自动生成")
    void roleWithoutAnExternalIdColumnFallsBackToTheCode() {
        StubConnector connector = new StubConnector();
        connector.given("SELECT role_key, role_name FROM ext_role",
                row("role_key", "FINANCE", "role_name", "财务"));
        Map<String, Object> objects = objects(SyncConstants.OBJECT_ROLE,
                block("ext_role", "role_key", mapping("code", "role_key", "name", "role_name")));

        PullResult result = connector.pullFull(config(objects), null);

        assertEquals(1, result.getRoles().size());
        SourceRole role = result.getRoles().get(0);
        assertEquals("FINANCE", role.getCode());
        assertEquals("FINANCE", role.getExternalId(),
                "客户方的角色表只有一列自然键时，用编码当外部标识是如实的：三个 upsertFromSource 本来就带 code 兜底");
        assertEquals("财务", role.getName());
        assertTrue(connector.executed().contains("SELECT role_key, role_name FROM ext_role"),
                connector.executed().toString());
    }

    @Test
    @DisplayName("权限点同样退回用编码，缺编码的行仍然整行跳过")
    void permissionFallsBackToTheCodeButNeverInventsOne() {
        StubConnector connector = new StubConnector();
        connector.given("SELECT perm_code FROM ext_perm",
                row("perm_code", "user:read"), row("perm_code", "  "));
        Map<String, Object> objects = objects(SyncConstants.OBJECT_PERMISSION,
                block("ext_perm", "perm_code", mapping("code", "perm_code")));

        PullResult result = connector.pullFull(config(objects), null);

        assertEquals(1, result.getPermissions().size(), "编码是权限点的全部身份，空编码的行不许拿主键兜出来");
        assertEquals("user:read", result.getPermissions().get(0).getExternalId());
    }

    @Test
    @DisplayName("映射了外部标识列、但某一行取不到值：整行跳过，不退回到编码")
    void mappedButBlankExternalIdSkipsTheRowInsteadOfFallingBack() {
        StubConnector connector = new StubConnector();
        connector.given("SELECT ext_id, role_key, role_name FROM ext_role",
                row("ext_id", "   ", "role_key", "FINANCE", "role_name", "财务"),
                row("ext_id", "E2", "role_key", "AUDIT", "role_name", "审计"));
        Map<String, Object> objects = objects(SyncConstants.OBJECT_ROLE,
                block("ext_role", "ext_id",
                        mapping("externalId", "ext_id", "code", "role_key", "name", "role_name")));

        PullResult result = connector.pullFull(config(objects), null);

        assertEquals(1, result.getRoles().size(),
                "行级兜底会让同一张表混着两套身份口径：这一轮按标识匹配、下一轮按编码匹配，匹配不上就再建一个影子角色");
        assertEquals("E2", result.getRoles().get(0).getExternalId());
    }

    @Test
    @DisplayName("历史键那条路径不受兜底影响：存量配置的行为一字未改")
    void legacyColumnMappingNeverFallsBackToTheCode() {
        StubConnector connector = new StubConnector();
        connector.given("SELECT * FROM sys_role",
                row("role_code", "FINANCE", "role_name", "财务"),
                row("id", 9, "role_code", "AUDIT", "role_name", "审计"));
        Map<String, Object> legacyConfig = new LinkedHashMap<>();
        legacyConfig.put("userQuery", USER_QUERY);
        legacyConfig.put("roleQuery", "SELECT * FROM sys_role");

        PullResult result = connector.pullFull(sourceConfig(legacyConfig), null);

        assertEquals(1, result.getRoles().size());
        assertEquals("9", result.getRoles().get(0).getExternalId(),
                "内置候选列一直在 columns 里，因此兜底不生效；没有 id 列的那一行仍被跳过");
        assertEquals("AUDIT", result.getRoles().get(0).getCode());
    }

    // ============================== 组织树 ==============================

    @Test
    @DisplayName("上级组织既认 ID 列也认编码列，两列都映射时以 ID 列为准")
    void orgReadsItsParentFromEitherTheIdColumnOrTheCodeColumn() {
        StubConnector connector = new StubConnector();
        connector.given("SELECT dept_no, dept_name, parent_no FROM ext_org",
                row("dept_no", "D2", "dept_name", "研发部", "parent_no", "D1"));
        Map<String, Object> byCode = objects(SyncConstants.OBJECT_ORG, block("ext_org", "dept_no",
                mapping("code", "dept_no", "name", "dept_name", "parentCode", "parent_no")));

        PullResult result = connector.pullFull(config(byCode), null);

        assertEquals(1, result.getOrgs().size());
        SourceOrg org = result.getOrgs().get(0);
        assertEquals("D1", org.getParentExternalId(),
                "只读 parentExternalId 的话，管理员按下拉选了 parentCode，整棵树都会挂到根上");
        assertEquals("D2", org.getExternalId(), "组织的外部标识同样可以退回用编码");
        assertEquals("D2", org.getCode());

        StubConnector both = new StubConnector();
        both.given("SELECT dept_no, dept_name, parent_id, parent_no FROM ext_org",
                row("dept_no", "D2", "dept_name", "研发部", "parent_id", "PID", "parent_no", "D1"));
        PullResult preferred = both.pullFull(config(objects(SyncConstants.OBJECT_ORG,
                block("ext_org", "dept_no", mapping("code", "dept_no", "name", "dept_name",
                        "parentExternalId", "parent_id", "parentCode", "parent_no")))), null);

        assertEquals("PID", preferred.getOrgs().get(0).getParentExternalId());
    }

    @Test
    @DisplayName("自引用与 0 都按无父处理，否则拓扑排序会判定成环")
    void selfReferencingOrgIsTreatedAsRoot() {
        StubConnector connector = new StubConnector();
        connector.given("SELECT dept_no, dept_name, parent_no FROM ext_org",
                row("dept_no", "D1", "dept_name", "总部", "parent_no", "D1"),
                row("dept_no", "D2", "dept_name", "研发部", "parent_no", "0"));
        Map<String, Object> objects = objects(SyncConstants.OBJECT_ORG, block("ext_org", "dept_no",
                mapping("code", "dept_no", "name", "dept_name", "parentCode", "parent_no")));

        PullResult result = connector.pullFull(config(objects), null);

        assertEquals(2, result.getOrgs().size());
        assertNull(result.getOrgs().get(0).getParentExternalId());
        assertNull(result.getOrgs().get(1).getParentExternalId());
    }

    // ============================== 用户组织关系 ==============================

    @Test
    @DisplayName("关系行带上主组织标记与职务；空值与读不懂的值一律按兼职处理")
    void userOrgRelationsCarryThePrimaryFlag() {
        StubConnector connector = new StubConnector();
        connector.given("SELECT emp_id, dept_no, is_main, title FROM ext_user_org",
                row("emp_id", "u1", "dept_no", "D1", "is_main", "1", "title", "工程师"),
                row("emp_id", "u1", "dept_no", "D2", "is_main", "0", "title", null),
                row("emp_id", "u2", "dept_no", "D3", "is_main", null, "title", null),
                row("emp_id", "u3", "dept_no", "D4", "is_main", "是", "title", null),
                row("emp_id", "u4", "dept_no", "D5", "is_main", "随便什么", "title", null));
        Map<String, Object> objects = objects(SyncConstants.OBJECT_USER_ORG,
                block("ext_user_org", List.of("emp_id", "dept_no"),
                        mapping("username", "emp_id", "orgCode", "dept_no",
                                "primaryFlag", "is_main", "jobTitle", "title")));

        PullResult result = connector.pullFull(config(objects), null);

        assertEquals(5, result.getUserOrgs().size());
        List<SourceUserOrg> relations = result.getUserOrgs();
        assertTrue(relations.get(0).isPrimary());
        assertEquals("工程师", relations.get(0).getJobTitle());
        assertEquals("u1", relations.get(0).userKey(), "只映射了 username 时用户键退回用用户名");
        assertEquals("D1", relations.get(0).orgKey(), "组织侧同理退回用编码");
        assertFalse(relations.get(1).isPrimary());
        assertFalse(relations.get(2).isPrimary(), "空值按兼职：误判成主组织会直接改写用户的主部门归属");
        assertTrue(relations.get(3).isPrimary());
        assertFalse(relations.get(4).isPrimary(), "读不懂的值同样按兼职，不猜");
    }

    @Test
    @DisplayName("关系行缺任一端标识就跳过，不占行数配额也不抛异常")
    void relationRowsWithAMissingEndAreSkipped() {
        StubConnector connector = new StubConnector();
        connector.given("SELECT emp_id, dept_no FROM ext_user_org",
                row("emp_id", "u1", "dept_no", "D1"),
                row("emp_id", null, "dept_no", "D2"),
                row("emp_id", "u3", "dept_no", "   "));
        Map<String, Object> objects = objects(SyncConstants.OBJECT_USER_ORG,
                block("ext_user_org", List.of("emp_id", "dept_no"),
                        mapping("username", "emp_id", "orgCode", "dept_no")));

        PullResult result = connector.pullFull(config(objects), null);

        assertEquals(1, result.getUserOrgs().size());
        assertEquals("u1 -> D1", result.getUserOrgs().get(0).label());
    }

    // ============================== 角色权限关系与能力位 ==============================

    @Test
    @DisplayName("配了关系查询时 rolePermissionsRead 为真：引擎据此才会清掉上游已收回的绑定")
    void rolePermissionsReadIsTrueOnlyWhenTheRelationQueryIsConfigured() {
        StubConnector configured = new StubConnector();
        configured.given("SELECT role_key, perm_code, effect FROM ext_rp",
                row("role_key", "FINANCE", "perm_code", "user:read", "effect", "ALLOW"),
                row("role_key", "FINANCE", "perm_code", "user:write", "effect", "DENY"),
                row("role_key", null, "perm_code", "user:read", "effect", null));
        Map<String, Object> objects = objects(SyncConstants.OBJECT_ROLE_PERMISSION,
                block("ext_rp", List.of("role_key", "perm_code"),
                        mapping("roleExternalId", "role_key", "permissionExternalId", "perm_code",
                                "effect", "effect")));

        PullResult result = configured.pullFull(config(objects), null);

        assertTrue(result.isRolePermissionsRead());
        assertEquals(2, result.getRolePermissions().size(), "缺任一端的那一行被跳过");
        assertEquals("ALLOW", result.getRolePermissions().get(0).getEffect());
        assertEquals("DENY", result.getRolePermissions().get(1).getEffect(),
                "连接器不改写 DENY：那是同步期的事实，由引擎记一条 SKIP 明细说明它永不生效");

        StubConnector absent = new StubConnector();
        assertFalse(absent.pullFull(config(null), null).isRolePermissionsRead(),
                "没配关系查询时必须为假，否则「没配」会被当成「源里一条关系都没有」，把租户的全部角色清空成零权限");
    }

    // ============================== 两处读取来源的优先级 ==============================

    @Test
    @DisplayName("块与历史键同时给出时以块为准，历史键那句根本不会被执行")
    void unifiedBlockWinsOverTheLegacyQuery() {
        StubConnector connector = new StubConnector();
        connector.given("SELECT login_name, mail FROM ext_user",
                row("login_name", "alice", "mail", "alice@example.com"));
        Map<String, Object> config = new LinkedHashMap<>();
        config.put("userQuery", "SELECT * FROM v_legacy_user");
        Map<String, Object> objects = new LinkedHashMap<>();
        objects.put(SyncConstants.OBJECT_USER, block("ext_user", "login_name",
                mapping("username", "login_name", "email", "mail")));
        config.put(ObjectSyncConfig.KEY_OBJECTS, objects);

        PullResult result = connector.pullFull(sourceConfig(config), null);

        assertEquals(1, result.getUsers().size());
        assertEquals("alice", result.getUsers().get(0).getUsername());
        assertEquals("alice", result.getUsers().get(0).getExternalId(), "用户没有稳定外部 ID 时用用户名兜底");
        assertTrue(connector.executed().contains("SELECT login_name, mail FROM ext_user"),
                connector.executed().toString());
        assertFalse(connector.executed().contains("SELECT * FROM v_legacy_user"),
                "修改的是不生效的那一份是这类双写配置最难定位的现象，所以历史键那句必须完全不发出");
    }

    @Test
    @DisplayName("块给出的映射不再叠加内置候选列名：没映射的列留在 rawAttributes，不会被读进字段")
    void unifiedMappingDoesNotMergeBuiltInCandidates() {
        StubConnector connector = new StubConnector();
        connector.given("SELECT * FROM sys_role",
                row("role_key", "FINANCE", "role_name", "财务", "risk_level", "HIGH"));
        Map<String, Object> block = new LinkedHashMap<>();
        block.put("sourceQuery", "SELECT * FROM sys_role");
        block.put("columnMapping", mapping("code", "role_key", "name", "role_name"));

        PullResult result = connector.pullFull(config(objects(SyncConstants.OBJECT_ROLE, block)), null);

        SourceRole role = result.getRoles().get(0);
        assertNull(role.getRiskLevel(),
                "risk_level 是内置候选列名之一，叠加候选会让管理员没配过的列被读进来");
        assertEquals("HIGH", role.safeRawAttributes().get("risk_level"),
                "这一列确实在结果集里 —— 上面那条 null 因此才是「没叠加候选」的证据，而不是「完全没读到」");
    }

    // ============================== 列名与取值 ==============================

    @Test
    @DisplayName("uuid 从统一块那一份映射读回来：写出去与读进来是同一个键")
    void uuidIsReadBackThroughTheSameMapping() {
        StubConnector connector = new StubConnector();
        connector.given("SELECT emp_no, login_name, user_uuid FROM ext_user",
                row("emp_no", "E1", "login_name", "alice", "user_uuid", "0f1e2d3c4b5a69788796a5b4c3d2e1f0"));
        Map<String, Object> objects = objects(SyncConstants.OBJECT_USER,
                block("ext_user", "emp_no", mapping("externalId", "emp_no", "username", "login_name",
                        "uuid", "user_uuid")));

        PullResult result = connector.pullFull(config(objects), null);

        assertEquals(1, result.getUsers().size());
        assertEquals("0f1e2d3c4b5a69788796a5b4c3d2e1f0", result.getUsers().get(0).getUuid(),
                "uuid 一度是只出站的字段：推得出去、读不回来，客户方存下的那个回指键就永远对不上");
        assertTrue(connector.executed().contains("SELECT emp_no, login_name, user_uuid FROM ext_user"),
                connector.executed().toString());
    }

    @Test
    @DisplayName("结果集列名与映射写法不一致时仍取到值：先忽略大小写，再忽略下划线与中划线")
    void columnLookupSurvivesADifferentSpelling() {
        StubConnector upper = new StubConnector();
        upper.given("SELECT * FROM SYS_ROLE", row("ROLE_KEY", "FINANCE", "ROLE_NAME", "财务"));
        Map<String, Object> byCase = new LinkedHashMap<>();
        byCase.put("sourceQuery", "SELECT * FROM SYS_ROLE");
        byCase.put("columnMapping", mapping("code", "role_key", "name", "role_name"));

        PullResult cased = upper.pullFull(config(objects(SyncConstants.OBJECT_ROLE, byCase)), null);

        assertEquals(1, cased.getRoles().size());
        assertEquals("FINANCE", cased.getRoles().get(0).getCode(),
                "客户方的库把列名统一成大写是常态，只按精确名取值会让整批角色因为缺 code 被跳过");
        assertEquals("财务", cased.getRoles().get(0).getName());

        StubConnector renamed = new StubConnector();
        renamed.given("SELECT * FROM SYS_ROLE", row("rolekey", "FINANCE"));
        Map<String, Object> bySeparator = new LinkedHashMap<>();
        bySeparator.put("sourceQuery", "SELECT * FROM SYS_ROLE");
        bySeparator.put("columnMapping", mapping("code", "role_key"));

        PullResult compacted = renamed.pullFull(config(objects(SyncConstants.OBJECT_ROLE, bySeparator)), null);

        assertEquals(1, compacted.getRoles().size());
        assertEquals("FINANCE", compacted.getRoles().get(0).getCode(),
                "第三级匹配忽略下划线/中划线差异，所以 role_key 也认得 rolekey 这一列");
    }

    // ============================== 读取计数 ==============================

    @Test
    @DisplayName("readCount 把六类都算进去，关系表也算一行")
    void readCountAccountsForEveryObjectType() {
        StubConnector connector = new StubConnector();
        connector.given("SELECT login_name FROM ext_user", row("login_name", "alice"));
        connector.given("SELECT dept_no, dept_name FROM ext_org", row("dept_no", "D1", "dept_name", "总部"));
        connector.given("SELECT emp_id, dept_no FROM ext_user_org", row("emp_id", "alice", "dept_no", "D1"));
        connector.given("SELECT perm_code FROM ext_perm", row("perm_code", "user:read"));
        connector.given("SELECT role_key FROM ext_role", row("role_key", "FINANCE"));
        connector.given("SELECT role_key, perm_code FROM ext_rp",
                row("role_key", "FINANCE", "perm_code", "user:read"));
        Map<String, Object> objects = new LinkedHashMap<>();
        objects.put(SyncConstants.OBJECT_ORG, block("ext_org", "dept_no",
                mapping("code", "dept_no", "name", "dept_name")));
        objects.put(SyncConstants.OBJECT_USER, block("ext_user", "login_name",
                mapping("username", "login_name")));
        objects.put(SyncConstants.OBJECT_USER_ORG, block("ext_user_org", List.of("emp_id", "dept_no"),
                mapping("username", "emp_id", "orgCode", "dept_no")));
        objects.put(SyncConstants.OBJECT_PERMISSION, block("ext_perm", "perm_code",
                mapping("code", "perm_code")));
        objects.put(SyncConstants.OBJECT_ROLE, block("ext_role", "role_key", mapping("code", "role_key")));
        objects.put(SyncConstants.OBJECT_ROLE_PERMISSION, block("ext_rp", List.of("role_key", "perm_code"),
                mapping("roleExternalId", "role_key", "permissionExternalId", "perm_code")));

        PullResult result = connector.pullFull(config(objects), null);

        assertEquals(6, result.getReadCount(),
                "六类各一行；关系行也要计入，否则「读得出来但落不下去」的告警看不出规模");
        assertEquals(1, result.getUsers().size());
        assertEquals(1, result.getOrgs().size());
        assertEquals(1, result.getUserOrgs().size());
        assertEquals(1, result.getPermissions().size());
        assertEquals(1, result.getRoles().size());
        assertEquals(1, result.getRolePermissions().size());
    }
}
