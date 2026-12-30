package com.nexusiam.sync.connector;

import com.nexusiam.sync.SyncConstants;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.util.LinkedHashMap;
import java.util.Map;
import java.util.Set;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * {@code DatabaseConnector.pushableObjectTypes}：这份配置下究竟能往外部库写哪几类对象。
 *
 * <p>引擎按它决定跑哪几个出站阶段，所以「返回一个空集」与「抛异常」是两件完全不同的事：
 * 空集会让 {@code reversePushEnabled = true} 的身份源跑出一轮「成功推送 0 行」的空作业，
 * 日志全绿，管理员以为在同步（{@link #nothingWritableIsAnErrorNotAnEmptySet}）。</p>
 *
 * <p>另一头也不能过头：只配了 {@code sourceQuery} 的块是<b>入站专用</b>的，
 * 它不该被算成可写，也不该因为它不可写就把整份配置判死
 * （{@link #anInboundOnlyBlockIsNotWritable}）。</p>
 */
class DatabaseConnectorPushableTest {

    private final DatabaseConnector connector = new DatabaseConnector();

    @Test
    @DisplayName("配了几块可写的就报几类，顺序按 OBJECT_TYPES")
    void everyWritableBlockIsReported() {
        Map<String, Object> objects = new LinkedHashMap<>();
        objects.put(SyncConstants.OBJECT_ROLE,
                block("ext_role", "role_code", mapping("code", "role_code", "name", "role_name")));
        objects.put(SyncConstants.OBJECT_USER,
                block("ext_user", "login_name", mapping("username", "login_name", "email", "mail")));

        Set<String> types = connector.pushableObjectTypes(config(objects, null));

        assertEquals(Set.of(SyncConstants.OBJECT_USER, SyncConstants.OBJECT_ROLE), types);
    }

    @Test
    @DisplayName("只配了 sourceQuery 的块是入站专用的：不算可写，也不因此把整份配置判死")
    void anInboundOnlyBlockIsNotWritable() {
        Map<String, Object> objects = new LinkedHashMap<>();
        objects.put(SyncConstants.OBJECT_ORG, inboundOnly("SELECT org_code, org_name FROM ext_org",
                mapping("code", "org_code", "name", "org_name")));
        objects.put(SyncConstants.OBJECT_ROLE,
                block("ext_role", "role_code", mapping("code", "role_code", "name", "role_name")));

        Set<String> types = connector.pushableObjectTypes(config(objects, null));

        assertEquals(Set.of(SyncConstants.OBJECT_ROLE), types,
                "组织那块只读，把它算成可写会让出站阶段拼不出一条 UPSERT");
    }

    @Test
    @DisplayName("reversePushConfig 里那五个平铺用户推送键已经不再生效：光有它们，一块可写的都没有")
    void theRemovedFlatPushKeysNoLongerMakeUsersWritable() {
        Map<String, Object> push = new LinkedHashMap<>();
        push.put("table", "ext_user");
        push.put("primaryKeyColumn", "login_name");
        push.put("columnMapping", mapping("username", "login_name"));

        ConnectorException e = assertThrows(ConnectorException.class,
                () -> connector.pushableObjectTypes(config(null, push)));
        assertTrue(e.getMessage().contains("没有任何可写的对象配置"), e.getMessage());
        // 报错要把管理员指到唯一那个来源上，否则他会继续在 reversePushConfig 里补键
        assertTrue(e.getMessage().contains(ObjectSyncConfig.KEY_OBJECTS), e.getMessage());
    }

    @Test
    @DisplayName("一块可写的都没有：抛异常，不是返回空集")
    void nothingWritableIsAnErrorNotAnEmptySet() {
        ConnectorException e = assertThrows(ConnectorException.class,
                () -> connector.pushableObjectTypes(config(new LinkedHashMap<>(), null)));

        assertTrue(e.getMessage().contains("没有任何可写的对象配置"), e.getMessage());
        assertTrue(e.getMessage().contains(ObjectSyncConfig.KEY_TABLE), e.getMessage());
        assertTrue(e.getMessage().contains(ObjectSyncConfig.KEY_PRIMARY_KEY_COLUMN), e.getMessage());
    }

    @Test
    @DisplayName("objects 配置本身不合法时翻成 ConnectorException：原始 IllegalArgumentException 到不了控制台")
    void anInvalidObjectsDocumentIsTranslated() {
        Map<String, Object> objects = new LinkedHashMap<>();
        objects.put(SyncConstants.OBJECT_ROLE, block("ext_role", "role_code", mapping("nickname", "role_code")));

        ConnectorException e = assertThrows(ConnectorException.class,
                () -> connector.pushableObjectTypes(config(objects, null)));
        assertTrue(e.getMessage().contains("配置不合法"), e.getMessage());
        assertTrue(e.getMessage().contains("词表外"), e.getMessage());
    }

    // ============================== 夹具 ==============================

    private static SourceConfig config(Map<String, Object> objects, Map<String, Object> push) {
        Map<String, Object> config = new LinkedHashMap<>();
        config.put("url", "jdbc:mysql://db.internal:3306/hr");
        if (objects != null) {
            config.put(ObjectSyncConfig.KEY_OBJECTS, objects);
        }
        return SourceConfig.builder()
                .sourceId(42L)
                .tenantId(7L)
                .type(DatabaseConnector.TYPE_DATABASE)
                .config(config)
                .reversePushConfig(push)
                .build();
    }

    private static Map<String, Object> block(String table, String primaryKeyColumn,
                                             Map<String, String> columnMapping) {
        Map<String, Object> block = new LinkedHashMap<>();
        block.put(ObjectSyncConfig.KEY_TABLE, table);
        block.put(ObjectSyncConfig.KEY_PRIMARY_KEY_COLUMN, primaryKeyColumn);
        block.put(ObjectSyncConfig.KEY_COLUMN_MAPPING, columnMapping);
        return block;
    }

    /** 入站专用块：没有表名，因此 {@code canWrite()} 为假。 */
    private static Map<String, Object> inboundOnly(String sourceQuery, Map<String, String> columnMapping) {
        Map<String, Object> block = new LinkedHashMap<>();
        block.put(ObjectSyncConfig.KEY_SOURCE_QUERY, sourceQuery);
        block.put(ObjectSyncConfig.KEY_COLUMN_MAPPING, columnMapping);
        return block;
    }

    /** 顺序敏感的断言要用 LinkedHashMap：{@code Map.of} 的遍历顺序随 JVM 变化。 */
    private static Map<String, String> mapping(String... fieldThenColumn) {
        Map<String, String> mapping = new LinkedHashMap<>();
        for (int i = 0; i + 1 < fieldThenColumn.length; i += 2) {
            mapping.put(fieldThenColumn[i], fieldThenColumn[i + 1]);
        }
        return mapping;
    }
}
