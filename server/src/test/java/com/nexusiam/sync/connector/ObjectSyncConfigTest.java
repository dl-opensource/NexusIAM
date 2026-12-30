package com.nexusiam.sync.connector;

import com.nexusiam.sync.SyncConstants;
import com.nexusiam.sync.outbound.OutboundFields;
import com.nexusiam.sync.outbound.OutboundObject;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * 统一同步配置块与出站推送计划的单元测试。
 *
 * <p>这两个类是入站与出站共用的基础：解析与校验只有一份（{@link ObjectSyncConfig}），
 * 计划层只负责拼 SQL（{@link DatabaseObjectPushPlan}）。这里覆盖五类会静默出错的情形 ——
 * 词表外的字段名、重复的目标列、缺主键列导致的每轮插重复行、两种方言的占位符个数，
 * 以及入站定位字段缺失时「同步成功、计数全 0」的静默现象。</p>
 */
class ObjectSyncConfigTest {

    private static final String ORG = SyncConstants.OBJECT_ORG;
    private static final String PERMISSION = SyncConstants.OBJECT_PERMISSION;
    private static final String ROLE = SyncConstants.OBJECT_ROLE;
    private static final String ROLE_PERMISSION = SyncConstants.OBJECT_ROLE_PERMISSION;
    private static final String USER = SyncConstants.OBJECT_USER;
    private static final String USER_ORG = SyncConstants.OBJECT_USER_ORG;

    /**
     * 有序的列映射。
     *
     * <p>不能用 {@code Map.of}：它的迭代顺序未定义，而列映射的顺序会直接决定
     * {@code selectColumns()} 与 UPSERT 的占位符顺序 —— 拿它做夹具会让断言随机红。</p>
     */
    private static Map<String, String> mapping(String... fieldThenColumn) {
        Map<String, String> mapping = new LinkedHashMap<>();
        for (int i = 0; i < fieldThenColumn.length; i += 2) {
            mapping.put(fieldThenColumn[i], fieldThenColumn[i + 1]);
        }
        return mapping;
    }

    private static Map<String, Object> block(String table, Object key, Map<String, String> mapping) {
        Map<String, Object> block = new LinkedHashMap<>();
        if (table != null) {
            block.put("table", table);
        }
        if (key != null) {
            block.put("primaryKeyColumn", key);
        }
        if (mapping != null) {
            block.put("columnMapping", new LinkedHashMap<>(mapping));
        }
        return block;
    }

    /**
     * 客户方角色表最常见的形态：只有一列自然键，它同时是主键列、角色编码，也是
     * 入站兜底出来的外部标识。整份测试里凡是「一个能存下来的角色块」都用它，
     * 这样任何一个把 {@code externalId} 变回必填的改动都会立刻红一大片。
     */
    private static Map<String, Object> roleBlock() {
        return block("ext_role", "role_code", mapping("code", "role_code", "name", "role_name"));
    }

    /** 关系表夹具。两端映射到 {@code roleExternalId} / {@code permissionExternalId}，列名仍按编码命名 ——
     *  这正是「源库按编码关联」的推荐写法，连接器会让角色块的编码兜底与它对上。 */
    private static Map<String, Object> rolePermissionBlock() {
        return block("ext_rp", List.of("role_code", "perm_code"),
                mapping("roleExternalId", "role_code", "permissionExternalId", "perm_code"));
    }

    // ============================== 解析 ==============================

    @Test
    @DisplayName("只返回配置了的对象类型，且按固定的执行顺序而不是 JSON 里的书写顺序")
    void parseAllKeepsOnlyConfiguredTypesInExecutionOrder() {
        Map<String, Object> objects = new LinkedHashMap<>();
        // 刻意倒着写：关系表在 JSON 里排在角色前面
        objects.put("ROLE_PERMISSION", rolePermissionBlock());
        objects.put("ROLE", roleBlock());

        Map<String, ObjectSyncConfig> parsed = ObjectSyncConfig.parseAll(Map.of("objects", objects));

        assertEquals(List.of(ROLE, ROLE_PERMISSION), new ArrayList<>(parsed.keySet()),
                "顺序必须是 角色 → 关系：关系表引用两端，两端得先写进去");
        assertTrue(parsed.get(ROLE).canWrite());
    }

    @Test
    @DisplayName("没有 objects 键时返回空 map，不是 null 也不抛异常")
    void missingObjectsSectionMeansNothingConfigured() {
        assertEquals(Map.of(), ObjectSyncConfig.parseAll(Map.of("url", "jdbc:mysql://h/db")));
        assertEquals(Map.of(), ObjectSyncConfig.parseAll(null));
    }

    @Test
    @DisplayName("拒绝词表外的对象类型被点名：静默忽略等于配了个拼错的键、同步时那一段根本没跑")
    void unknownObjectTypeIsRejectedByName() {
        Map<String, Object> objects = new LinkedHashMap<>();
        objects.put("ROLE", roleBlock());
        objects.put("GROUP", roleBlock());

        IllegalArgumentException e = assertThrows(IllegalArgumentException.class,
                () -> ObjectSyncConfig.parseAll(Map.of("objects", objects)));

        assertTrue(e.getMessage().contains("GROUP"), e.getMessage());
        assertTrue(e.getMessage().contains(USER_ORG), e.getMessage());
    }

    @Test
    @DisplayName("objects 不是 JSON 对象时报出实际类型，而不是当成没配")
    void objectsSectionMustBeAnObject() {
        List<Map<String, Object>> asList = new ArrayList<>();
        asList.add(roleBlock());
        Map<String, Object> config = new LinkedHashMap<>();
        config.put("objects", asList);

        IllegalArgumentException e = assertThrows(IllegalArgumentException.class,
                () -> ObjectSyncConfig.parseAll(config));

        assertTrue(e.getMessage().contains("ArrayList"), e.getMessage());
    }

    @Test
    @DisplayName("块存在但既没有表名也没有读取语句时算「没配」，不是一次同步失败")
    void emptyBlockMeansNotConfigured() {
        assertNull(ObjectSyncConfig.parse(ROLE, Map.of()));
        assertNull(ObjectSyncConfig.parse(ROLE, block(null, null, null)));
        assertNull(ObjectSyncConfig.parse(ROLE, Map.of("columnMapping", mapping("code", "role_code"))));
    }

    @Test
    @DisplayName("只配 sourceQuery 不配表名：能入站读，不能出站写")
    void sourceQueryOnlySupportsReadingButNotWriting() {
        Map<String, Object> block = block(null, null, mapping("code", "role_code", "name", "role_name"));
        block.put("sourceQuery", "SELECT role_code, role_name FROM v_role WHERE active = 1");

        ObjectSyncConfig config = ObjectSyncConfig.parse(ROLE, block);

        assertTrue(config.canRead());
        assertFalse(config.canWrite(), "没有表名就拼不出 INSERT INTO 的目标");
        assertNull(config.table());
        assertEquals(List.of(), config.keyColumns());
        assertEquals("SELECT role_code, role_name FROM v_role WHERE active = 1", config.sourceQuery());
        assertEquals(config.sourceQuery(), config.readQuery(), "给了 sourceQuery 就用它，不再自动生成");
    }

    @Test
    @DisplayName("入站自动生成的 SELECT 只读映射里出现过的列，去重且保持填写顺序")
    void selectColumnsFollowTheMappingOrder() {
        ObjectSyncConfig config = ObjectSyncConfig.parse(ROLE, roleBlock());

        assertEquals(List.of("role_code", "role_name"), config.selectColumns());
        assertEquals("SELECT role_code, role_name FROM ext_role", config.readQuery(),
                "生成的语句里既没有多余列也没有任何字面值");
    }

    @Test
    @DisplayName("既没有表名也没有 sourceQuery 时 readQuery 为 null，表示这一类不入站")
    void readQueryIsNullWhenThereIsNothingToReadFrom() {
        ObjectSyncConfig config = new ObjectSyncConfig(ROLE, null, List.of(),
                mapping("code", "role_code"), null, null, null);

        assertNull(config.readQuery());
        assertFalse(config.canRead());
        assertFalse(config.canWrite());
    }

    // ============================== 校验 ==============================

    @Test
    @DisplayName("配了表名就必须配主键列，否则每轮同步都插一条新行而不是更新已有行")
    void tableWithoutKeyColumnIsRejected() {
        IllegalArgumentException e = assertThrows(IllegalArgumentException.class,
                () -> ObjectSyncConfig.parse(ROLE, block("ext_role", null, mapping("code", "role_code"))));

        assertTrue(e.getMessage().contains("primaryKeyColumn"), e.getMessage());
        // 报错必须说清后果，否则管理员以为主键列是可选的修饰
        assertTrue(e.getMessage().contains("插入重复行"), e.getMessage());
    }

    @Test
    @DisplayName("主键列必须出现在列映射里，否则无从取值")
    void keyColumnMustBeMapped() {
        IllegalArgumentException e = assertThrows(IllegalArgumentException.class,
                () -> ObjectSyncConfig.parse(ROLE, block("ext_role", "id", mapping("code", "role_code"))));

        assertTrue(e.getMessage().contains("id"), e.getMessage());
        assertTrue(e.getMessage().contains("没有出现在列映射"), e.getMessage());
    }

    @Test
    @DisplayName("主键列最多两个：关系表是两端的组合键，三个及以上在这套数据模型里没有对应物")
    void atMostTwoKeyColumns() {
        ObjectSyncConfig two = ObjectSyncConfig.parse(ROLE_PERMISSION, rolePermissionBlock());
        assertEquals(List.of("role_code", "perm_code"), two.keyColumns());
        assertEquals("role_code + perm_code", DatabaseObjectPushPlan
                .fromConfig(ROLE_PERMISSION,
                        block("ext_rp", List.of("role_code", "perm_code"),
                                mapping("roleExternalId", "role_code", "permissionExternalId", "perm_code",
                                        "effect", "effect")),
                        DatabasePushPlan.Dialect.MYSQL)
                .describeKey());

        IllegalArgumentException e = assertThrows(IllegalArgumentException.class,
                () -> ObjectSyncConfig.parse(ROLE_PERMISSION,
                        block("ext_rp", List.of("a", "b", "c"),
                                mapping("roleExternalId", "a", "permissionExternalId", "b", "effect", "c"))));
        assertTrue(e.getMessage().contains("最多 2 个"), e.getMessage());
    }

    @Test
    @DisplayName("词表外的 IAM 字段名被拒，消息里给出该对象类型的全部可用取值")
    void fieldOutsideTheVocabularyIsRejected() {
        IllegalArgumentException e = assertThrows(IllegalArgumentException.class,
                () -> ObjectSyncConfig.parse(ROLE, block("ext_role", "role_code",
                        mapping("username", "role_code"))));

        assertTrue(e.getMessage().contains("username"), e.getMessage());
        // username 是用户词表里的合法名字，正是「串用两份词表」最可能犯的错；
        // 消息必须给出这一类自己的可用取值，管理员才知道该换成什么
        assertTrue(e.getMessage().contains("riskLevel"), e.getMessage());
        assertTrue(e.getMessage().contains("code"), e.getMessage());
        assertFalse(OutboundFields.namesOf(ROLE).contains("username"));
        assertTrue(OutboundFields.namesOf(USER).contains("username"));
        assertFalse(OutboundFields.namesOf(ROLE).contains("roleCode"),
                "roleCode 属于角色权限关系那份词表，不在角色这一份里");
    }

    @Test
    @DisplayName("拒绝同一个目标列被两个字段占用时：入站还原时两列会争同一个 IAM 字段")
    void duplicateTargetColumnIsRejected() {
        IllegalArgumentException e = assertThrows(IllegalArgumentException.class,
                () -> ObjectSyncConfig.parse(ROLE, block("ext_role", "role_code",
                        mapping("code", "role_code", "name", "ROLE_CODE"))));

        assertTrue(e.getMessage().contains("ROLE_CODE"), e.getMessage());
        assertTrue(e.getMessage().contains("被多个字段占用"), e.getMessage());
    }

    @Test
    @DisplayName("标识符门禁拒绝分号、点号、美元符与引号：写侧的标识符由代码拼进语句")
    void identifierGateRejectsEverythingDangerous() {
        for (String dangerous : List.of("ext_role; DROP TABLE nxi_user", "dbo.ext_role", "ext$role",
                "ext_role--", "'ext_role'", "1ext_role", "ext role")) {
            IllegalArgumentException e = assertThrows(IllegalArgumentException.class,
                    () -> ObjectSyncConfig.parse(ROLE, block(dangerous, "role_code",
                            mapping("code", "role_code"))),
                    "应当拒绝: " + dangerous);
            assertTrue(e.getMessage().contains("只能是字母、数字、下划线"), dangerous + " → " + e.getMessage());
        }
        assertEquals("ext_role_1", ObjectSyncConfig.parse(ROLE,
                block("ext_role_1", "role_code", mapping("code", "role_code"))).table());
    }

    @Test
    @DisplayName("列映射的形状被检查：字符串、数组、空对象、空的目标列名都拒，并且报出实际类型或字段名")
    void columnMappingShapeIsChecked() {
        Map<String, Object> asText = roleBlock();
        asText.put("columnMapping", "{\"code\":\"role_code\"}");
        IllegalArgumentException textError = assertThrows(IllegalArgumentException.class,
                () -> ObjectSyncConfig.parse(ROLE, asText));
        assertTrue(textError.getMessage().contains("String"), textError.getMessage());

        Map<String, Object> asList = roleBlock();
        asList.put("columnMapping", List.of("code"));
        assertThrows(IllegalArgumentException.class, () -> ObjectSyncConfig.parse(ROLE, asList));

        Map<String, Object> empty = roleBlock();
        empty.put("columnMapping", Map.of());
        assertTrue(assertThrows(IllegalArgumentException.class, () -> ObjectSyncConfig.parse(ROLE, empty))
                .getMessage().contains("不能为空"));

        Map<String, Object> missing = roleBlock();
        missing.remove("columnMapping");
        assertTrue(assertThrows(IllegalArgumentException.class, () -> ObjectSyncConfig.parse(ROLE, missing))
                .getMessage().contains("缺少列映射"));

        // 控制台行编辑器里清空目标列而不是点「删除」，提交上来就是 {"name": ""}。
        // 静默丢掉这一项会让界面上那一行还在、映射却少了一列；
        // 此处指名拒绝，让管理员决定是补上列名还是删掉整行
        Map<String, Object> blankValue = roleBlock();
        blankValue.put("columnMapping", mapping("code", "role_code", "name", "  "));
        IllegalArgumentException blankError = assertThrows(IllegalArgumentException.class,
                () -> ObjectSyncConfig.parse(ROLE, blankValue));
        assertTrue(blankError.getMessage().contains("字段 name 对应的目标列名"), blankError.getMessage());
        assertTrue(blankError.getMessage().contains("不能为空"), blankError.getMessage());
    }

    @Test
    @DisplayName("键名大小写不敏感：手写的 JSON 与前端序列化出来的不一定一致")
    void keysAreMatchedCaseInsensitively() {
        Map<String, Object> block = new LinkedHashMap<>();
        block.put("Table", "ext_role");
        block.put("PrimaryKeyColumn", "role_code");
        block.put("ColumnMapping", mapping("code", "role_code", "name", "role_name"));
        Map<String, Object> objects = new LinkedHashMap<>();
        objects.put("role", block);

        ObjectSyncConfig config = ObjectSyncConfig.parseAll(Map.of("OBJECTS", objects)).get(ROLE);

        assertEquals("ext_role", config.table());
        assertEquals(List.of("role_code"), config.keyColumns());
    }

    // ============================== 入站定位字段闸门 ==============================

    /**
     * 这一组是「同步日志显示成功、计数全是 0」这一现象的保存期防线：连接器对缺标识的行是跳过而不是报错，
     * 少配一列的表现即一次形式上健康的空同步。
     */
    @Test
    @DisplayName("角色与权限点只要有编码就能存：客户方那张表常常只有一列自然键")
    void roleAndPermissionOnlyNeedACode() {
        assertNotNull(ObjectSyncConfig.parse(ROLE, roleBlock()));
        assertNotNull(ObjectSyncConfig.parse(PERMISSION,
                block("ext_perm", "perm_code", mapping("code", "perm_code", "name", "perm_name"))));
    }

    @Test
    @DisplayName("角色只映射外部标识、不映射编码时被拒：编码是角色的全部身份，兜不出来")
    void roleWithoutCodeIsRejected() {
        IllegalArgumentException e = assertThrows(IllegalArgumentException.class,
                () -> ObjectSyncConfig.parse(ROLE, block("ext_role", "role_id",
                        mapping("externalId", "role_id", "name", "role_name"))));

        assertTrue(e.getMessage().contains("缺少入站定位字段"), e.getMessage());
        assertTrue(e.getMessage().contains("code"), e.getMessage());
        assertTrue(e.getMessage().contains("计数全是 0"), e.getMessage());
    }

    @Test
    @DisplayName("权限点同样只认编码，缺编码时点名拒绝")
    void permissionWithoutCodeIsRejected() {
        IllegalArgumentException e = assertThrows(IllegalArgumentException.class,
                () -> ObjectSyncConfig.parse(PERMISSION, block("ext_perm", "perm_id",
                        mapping("externalId", "perm_id", "name", "perm_name"))));

        assertTrue(e.getMessage().contains("code"), e.getMessage());
    }

    @Test
    @DisplayName("组织的外部标识与编码任填一个即可，两个都没有才拒")
    void orgAcceptsEitherIdentifier() {
        assertNotNull(ObjectSyncConfig.parse(ORG,
                block("ext_org", "dept_no", mapping("code", "dept_no", "name", "dept_name"))));
        assertNotNull(ObjectSyncConfig.parse(ORG,
                block("ext_org", "dept_id", mapping("externalId", "dept_id", "name", "dept_name"))));

        IllegalArgumentException e = assertThrows(IllegalArgumentException.class,
                () -> ObjectSyncConfig.parse(ORG, block("ext_org", "dept_name",
                        mapping("name", "dept_name", "type", "dept_type"))));
        assertTrue(e.getMessage().contains("externalId 或 code"), e.getMessage());
    }

    @Test
    @DisplayName("用户认外部标识或用户名其一")
    void userAcceptsExternalIdOrUsername() {
        assertNotNull(ObjectSyncConfig.parse(USER,
                block("ext_user", "login_name", mapping("username", "login_name"))));
        assertNotNull(ObjectSyncConfig.parse(USER,
                block("ext_user", "emp_id", mapping("externalId", "emp_id", "username", "login_name"))));

        assertTrue(assertThrows(IllegalArgumentException.class,
                () -> ObjectSyncConfig.parse(USER, block("ext_user", "mail", mapping("email", "mail"))))
                .getMessage().contains("externalId 或 username"));
    }

    @Test
    @DisplayName("关系类两端各需一个定位字段，缺哪一端就报哪一端，一次报全")
    void relationNeedsBothEndsAndReportsEveryMissingGroupAtOnce() {
        assertNotNull(ObjectSyncConfig.parse(USER_ORG, block("ext_uo", List.of("emp_id", "dept_no"),
                mapping("username", "emp_id", "orgCode", "dept_no"))));
        assertNotNull(ObjectSyncConfig.parse(ROLE_PERMISSION, rolePermissionBlock()));

        IllegalArgumentException e = assertThrows(IllegalArgumentException.class,
                () -> ObjectSyncConfig.parse(USER_ORG, block("ext_uo", "job_title",
                        mapping("jobTitle", "job_title"))));
        assertTrue(e.getMessage().contains("userExternalId 或 username"), e.getMessage());
        assertTrue(e.getMessage().contains("orgExternalId 或 orgCode"), e.getMessage());
        assertTrue(e.getMessage().contains("；"), "两组都缺时要一次报全: " + e.getMessage());
    }

    @Test
    @DisplayName("关系表按编码关联：那一列要映射到 roleExternalId，映射成 roleCode 会被判为缺定位字段")
    void relationMappedToCodeFieldsIsRejected() {
        IllegalArgumentException e = assertThrows(IllegalArgumentException.class,
                () -> ObjectSyncConfig.parse(ROLE_PERMISSION, block("ext_rp", List.of("role_code", "perm_code"),
                        mapping("roleCode", "role_code", "permissionCode", "perm_code"))));

        assertTrue(e.getMessage().contains("roleExternalId"), e.getMessage());
        assertTrue(e.getMessage().contains("permissionExternalId"), e.getMessage());
    }

    @Test
    @DisplayName("未知对象类型的定位字段分组是空列表，闸门因此不会拦住它")
    void unknownTypeHasNoInboundKeyGroups() {
        assertEquals(List.of(), ObjectSyncConfig.inboundKeyGroupsOf("NOT_A_TYPE"));
    }

    // ============================== 词表 ==============================

    @Test
    @DisplayName("用户的词表是推送词表并入两个入站专用字段，其余五类各用自己的")
    void eachObjectTypeHasItsOwnVocabulary() {
        Set<String> expected = new LinkedHashSet<>(DatabasePushPlan.PUSH_FIELDS);
        expected.addAll(ObjectSyncConfig.USER_INBOUND_ONLY);

        assertEquals(expected, ObjectSyncConfig.vocabularyOf(USER));
        assertTrue(ObjectSyncConfig.vocabularyOf(USER).containsAll(DatabasePushPlan.PUSH_FIELDS),
                "推送词表已经有 33 个测试覆盖，这里必须是它的超集而不是另行维护一份");
        assertTrue(ObjectSyncConfig.vocabularyOf(USER).containsAll(ObjectSyncConfig.USER_INBOUND_ONLY),
                "统一映射两个方向共用，只取推送词表会配不出入职日期与增量水位列");
        assertEquals(OutboundFields.namesOf(ROLE), ObjectSyncConfig.vocabularyOf(ROLE));
        assertEquals(OutboundFields.namesOf(ORG), ObjectSyncConfig.vocabularyOf(ORG));
        assertTrue(ObjectSyncConfig.vocabularyOf(USER).contains("orgExternalIds"));
        assertFalse(OutboundFields.namesOf(ROLE_PERMISSION).contains("id"),
                "IAM 的 nxi_role_permission.id 在外部库里没有任何意义，推过去只是占一列");
        assertTrue(OutboundFields.namesOf(ROLE_PERMISSION).containsAll(List.of("roleCode", "permissionCode")));
        assertEquals(Set.of(), OutboundFields.namesOf("NOT_A_TYPE"));
    }

    @Test
    @DisplayName("六类对象的执行顺序：组织在用户前、权限点在角色前、两端在关系前")
    void objectTypesAreInTheExecutionOrder() {
        assertEquals(List.of(ORG, USER, USER_ORG, PERMISSION, ROLE, ROLE_PERMISSION),
                ObjectSyncConfig.OBJECT_TYPES);
        assertEquals(Set.of(USER_ORG, ROLE_PERMISSION), ObjectSyncConfig.RELATION_TYPES,
                "关系类的主键列要填两个；这份清单是给控制台提示用的元数据，不是保存期闸门");
    }

    @Test
    @DisplayName("入站专用字段被出站那一腿剔除，其余五类原样返回同一份映射")
    void outboundMappingDropsTheInboundOnlyFields() {
        ObjectSyncConfig user = ObjectSyncConfig.parse(USER,
                block("ext_user", "login_name", mapping("username", "login_name", "email", "mail",
                        "hireDate", "entry_date", "lastModified", "updated_at")));

        assertEquals(mapping("username", "login_name", "email", "mail",
                "hireDate", "entry_date", "lastModified", "updated_at"), user.columnByField());
        assertEquals(mapping("username", "login_name", "email", "mail"), user.outboundColumnByField(),
                "OutboundUser 不携带这两个字段，推过去只会是一个恒为 NULL 的列");
        assertEquals(List.of("login_name", "mail", "entry_date", "updated_at"), user.selectColumns(),
                "入站要读水位列，所以自动生成的 SELECT 里它还在");

        ObjectSyncConfig role = ObjectSyncConfig.parse(ROLE, roleBlock());
        assertEquals(role.columnByField(), role.outboundColumnByField());
    }

    @Test
    @DisplayName("用户这一类放行 attributes.<属性名>，其余五类不放行")
    void customAttributesAreAddressableForUsersOnly() {
        assertNotNull(ObjectSyncConfig.parse(USER, block("ext_user", "login_name",
                mapping("username", "login_name", "attributes.department", "dept_name"))));

        assertTrue(assertThrows(IllegalArgumentException.class,
                () -> ObjectSyncConfig.parse(USER, block("ext_user", "login_name",
                        mapping("username", "login_name", DatabasePushPlan.ATTRIBUTE_PREFIX, "dept_name"))))
                .getMessage().contains("词表外"));
        assertTrue(assertThrows(IllegalArgumentException.class,
                () -> ObjectSyncConfig.parse(ROLE, block("ext_role", "role_code",
                        mapping("code", "role_code", "attributes.owner", "owner_name"))))
                .getMessage().contains("attributes.owner"));
    }

    // ============================== 出站计划 ==============================

    @Test
    @DisplayName("MySQL 把非键列再绑一遍，PostgreSQL 的 ON CONFLICT 列出全部键列")
    void upsertShapePerDialect() {
        Map<String, Object> block = block("ext_rp", List.of("role_code", "perm_code"),
                mapping("roleExternalId", "role_code", "permissionExternalId", "perm_code",
                        "effect", "effect"));

        DatabaseObjectPushPlan mySql = DatabaseObjectPushPlan.fromConfig(ROLE_PERMISSION, block,
                DatabasePushPlan.Dialect.MYSQL);
        assertEquals("INSERT INTO ext_rp (role_code, perm_code, effect) VALUES (?, ?, ?) "
                + "ON DUPLICATE KEY UPDATE effect = ?", mySql.sql());
        assertEquals(List.of("role_code", "perm_code", "effect"), mySql.columns());
        assertEquals(List.of("roleExternalId", "permissionExternalId", "effect"), mySql.fields());

        DatabaseObjectPushPlan postgres = DatabaseObjectPushPlan.fromConfig(ROLE_PERMISSION, block,
                DatabasePushPlan.Dialect.POSTGRES);
        assertEquals("INSERT INTO ext_rp (role_code, perm_code, effect) VALUES (?, ?, ?) "
                + "ON CONFLICT (role_code, perm_code) DO UPDATE SET effect = EXCLUDED.effect", postgres.sql());
    }

    @Test
    @DisplayName("占位符个数与绑定值个数一致：MySQL 是 n + 非键列数，PostgreSQL 是 n")
    void valueCountMatchesPlaceholderCount() {
        Map<String, Object> block = block("ext_role", "role_code",
                mapping("code", "role_code", "name", "role_name", "riskLevel", "risk"));
        OutboundObject object = new OutboundObject(ROLE,
                Map.of("code", "FINANCE", "name", "财务", "riskLevel", "HIGH"));

        DatabaseObjectPushPlan mySql = DatabaseObjectPushPlan.fromConfig(ROLE, block,
                DatabasePushPlan.Dialect.MYSQL);
        long mySqlPlaceholders = mySql.sql().chars().filter(c -> c == '?').count();
        assertEquals(mySqlPlaceholders, mySql.values(object).size());
        assertEquals(List.of("FINANCE", "财务", "HIGH", "财务", "HIGH"), mySql.values(object),
                "键列不进更新子句，所以只重复绑定两个非键列");

        DatabaseObjectPushPlan postgres = DatabaseObjectPushPlan.fromConfig(ROLE, block,
                DatabasePushPlan.Dialect.POSTGRES);
        assertEquals(postgres.sql().chars().filter(c -> c == '?').count(), postgres.values(object).size());
        assertEquals(List.of("FINANCE", "财务", "HIGH"), postgres.values(object));
    }

    @Test
    @DisplayName("缺失的字段绑成 null 而不是空串，键值为空的行必须跳过")
    void missingValuesBindAsNullAndKeylessRowsAreSkipped() {
        Map<String, Object> block = block("ext_role", "role_code",
                mapping("code", "role_code", "description", "remark"));
        DatabaseObjectPushPlan plan = DatabaseObjectPushPlan.fromConfig(ROLE, block,
                DatabasePushPlan.Dialect.MYSQL);

        List<Object> values = plan.values(new OutboundObject(ROLE, Map.of("code", "FINANCE")));
        assertNull(values.get(1), "没映射到值的列要推 NULL；推空串会清除目标库里的既有备注");
        assertFalse(plan.missingKey(new OutboundObject(ROLE, Map.of("code", "FINANCE"))));
        assertTrue(plan.missingKey(new OutboundObject(ROLE, Map.of("description", "x"))));
        assertTrue(plan.missingKey(new OutboundObject(ROLE, Map.of("code", "   "))),
                "空白键与 null 键一样会绕过冲突分支，每轮插一条新行");
    }

    @Test
    @DisplayName("拒绝只映射主键列时：冲突了却没有字段可更新，等于每次都是一条空插入")
    void keyOnlyMappingIsRejected() {
        Map<String, Object> block = block("ext_role", "role_code", mapping("code", "role_code"));

        IllegalArgumentException e = assertThrows(IllegalArgumentException.class,
                () -> DatabaseObjectPushPlan.fromConfig(ROLE, block, DatabasePushPlan.Dialect.MYSQL));

        assertTrue(e.getMessage().contains("至少还要映射一个列"), e.getMessage());
    }

    @Test
    @DisplayName("只配了 sourceQuery 的块拿去建推送计划时报错，并指明它只能入站")
    void readOnlyBlockCannotProduceAPushPlan() {
        Map<String, Object> block = block(null, null, mapping("code", "role_code", "name", "role_name"));
        block.put("sourceQuery", "SELECT role_code, role_name FROM v_role");
        ObjectSyncConfig config = ObjectSyncConfig.parse(ROLE, block);

        IllegalArgumentException e = assertThrows(IllegalArgumentException.class,
                () -> DatabaseObjectPushPlan.from(config, DatabasePushPlan.Dialect.MYSQL));

        assertTrue(e.getMessage().contains("只能入站读取"), e.getMessage());
        assertThrows(IllegalArgumentException.class,
                () -> DatabaseObjectPushPlan.from(null, DatabasePushPlan.Dialect.MYSQL));
        assertThrows(IllegalArgumentException.class,
                () -> DatabaseObjectPushPlan.from(ObjectSyncConfig.parse(ROLE, roleBlock()), null));
    }

    @Test
    @DisplayName("SQL 里不含任何字面值，列名清单可供连接器核对目标表")
    void sqlCarriesNoLiteralValues() {
        DatabaseObjectPushPlan plan = DatabaseObjectPushPlan.fromConfig(ROLE, roleBlock(),
                DatabasePushPlan.Dialect.MYSQL);

        assertFalse(plan.sql().contains("FINANCE"));
        assertFalse(plan.sql().contains("'"));
        assertEquals(List.of("role_code", "role_name"), plan.requiredColumns());
        assertEquals("ext_role", plan.table());
        assertEquals("role_code", plan.describeKey());
    }
}
