package com.nexusiam.sync.service;

import com.nexusiam.common.api.BizException;
import com.nexusiam.sync.SyncConstants;
import com.nexusiam.sync.connector.ConnectorRegistry;
import com.nexusiam.sync.connector.DatabaseConnector;
import com.nexusiam.sync.connector.IdentitySourceConnector;
import com.nexusiam.sync.connector.ObjectSyncConfig;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

import static org.junit.jupiter.api.Assertions.assertDoesNotThrow;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * {@code SourceConfigValidator} 里与 {@code config.objects} 统一配置相关的那几条保存期规则。
 *
 * <p>这一组测试覆盖「保存期放行、运行期才报错」与「保存期拦掉一种合法部署形态」两个相反方向的错误：</p>
 * <ul>
 *   <li>块里的 {@code sourceQuery} 会被原样发到<b>客户方的</b>数据库上执行，
 *       它与 {@code userQuery} 是同一级别的安全边界，不是格式偏好
 *       （{@link #blockSourceQueryIsHeldToTheSameReadOnlyRule}）；</li>
 *   <li>占位符个数要按连接器<b>真正会执行</b>的那一句来统计，只查 {@code userQuery} 的话，
 *       一句带两个 {@code ?} 的 {@code objects.USER.sourceQuery} 会保存成功、然后在每轮增量同步里失败
 *       （{@link #placeholderCheckUsesTheEffectiveUserQuery}）；</li>
 *   <li>「配了 {@code objects} 但其中没有 USER 块」能过必填检查，现象是保存成功、
 *       每轮同步报「缺少 userQuery 配置」，而管理员已配了 objects
 *       （{@link #objectsWithoutAUserBlockStillNeedsAReadSource}）；</li>
 *   <li>只配了 {@code sourceQuery} 的块是入站专用的，开了反向推送却一块可写的都没有必须拒绝，
 *       否则执行结果是一轮「成功推送 0 行」的空作业，日志全部显示正常
 *       （{@link #inboundOnlyBlocksDoNotCountAsWritable}）。</li>
 * </ul>
 */
class SourceConfigValidatorObjectBlocksTest {

    private static final String MYSQL_URL = "jdbc:mysql://db.internal:3306/hr";

    private SourceConfigValidator validator;

    @BeforeEach
    void setUp() {
        // 真连接器而不是 mock：validatePushConfig 要读 capabilities().push()，
        // 桩出一个假的 push=true 就等于把「连接器声称支持推送」这条前提也一起桩掉了
        validator = new SourceConfigValidator(
                new ConnectorRegistry(List.<IdentitySourceConnector>of(new DatabaseConnector())));
    }

    // ============================== 用户的读取来源 ==============================

    @Test
    @DisplayName("只给 objects.USER 的表名 + 列映射也能存：SELECT 由系统生成，管理员一行 SQL 都不用写")
    void unifiedUserBlockAloneIsACompleteReadSource() {
        assertDoesNotThrow(() -> validator.validate("DATABASE", config(objects(
                SyncConstants.OBJECT_USER, block("ext_user", "login_name",
                        mapping("username", "login_name", "email", "mail"))))));
    }

    @Test
    @DisplayName("只给 userQuery 也能存：统一配置不是必填项，存量写法仍合法")
    void legacyUserQueryAloneIsStillACompleteReadSource() {
        Map<String, Object> config = config();
        config.put("userQuery", "SELECT id, login_name FROM ext_user");

        assertDoesNotThrow(() -> validator.validate("DATABASE", config));
    }

    @Test
    @DisplayName("两处都没给：报错要同时指明两种给法，只说「缺少 userQuery」会让配了 objects 的管理员以为存在缺项")
    void missingReadSourceNamesBothWays() {
        BizException e = assertThrows(BizException.class, () -> validator.validate("DATABASE", config()));

        assertTrue(e.getMessage().contains("userQuery"), e.getMessage());
        assertTrue(e.getMessage().contains(ObjectSyncConfig.KEY_OBJECTS + "." + SyncConstants.OBJECT_USER),
                e.getMessage());
        assertTrue(e.getMessage().contains("表名") && e.getMessage().contains("列映射"), e.getMessage());
    }

    @Test
    @DisplayName("配了 objects 但里头没有 USER 块：必填组把 objects 整个当成一个可选键，光靠它挡不住")
    void objectsWithoutAUserBlockStillNeedsAReadSource() {
        BizException e = assertThrows(BizException.class, () -> validator.validate("DATABASE",
                config(objects(SyncConstants.OBJECT_ORG,
                        block("ext_org", "org_code", mapping("code", "org_code", "name", "org_name"))))));

        assertTrue(e.getMessage().contains("读取来源"), e.getMessage());
        // 必填组已经放行（objects 在），这句是 requireUserReadSource 给的，它指名到键名原文
        assertTrue(e.getMessage().contains("userQuery"), e.getMessage());
        assertTrue(e.getMessage().contains(ObjectSyncConfig.KEY_TABLE), e.getMessage());
        assertTrue(e.getMessage().contains(ObjectSyncConfig.KEY_COLUMN_MAPPING), e.getMessage());
    }

    // ============================== sourceQuery 的安全边界 ==============================

    @Test
    @DisplayName("块里的 sourceQuery 与 userQuery 同一口径：非只读语句在保存期就拒")
    void blockSourceQueryIsHeldToTheSameReadOnlyRule() {
        BizException write = assertThrows(BizException.class, () -> validator.validate("DATABASE",
                config(objects(SyncConstants.OBJECT_ROLE, roleBlockWithQuery("DELETE FROM ext_role")))));
        assertTrue(write.getMessage().contains("只允许 SELECT / WITH"), write.getMessage());
        assertTrue(write.getMessage().contains(ObjectSyncConfig.KEY_OBJECTS + "." + SyncConstants.OBJECT_ROLE
                + "." + ObjectSyncConfig.KEY_SOURCE_QUERY), "报错要点名到块里的那个键: " + write.getMessage());

        BizException multi = assertThrows(BizException.class, () -> validator.validate("DATABASE",
                config(objects(SyncConstants.OBJECT_ROLE,
                        roleBlockWithQuery("SELECT role_code FROM ext_role; DROP TABLE ext_role")))));
        assertTrue(multi.getMessage().contains("分号"), multi.getMessage());
    }

    @Test
    @DisplayName("WITH 开头的只读查询是合法的，不能一律按「不是 SELECT」拒绝")
    void withQueriesAreAccepted() {
        Map<String, Object> config = config(objects(SyncConstants.OBJECT_ORG,
                blockWithQuery("WITH t AS (SELECT org_code, org_name FROM ext_org) SELECT * FROM t",
                        mapping("code", "org_code", "name", "org_name"))));
        config.put("userQuery", "SELECT login_name FROM ext_user");

        assertDoesNotThrow(() -> validator.validate("DATABASE", config));
    }

    @Test
    @DisplayName("历史的 userOrgQuery 与其余四个可选查询一样：配了就必须是单条只读查询")
    void legacyOptionalQueriesAreStillValidated() {
        Map<String, Object> config = config(objects(SyncConstants.OBJECT_USER,
                block("ext_user", "login_name", mapping("username", "login_name"))));
        config.put("userOrgQuery", "UPDATE ext_user_org SET deleted = 1");

        BizException e = assertThrows(BizException.class, () -> validator.validate("DATABASE", config));
        assertTrue(e.getMessage().contains("userOrgQuery"), e.getMessage());
        assertTrue(e.getMessage().contains("只允许 SELECT / WITH"), e.getMessage());
    }

    // ============================== 占位符按真正会执行的那一句数 ==============================

    @Test
    @DisplayName("objects.USER 优先于 userQuery：占位符检查要数前者，否则一句带两个 ? 的 sourceQuery 会保存成功")
    void placeholderCheckUsesTheEffectiveUserQuery() {
        Map<String, Object> config = config(objects(SyncConstants.OBJECT_USER, blockWithQuery(
                "SELECT login_name FROM ext_user WHERE a = ? AND b = ?",
                mapping("username", "login_name"))));
        // userQuery 一个占位符都没有：只查它的话这份配置会过
        config.put("userQuery", "SELECT login_name FROM ext_user WHERE a = ?");

        BizException e = assertThrows(BizException.class, () -> validator.validate("DATABASE", config));
        assertTrue(e.getMessage().contains("2 个 ?"), e.getMessage());
        assertTrue(e.getMessage().contains("只允许恰好一个"), e.getMessage());
    }

    @Test
    @DisplayName("配了 incrementalColumn 时不数占位符：那一列会被包成子查询再补一个水位条件")
    void anIncrementalColumnDisablesThePlaceholderCount() {
        Map<String, Object> config = config(objects(SyncConstants.OBJECT_USER, blockWithQuery(
                "SELECT login_name, updated_at FROM ext_user WHERE a = ? AND b = ?",
                mapping("username", "login_name", "lastModified", "updated_at"))));
        config.put("incrementalColumn", "updated_at");

        assertDoesNotThrow(() -> validator.validate("DATABASE", config));
    }

    // ============================== 词表与键名 ==============================

    @Test
    @DisplayName("拒绝词表外的对象类型键必须点名：静默忽略的话管理员配了一个拼错的键，界面上看着配好了")
    void unknownObjectTypeIsRejectedByName() {
        BizException e = assertThrows(BizException.class, () -> validator.validate("DATABASE",
                config(objects("USERORG", block("ext_uo", "user_id", mapping("username", "user_id"))))));

        assertTrue(e.getMessage().contains("USERORG"), e.getMessage());
        assertTrue(e.getMessage().contains("无法识别的对象类型"), e.getMessage());
    }

    @Test
    @DisplayName("词表外的 IAM 字段名在保存期就拒，而不是等到推送时生成不出一列")
    void fieldsOutsideTheVocabularyAreRejected() {
        BizException e = assertThrows(BizException.class, () -> validator.validate("DATABASE",
                config(objects(SyncConstants.OBJECT_ROLE,
                        block("ext_role", "role_code", mapping("nickname", "role_code"))))));

        assertTrue(e.getMessage().contains("词表外"), e.getMessage());
        assertTrue(e.getMessage().contains("nickname"), e.getMessage());
    }

    @Test
    @DisplayName("入站定位字段缺失在保存期就拒：连接器是跳过坏行而不是报错，现象会是「同步成功、计数全是 0」")
    void missingInboundLocatorIsRejected() {
        BizException e = assertThrows(BizException.class, () -> validator.validate("DATABASE",
                config(objects(SyncConstants.OBJECT_ROLE,
                        block("ext_role", "role_name", mapping("name", "role_name"))))));

        assertTrue(e.getMessage().contains("缺少入站定位字段"), e.getMessage());
        assertTrue(e.getMessage().contains("计数全是 0"), e.getMessage());
    }

    @Test
    @DisplayName("objects 不是 JSON 对象时按类型报错，不猜")
    void objectsMustBeAJsonObject() {
        Map<String, Object> config = config();
        config.put(ObjectSyncConfig.KEY_OBJECTS, "{\"USER\":{}}");

        BizException e = assertThrows(BizException.class, () -> validator.validate("DATABASE", config));
        assertTrue(e.getMessage().contains("必须是 JSON 对象"), e.getMessage());
    }

    // ============================== 反向推送 ==============================

    @Test
    @DisplayName("拒绝已删除的五个平铺用户推送键被当成无法识别的键整单：报错既点名它们也给出还支持哪些键")
    void theRemovedFlatUserPushKeysAreRejected() {
        Map<String, Object> config = config(objects(SyncConstants.OBJECT_USER,
                block("ext_user", "login_name", mapping("username", "login_name", "email", "mail"))));
        Map<String, Object> push = new LinkedHashMap<>();
        push.put("scope", "LINKED");
        push.put("table", "ext_user");
        push.put("primaryKeyColumn", "login_name");
        push.put("statusValueActive", "1");

        BizException e = assertThrows(BizException.class,
                () -> validator.validatePushConfig("DATABASE", config, push, null));
        assertTrue(e.getMessage().contains("无法识别的键"), e.getMessage());
        assertTrue(e.getMessage().contains("table"), e.getMessage());
        // 报错必须同时给出还能填哪些键，否则管理员看不出用户的推送目标该搬到哪去
        assertTrue(e.getMessage().contains("该类型支持的键为"), e.getMessage());
        assertTrue(e.getMessage().contains("scope"), e.getMessage());
    }

    @Test
    @DisplayName("用户块的主键列必须恰好一个：保存期就拒，不等第一次推送才发现 UPSERT 拼不出来")
    void aUserBlockWithTwoKeyColumnsIsRejectedAtSaveTime() {
        Map<String, Object> userBlock = block("ext_user", "login_name",
                mapping("username", "login_name", "email", "mail"));
        userBlock.put(ObjectSyncConfig.KEY_PRIMARY_KEY_COLUMN, List.of("login_name", "mail"));
        Map<String, Object> config = config(objects(SyncConstants.OBJECT_USER, userBlock));

        BizException e = assertThrows(BizException.class,
                () -> validator.validatePushConfig("DATABASE", config, new LinkedHashMap<>(), null));
        assertTrue(e.getMessage().contains("主键列必须恰好 1 个"), e.getMessage());
    }

    @Test
    @DisplayName("只配了 sourceQuery 的块是入站专用的，不算可写：开了推送却一块可写的都没有必须拒")
    void inboundOnlyBlocksDoNotCountAsWritable() {
        Map<String, Object> config = config(objects(SyncConstants.OBJECT_ROLE, roleBlockWithQuery(
                "SELECT role_code FROM ext_role")));

        BizException e = assertThrows(BizException.class,
                () -> validator.validatePushConfig("DATABASE", config, new LinkedHashMap<>(), null));
        assertTrue(e.getMessage().contains("没有任何可写的对象配置"), e.getMessage());
    }

    @Test
    @DisplayName("六个块各自独立：配了几块就校验几块，一块没配不算错")
    void aSingleWritableBlockIsEnough() {
        Map<String, Object> config = config(objects(SyncConstants.OBJECT_ROLE,
                block("ext_role", "role_code", mapping("code", "role_code", "name", "role_name"))));

        assertDoesNotThrow(() -> validator.validatePushConfig("DATABASE", config, new LinkedHashMap<>(), null));
    }

    @Test
    @DisplayName("只映射主键列的块要拒：UPSERT 除了冲突目标之外至少还要有一个可更新列")
    void aKeyOnlyMappingIsRejected() {
        Map<String, Object> config = config(objects(SyncConstants.OBJECT_ROLE,
                block("ext_role", "role_code", mapping("code", "role_code"))));

        BizException e = assertThrows(BizException.class,
                () -> validator.validatePushConfig("DATABASE", config, new LinkedHashMap<>(), null));
        assertTrue(e.getMessage().contains("至少还要映射一个列"), e.getMessage());
    }

    @Test
    @DisplayName("连接串定不出方言时在保存期就拒，而不是等第一次推送才发现 UPSERT 语法不通")
    void anUnsupportedDialectIsRejectedAtSaveTime() {
        Map<String, Object> config = new LinkedHashMap<>();
        config.put("url", "jdbc:oracle:thin:@db.internal:1521/hr");
        config.put(ObjectSyncConfig.KEY_OBJECTS, objects(SyncConstants.OBJECT_ROLE,
                block("ext_role", "role_code", mapping("code", "role_code", "name", "role_name"))));

        BizException e = assertThrows(BizException.class,
                () -> validator.validatePushConfig("DATABASE", config, new LinkedHashMap<>(), null));
        assertTrue(e.getMessage().toLowerCase().contains("mysql")
                || e.getMessage().contains("方言") || e.getMessage().contains("不支持"), e.getMessage());
    }

    // ============================== maxObjects ==============================

    @Test
    @DisplayName("maxObjects 是每一类对象各自的行数上限，与 maxUsers 同一套区间校验")
    void maxObjectsIsRangeChecked() {
        Map<String, Object> config = config(objects(SyncConstants.OBJECT_ROLE,
                block("ext_role", "role_code", mapping("code", "role_code", "name", "role_name"))));

        assertDoesNotThrow(() -> validator.validatePushConfig("DATABASE", config, push("maxObjects", 500), null));

        BizException zero = assertThrows(BizException.class,
                () -> validator.validatePushConfig("DATABASE", config, push("maxObjects", 0), null));
        assertTrue(zero.getMessage().contains("maxObjects"), zero.getMessage());

        BizException huge = assertThrows(BizException.class,
                () -> validator.validatePushConfig("DATABASE", config, push("maxObjects", 2_000_000), null));
        assertTrue(huge.getMessage().contains("maxObjects"), huge.getMessage());

        BizException text = assertThrows(BizException.class,
                () -> validator.validatePushConfig("DATABASE", config, push("maxObjects", "很多"), null));
        assertTrue(text.getMessage().contains("必须是整数"), text.getMessage());
    }

    @Test
    @DisplayName("maxObjects 是通用推送键：所有支持推送的类型都认它，不是 DATABASE 专有")
    void maxObjectsIsACommonPushKey() {
        assertTrue(SourceConfigValidator.PUSH_COMMON_KEYS.contains("maxObjects"),
                "界面上能填、引擎静默改小的话，管理员无法得知自己配的值未生效");
    }

    @Test
    @DisplayName("推送配置里的未知键仍点名拒绝")
    void unknownPushKeysAreRejected() {
        Map<String, Object> config = config(objects(SyncConstants.OBJECT_ROLE,
                block("ext_role", "role_code", mapping("code", "role_code", "name", "role_name"))));

        BizException e = assertThrows(BizException.class,
                () -> validator.validatePushConfig("DATABASE", config, push("deleteRows", true), null));
        assertTrue(e.getMessage().contains("deleteRows"), e.getMessage());
        assertTrue(e.getMessage().contains("无法识别的键"), e.getMessage());
    }

    // ============================== 夹具 ==============================

    /** 一份最小的合法 DATABASE 配置：连接串 + 用户的读取来源由调用方按用例补。 */
    private static Map<String, Object> config() {
        Map<String, Object> config = new LinkedHashMap<>();
        config.put("url", MYSQL_URL);
        return config;
    }

    private static Map<String, Object> config(Map<String, Object> objects) {
        Map<String, Object> config = config();
        config.put(ObjectSyncConfig.KEY_OBJECTS, objects);
        return config;
    }

    private static Map<String, Object> objects(String objectType, Map<String, Object> block) {
        Map<String, Object> objects = new LinkedHashMap<>();
        objects.put(objectType, block);
        return objects;
    }

    private static Map<String, Object> block(String table, String primaryKeyColumn,
                                             Map<String, String> columnMapping) {
        Map<String, Object> block = new LinkedHashMap<>();
        block.put(ObjectSyncConfig.KEY_TABLE, table);
        block.put(ObjectSyncConfig.KEY_PRIMARY_KEY_COLUMN, primaryKeyColumn);
        block.put(ObjectSyncConfig.KEY_COLUMN_MAPPING, columnMapping);
        return block;
    }

    /** 入站专用块：没有表名，只有读取语句，因此 {@code canWrite()} 为假。 */
    private static Map<String, Object> blockWithQuery(String sourceQuery, Map<String, String> columnMapping) {
        Map<String, Object> block = new LinkedHashMap<>();
        block.put(ObjectSyncConfig.KEY_SOURCE_QUERY, sourceQuery);
        block.put(ObjectSyncConfig.KEY_COLUMN_MAPPING, columnMapping);
        return block;
    }

    private static Map<String, Object> roleBlockWithQuery(String sourceQuery) {
        return blockWithQuery(sourceQuery, mapping("code", "role_code", "name", "role_name"));
    }

    /** 顺序敏感的断言要用 LinkedHashMap：{@code Map.of} 的遍历顺序随 JVM 变化。 */
    private static Map<String, String> mapping(String... fieldThenColumn) {
        Map<String, String> mapping = new LinkedHashMap<>();
        for (int i = 0; i + 1 < fieldThenColumn.length; i += 2) {
            mapping.put(fieldThenColumn[i], fieldThenColumn[i + 1]);
        }
        return mapping;
    }

    private static Map<String, Object> push(String key, Object value) {
        Map<String, Object> push = new LinkedHashMap<>();
        push.put(key, value);
        return push;
    }
}
