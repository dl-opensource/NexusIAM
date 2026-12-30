package com.nexusiam.sync.connector;

import com.nexusiam.identity.support.UserStatusFlow;
import com.nexusiam.sync.SyncConstants;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.util.ArrayList;
import java.util.Arrays;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * DATABASE 反向推送的 UPSERT 计划（纯函数，无 Spring / 无 JDBC / 无数据库）。
 *
 * <p>表名与列名来自管理员配置，它们是 SQL <b>标识符</b>——
 * 标识符无法用 {@code ?} 参数化，只能拼接。读侧可以接受整条 {@code userQuery}，
 * 是因为 {@code DatabaseConnector.requireReadOnly} 拦住了非 SELECT 与分号；写侧没有等价边界，
 * 一条 {@code UPDATE … ; DROP TABLE …} 就能破坏<b>客户方的</b>权威库。因此这里逐条固定三件事：
 * 危险标识符一律拒绝、生成的语句里除标识符外没有任何字面值、待绑定的值个数与占位符个数严格相等。</p>
 *
 * <p>最后一条不是形式检查：MySQL 的 {@code ON DUPLICATE KEY UPDATE} 用占位符把每个非主键值
 * 再绑一遍（{@code VALUES(col)} 自 8.0.20 起废弃，而推送目标是外部库，版本不受本平台控制），
 * 于是两种方言的绑定个数不同。个数一旦对不上，{@code setObject} 的序号就整体错位——
 * 邮箱写进手机号列这类错误不会报错，只会静默写错列。</p>
 */
class DatabasePushPlanTest {

    /** 主键列由 externalId 提供，另有两列——够覆盖「主键在前、非主键重复绑定」的全部形态。 */
    private static final Map<String, String> MAPPING = mapping(
            "externalId", "external_id",
            "username", "login_name",
            "status", "account_status");

    // ============================== 标识符闸门 ==============================

    @Test
    @DisplayName("标识符闸门：注入、空白、点号、$、引号、注释、空串与 null 一律拒绝")
    void identifierGateRejectsEverythingDangerous() {
        List<String> rejected = List.of(
                "users; DROP TABLE x",
                "users;--",
                "a b",
                "tbl.col",
                "col$",
                "`tbl`",
                "\"tbl\"",
                "[tbl]",
                "1abc",
                "tbl/**/x",
                "tbl or 1=1",
                "用户表",
                "",
                "   ",
                "\n");
        for (String value : rejected) {
            IllegalArgumentException error = assertThrows(IllegalArgumentException.class,
                    () -> DatabasePushPlan.requireIdentifier(value, "列"),
                    "本该拒绝的标识符被放行了: [" + value + "]");
            assertFalse(error.getMessage().isBlank(), "拒绝时必须给出可读的中文原因");
        }
        assertThrows(IllegalArgumentException.class,
                () -> DatabasePushPlan.requireIdentifier(null, "列"), "null 标识符必须拒绝");
    }

    @Test
    @DisplayName("标识符闸门放行合法写法，并且原样返回（trim 之后不加任何引号）")
    void identifierGateAcceptsPlainNames() {
        assertEquals("hr_user", DatabasePushPlan.requireIdentifier("hr_user", "表"));
        assertEquals("external_id", DatabasePushPlan.requireIdentifier("  external_id  ", "列"));
        assertEquals("_tmp", DatabasePushPlan.requireIdentifier("_tmp", "列"));
        assertEquals("Col1", DatabasePushPlan.requireIdentifier("Col1", "列"));
    }

    @Test
    @DisplayName("写侧标识符正则比读侧那条严：不放行 $ 与 表名.列名")
    void pushIdentifierPatternIsStricterThanTheReadSideOne() {
        assertTrue(DatabasePushPlan.SAFE_SQL_IDENTIFIER.matcher("updated_at").matches());
        assertFalse(DatabasePushPlan.SAFE_SQL_IDENTIFIER.matcher("t.updated_at").matches(),
                "读侧的 incrementalColumn 合法地可以写成 t.updated_at，写侧不行——"
                        + "点号跨表引用会让 UPSERT 打到别的表上");
        assertFalse(DatabasePushPlan.SAFE_SQL_IDENTIFIER.matcher("col$").matches());
    }

    @Test
    @DisplayName("非法表名 / 非法列名在生成阶段就被拦下，不会拼进任何语句")
    void buildRejectsUnsafeIdentifiers() {
        assertThrows(IllegalArgumentException.class,
                () -> DatabasePushPlan.build(DatabasePushPlan.Dialect.MYSQL,
                        "users; DROP TABLE x", "id", MAPPING, null, null));
        assertThrows(IllegalArgumentException.class,
                () -> DatabasePushPlan.build(DatabasePushPlan.Dialect.MYSQL,
                        "hr_user", "id; --", MAPPING, null, null));
        assertThrows(IllegalArgumentException.class,
                () -> DatabasePushPlan.build(DatabasePushPlan.Dialect.MYSQL,
                        "hr_user", "id", mapping("externalId", "id", "email", "mail; DROP TABLE t"),
                        null, null));
    }

    // ============================== 语句形态 ==============================

    @Test
    @DisplayName("MySQL 形态：主键列在前、不进更新子句，非主键列各占两个占位符")
    void mySqlUpsertShape() {
        DatabasePushPlan plan = DatabasePushPlan.build(DatabasePushPlan.Dialect.MYSQL,
                "hr_user", "external_id", MAPPING, null, null);

        assertEquals("INSERT INTO hr_user (external_id, login_name, account_status) VALUES (?, ?, ?) "
                + "ON DUPLICATE KEY UPDATE login_name = ?, account_status = ?", plan.sql());
        assertEquals(List.of("external_id", "login_name", "account_status"), plan.columns());
        assertEquals(List.of("externalId", "username", "status"), plan.fields());
    }

    @Test
    @DisplayName("PostgreSQL 形态：ON CONFLICT 指名主键列，更新子句用 EXCLUDED 不再占位")
    void postgreUpsertShape() {
        DatabasePushPlan plan = DatabasePushPlan.build(DatabasePushPlan.Dialect.POSTGRES,
                "hr_user", "external_id", MAPPING, null, null);

        assertEquals("INSERT INTO hr_user (external_id, login_name, account_status) VALUES (?, ?, ?) "
                + "ON CONFLICT (external_id) DO UPDATE SET login_name = EXCLUDED.login_name, "
                + "account_status = EXCLUDED.account_status", plan.sql());
    }

    @Test
    @DisplayName("生成的语句里除标识符外没有任何字面值，也没有引号、分号与注释")
    void sqlCarriesNoLiteralValues() {
        for (DatabasePushPlan.Dialect dialect : DatabasePushPlan.Dialect.values()) {
            DatabasePushPlan plan = DatabasePushPlan.build(dialect, "hr_user", "external_id",
                    fullMapping(), "1", "0");
            String sql = plan.sql();

            assertFalse(sql.contains("'"), dialect + ": 语句里出现了单引号，说明有值被拼进了 SQL");
            assertFalse(sql.contains("\""), dialect + ": 语句里出现了双引号");
            assertFalse(sql.contains(";"), dialect + ": 语句里出现了分号，可以接第二条语句");
            assertFalse(sql.contains("--"), dialect + ": 语句里出现了行注释");
            assertFalse(sql.contains("/*"), dialect + ": 语句里出现了块注释");
            // 状态值 "1" / "0" 是配置项，必须走占位符绑定，绝不能出现在语句文本里
            assertFalse(sql.contains("= 1"), dialect + ": 状态值被拼进了语句");
            assertFalse(sql.contains("= 0"), dialect + ": 状态值被拼进了语句");

            Set<String> allowed = allowedTokens(plan);
            for (String token : tokensOf(sql)) {
                assertTrue(allowed.contains(token.toUpperCase(Locale.ROOT)),
                        dialect + ": 语句里出现了既不是关键字、也不是已校验标识符的片段 [" + token
                                + "]——它只可能是被拼进去的字面值");
            }
        }
    }

    @Test
    @DisplayName("待绑定值的个数与占位符个数严格相等：MySQL 2n-1、PostgreSQL n")
    void valueCountMatchesPlaceholderCount() {
        OutboundUser user = user("e-1", "zhangsan", UserStatusFlow.ACTIVE);

        DatabasePushPlan mySql = DatabasePushPlan.build(DatabasePushPlan.Dialect.MYSQL,
                "hr_user", "external_id", MAPPING, null, null);
        assertEquals(placeholders(mySql.sql()), mySql.values(user).size(),
                "MySQL 的绑定个数与占位符个数不一致，setObject 的序号会整体错位");
        assertEquals(2 * mySql.columns().size() - 1, mySql.values(user).size());

        DatabasePushPlan postgre = DatabasePushPlan.build(DatabasePushPlan.Dialect.POSTGRES,
                "hr_user", "external_id", MAPPING, null, null);
        assertEquals(placeholders(postgre.sql()), postgre.values(user).size());
        assertEquals(postgre.columns().size(), postgre.values(user).size());
    }

    @Test
    @DisplayName("MySQL 的绑定顺序：INSERT 的全部列，再按列顺序重复每个非主键值")
    void mySqlBindsNonPrimaryKeyValuesTwiceInColumnOrder() {
        DatabasePushPlan plan = DatabasePushPlan.build(DatabasePushPlan.Dialect.MYSQL,
                "hr_user", "external_id", MAPPING, "ENABLED", "DISABLED");

        List<Object> values = plan.values(user("e-1", "zhangsan", UserStatusFlow.ACTIVE));

        assertEquals(List.of("e-1", "zhangsan", "ENABLED", "zhangsan", "ENABLED"), values,
                "主键值只绑一遍，其余每列绑两遍（INSERT 一遍、UPDATE 一遍）");
        assertEquals("e-1", plan.primaryKeyValue(user("e-1", "zhangsan", UserStatusFlow.ACTIVE)));
    }

    // ============================== 取值与状态归一 ==============================

    @Test
    @DisplayName("状态列写出去的是映射后的配置值，不是 IAM 的状态枚举原值")
    void statusIsMappedThroughTheConfiguredValues() {
        DatabasePushPlan plan = DatabasePushPlan.build(DatabasePushPlan.Dialect.POSTGRES,
                "hr_user", "external_id", MAPPING, "1", "0");

        assertEquals("1", plan.values(user("e-1", "u", UserStatusFlow.ACTIVE)).get(2));
        assertEquals("1", plan.values(user("e-1", "u", UserStatusFlow.PENDING_ACTIVATION)).get(2));
        assertEquals("0", plan.values(user("e-1", "u", UserStatusFlow.SUSPENDED)).get(2));
        assertEquals("0", plan.values(user("e-1", "u", UserStatusFlow.OFFBOARDED)).get(2));
        assertEquals("0", plan.values(user("e-1", "u", UserStatusFlow.LOCKED)).get(2));
    }

    @Test
    @DisplayName("停用/离职/锁定都算「非启用」，与 SCIM 侧同一套判定；null 状态按启用处理")
    void isActiveFollowsTheUserStatusVocabulary() {
        DatabasePushPlan plan = plan();

        assertTrue(plan.isActive(user("e-1", "u", UserStatusFlow.ACTIVE)));
        assertTrue(plan.isActive(user("e-1", "u", UserStatusFlow.PENDING_ACTIVATION)));
        assertTrue(plan.isActive(user("e-1", "u", null)),
                "状态为空时按启用写：删掉一个还没同步到状态的用户不该让他被停用");
        assertFalse(plan.isActive(user("e-1", "u", UserStatusFlow.SUSPENDED)));
        assertFalse(plan.isActive(user("e-1", "u", UserStatusFlow.OFFBOARDED)));
        assertFalse(plan.isActive(user("e-1", "u", UserStatusFlow.LOCKED)));
        assertFalse(plan.isActive(user("e-1", "u", "suspended")), "判定必须大小写不敏感");
    }

    @Test
    @DisplayName("缺省状态值就是 nxi_user.status 的字面量，客户方没配也能跑")
    void statusValuesFallBackToTheIamVocabulary() {
        DatabasePushPlan plan = DatabasePushPlan.from(userConfig(), DatabasePushPlan.Dialect.MYSQL);

        assertEquals(UserStatusFlow.ACTIVE, plan.statusValueActive());
        assertEquals(UserStatusFlow.SUSPENDED, plan.statusValueDisabled());
        assertEquals("ACTIVE", DatabasePushPlan.DEFAULT_STATUS_ACTIVE);
        assertEquals("SUSPENDED", DatabasePushPlan.DEFAULT_STATUS_DISABLED);
    }

    @Test
    @DisplayName("块里配了状态值就用块里的：这是唯一一处能改状态值的地方")
    void statusValuesComeFromTheObjectBlock() {
        DatabasePushPlan plan = DatabasePushPlan.from(userConfig(
                "statusValueActive", "1",
                "statusValueDisabled", "0"), DatabasePushPlan.Dialect.MYSQL);

        assertEquals("1", plan.statusValueActive());
        assertEquals("0", plan.statusValueDisabled());
    }

    @Test
    @DisplayName("主键取不到值时 primaryKeyValue 返回 null——调用方据此跳过该用户")
    void nullPrimaryKeyIsDetectable() {
        DatabasePushPlan plan = plan();

        assertNull(plan.primaryKeyValue(user(null, "zhangsan", UserStatusFlow.ACTIVE)),
                "主键为空时必须能被识别出来：MySQL 的 ON DUPLICATE KEY UPDATE 不会触发，"
                        + "若目标表主键又是自增列，每轮同步都会插出一条新行");
        assertNull(plan.primaryKeyValue(null), "user 为 null 时不能抛 NPE");
        // 空白串由调用方判（DatabaseConnector.missingPrimaryKey 用 isBlank）：
        // 这里原样返回，是因为「空白算不算空」是推送策略，不是取值语义
        assertEquals("  ", plan.primaryKeyValue(user("  ", "zhangsan", UserStatusFlow.ACTIVE)));
    }

    @Test
    @DisplayName("orgExternalIds 逗号连接后写进一列，一个组织都没有时写 NULL 而不是空串")
    void orgExternalIdsAreJoinedOrNulled() {
        DatabasePushPlan plan = DatabasePushPlan.build(DatabasePushPlan.Dialect.POSTGRES,
                "hr_user", "external_id", mapping(
                        "externalId", "external_id",
                        "orgExternalIds", "org_codes"), null, null);

        assertEquals("D001,D002", plan.values(user("e-1", "u", "ACTIVE", List.of("D001", " D002 "))).get(1));
        // Arrays.asList 而不是 List.of：JSON 反序列化出来的数组合法地含 null，List.of 会直接抛 NPE
        assertEquals("D001", plan.values(user("e-1", "u", "ACTIVE", Arrays.asList("D001", "", null))).get(1));
        assertNull(plan.values(user("e-1", "u", "ACTIVE", List.of())).get(1));
        assertNull(plan.values(user("e-1", "u", "ACTIVE", null)).get(1),
                "orgExternalIds 为 null 时不能抛 NPE，也不能写空串——空串在客户方库里是一个值");
    }

    @Test
    @DisplayName("扩展属性用 attributes.<键> 寻址，属性没值时写 NULL")
    void attributeFieldsAreAddressedWithThePrefix() {
        DatabasePushPlan plan = DatabasePushPlan.build(DatabasePushPlan.Dialect.POSTGRES,
                "hr_user", "external_id", mapping(
                        "externalId", "external_id",
                        "attributes.costCenter", "cost_center"), null, null);

        Map<String, Object> attributes = new LinkedHashMap<>();
        attributes.put("costCenter", "CC-01");
        OutboundUser withValue = OutboundUser.builder()
                .externalId("e-1").status("ACTIVE").attributes(attributes).build();
        OutboundUser withoutValue = OutboundUser.builder().externalId("e-2").status("ACTIVE").build();

        assertEquals("CC-01", plan.values(withValue).get(1));
        assertNull(plan.values(withoutValue).get(1));
    }

    @Test
    @DisplayName("昵称与真实姓名是两个字段，不会都写进 displayName")
    void nicknameAndRealNameAreSeparate() {
        DatabasePushPlan plan = DatabasePushPlan.build(DatabasePushPlan.Dialect.POSTGRES,
                "hr_user", "external_id", mapping(
                        "externalId", "external_id",
                        "nickname", "nick",
                        "realName", "real_name",
                        "displayName", "display_name"), null, null);

        OutboundUser user = OutboundUser.builder()
                .externalId("e-1").nickname("小张").realName("张三").displayName("张三（研发）")
                .status("ACTIVE").build();

        assertEquals(List.of("e-1", "小张", "张三", "张三（研发）"), plan.values(user));
    }

    // ============================== 映射校验 ==============================

    @Test
    @DisplayName("columnMapping 的 IAM 侧只认 PUSH_FIELDS 与 attributes.*，词表外的名字直接拒绝")
    void unknownPushFieldIsRejected() {
        IllegalArgumentException error = assertThrows(IllegalArgumentException.class,
                () -> DatabasePushPlan.build(DatabasePushPlan.Dialect.MYSQL, "hr_user", "external_id",
                        mapping("externalId", "external_id", "primaryOrgId", "org_id"), null, null));

        assertTrue(error.getMessage().contains("primaryOrgId"), "报错要点名是哪个字段不被支持");
        assertTrue(error.getMessage().contains("attributes."), "报错要说明扩展属性的正确写法");
        // primaryOrgId 只在入站的 syncTarget 词表里有：出站载荷是 OutboundUser，它没这一项
        assertFalse(DatabasePushPlan.PUSH_FIELDS.contains("primaryOrgId"));
        // 统一配置下这道闸门在 ObjectSyncConfig.parse 就先吃到了（「词表外」），
        // build 这一层是第二道防线：两者的词表必须一致，否则保存期与运行期会不一致
        assertFalse(ObjectSyncConfig.vocabularyOf(SyncConstants.OBJECT_USER).contains("primaryOrgId"));
    }

    @Test
    @DisplayName("attributes. 后面为空、以及彻底未知的字段名，都在生成阶段被拒绝")
    void malformedAttributeFieldIsRejected() {
        assertThrows(IllegalArgumentException.class, () -> DatabasePushPlan.build(
                DatabasePushPlan.Dialect.MYSQL, "hr_user", "external_id",
                mapping("externalId", "external_id", "attributes.", "c"), null, null));
        assertThrows(IllegalArgumentException.class, () -> DatabasePushPlan.build(
                DatabasePushPlan.Dialect.MYSQL, "hr_user", "external_id",
                mapping("externalId", "external_id", "noSuchField", "c"), null, null));
    }

    @Test
    @DisplayName("字段名大小写不敏感，但落库时归一到 PUSH_FIELDS 里的规范写法")
    void pushFieldNamesAreCaseInsensitive() {
        DatabasePushPlan plan = DatabasePushPlan.build(DatabasePushPlan.Dialect.POSTGRES,
                "hr_user", "external_id", mapping("EXTERNALID", "external_id", "Email", "mail"), null, null);

        assertEquals(List.of("externalId", "email"), plan.fields());
    }

    // ============================== 统一配置（config.objects.USER） ==============================

    /**
     * 这一组固定「表名 + 主键列 + 列映射只配一次」这条约束的出站一侧：计划完全从
     * {@code objects.USER} 那一块生成，配置里没有第二处能描述用户的推送目标。
     * {@code DatabasePushPlan.from} 同时是运行时（{@code DatabaseConnector.userPushPlan}）与保存期
     * （{@code SourceConfigValidator.validateDatabasePush}）的入口。
     */
    @Test
    @DisplayName("用户推送计划完全来自 objects.USER 那一块：表名、主键列、列映射与状态值")
    void planIsBuiltEntirelyFromTheUserObjectBlock() {
        DatabasePushPlan plan = DatabasePushPlan.from(userConfig(), DatabasePushPlan.Dialect.MYSQL);

        assertEquals("hr_user", plan.table());
        assertEquals(List.of("external_id", "login_name", "account_status"), plan.columns());
        assertEquals(List.of("externalId", "username", "status"), plan.fields());
        assertEquals("INSERT INTO hr_user (external_id, login_name, account_status) VALUES (?, ?, ?) "
                + "ON DUPLICATE KEY UPDATE login_name = ?, account_status = ?", plan.sql());
    }

    @Test
    @DisplayName("入站专用字段被出站这一腿剔掉，不会绑出一个恒为 NULL 的列")
    void inboundOnlyFieldsNeverReachThePushPlan() {
        DatabasePushPlan plan = DatabasePushPlan.from(userConfig(
                        "columnMapping", mapping("externalId", "external_id", "username", "login_name",
                                "hireDate", "hire_date", "lastModified", "updated_at")),
                DatabasePushPlan.Dialect.POSTGRES);

        assertEquals(List.of("external_id", "login_name"), plan.columns(),
                "hireDate / lastModified 不在 OutboundUser 上，照绑只会得到一个恒为 NULL 的列");
        assertFalse(plan.sql().contains("hire_date"), plan.sql());
        assertFalse(plan.sql().contains("updated_at"), plan.sql());
    }

    @Test
    @DisplayName("块缺失、只配了读取语句、或主键列不止一个，都在生成阶段被拒并说清是哪种")
    void everyRequiredPieceIsChecked() {
        assertTrue(assertThrows(IllegalArgumentException.class,
                        () -> DatabasePushPlan.from(null, DatabasePushPlan.Dialect.MYSQL))
                .getMessage().contains("缺少用户同步配置"));

        Map<String, Object> readOnly = new LinkedHashMap<>();
        readOnly.put("sourceQuery", "SELECT external_id, login_name FROM v_user");
        readOnly.put("columnMapping", mapping("externalId", "external_id", "username", "login_name"));
        IllegalArgumentException noTable = assertThrows(IllegalArgumentException.class,
                () -> DatabasePushPlan.from(ObjectSyncConfig.parse(SyncConstants.OBJECT_USER, readOnly),
                        DatabasePushPlan.Dialect.MYSQL));
        assertTrue(noTable.getMessage().contains("只能入站读取"), noTable.getMessage());

        // 通用计划（其余五类）接受两列组合键，用户这一块不接受：用户表的冲突目标就是一列。
        // 保存期与运行期都走 from，所以两列主键的 USER 块在保存时就被拦住，不会等到第一次推送才失败。
        IllegalArgumentException twoKeys = assertThrows(IllegalArgumentException.class,
                () -> DatabasePushPlan.from(userConfig(
                                "primaryKeyColumn", List.of("external_id", "login_name"),
                                "columnMapping", mapping("externalId", "external_id",
                                        "username", "login_name", "email", "mail")),
                        DatabasePushPlan.Dialect.MYSQL));
        assertTrue(twoKeys.getMessage().contains("主键列必须恰好 1 个"), twoKeys.getMessage());

        assertTrue(assertThrows(IllegalArgumentException.class, () -> DatabasePushPlan.build(
                null, "hr_user", "external_id", MAPPING, null, null)).getMessage().contains("方言"));
        assertTrue(assertThrows(IllegalArgumentException.class, () -> DatabasePushPlan.build(
                DatabasePushPlan.Dialect.MYSQL, "hr_user", "external_id", Map.of(), null, null))
                .getMessage().contains("columnMapping"));
    }

    @Test
    @DisplayName("拒绝同一列被两个字段映射时：UPSERT 会让后写的值静默覆盖前一个")
    void duplicateTargetColumnIsRejected() {
        IllegalArgumentException error = assertThrows(IllegalArgumentException.class,
                () -> DatabasePushPlan.build(DatabasePushPlan.Dialect.MYSQL, "hr_user", "external_id",
                        mapping("externalId", "external_id", "email", "contact", "mobile", "CONTACT"),
                        null, null));

        assertTrue(error.getMessage().contains("contact") || error.getMessage().contains("CONTACT"),
                "报错要点名冲突的那一列: " + error.getMessage());
    }

    @Test
    @DisplayName("主键列必须出现在映射里，且除主键外至少还要有一列")
    void primaryKeyMustBeMappedAndAtLeastOneOtherColumnIsRequired() {
        IllegalArgumentException noPk = assertThrows(IllegalArgumentException.class,
                () -> DatabasePushPlan.build(DatabasePushPlan.Dialect.MYSQL, "hr_user", "external_id",
                        mapping("username", "login_name"), null, null));
        assertTrue(noPk.getMessage().contains("external_id"),
                "UPSERT 靠主键列定位目标行，没映射就无法生成语句");

        IllegalArgumentException onlyPk = assertThrows(IllegalArgumentException.class,
                () -> DatabasePushPlan.build(DatabasePushPlan.Dialect.MYSQL, "hr_user", "external_id",
                        mapping("externalId", "external_id"), null, null));
        assertTrue(onlyPk.getMessage().contains("冲突时无字段可更新"));
    }

    // ============================== 方言判定 ==============================

    @Test
    @DisplayName("按连接串前缀判定方言，大小写与前后空白都不影响")
    void dialectFromJdbcUrl() {
        assertEquals(DatabasePushPlan.Dialect.MYSQL,
                DatabasePushPlan.Dialect.ofJdbcUrl("jdbc:mysql://127.0.0.1:3306/hr"));
        assertEquals(DatabasePushPlan.Dialect.MYSQL,
                DatabasePushPlan.Dialect.ofJdbcUrl("  JDBC:MariaDB://127.0.0.1:3306/hr  "));
        assertEquals(DatabasePushPlan.Dialect.POSTGRES,
                DatabasePushPlan.Dialect.ofJdbcUrl("jdbc:postgresql://127.0.0.1:5432/hr"));
    }

    @Test
    @DisplayName("按目标库产品名判定方言")
    void dialectFromProductName() {
        assertEquals(DatabasePushPlan.Dialect.MYSQL, DatabasePushPlan.Dialect.ofProductName("MySQL"));
        assertEquals(DatabasePushPlan.Dialect.MYSQL, DatabasePushPlan.Dialect.ofProductName("MariaDB"));
        assertEquals(DatabasePushPlan.Dialect.POSTGRES,
                DatabasePushPlan.Dialect.ofProductName("PostgreSQL"));
        assertThrows(IllegalArgumentException.class,
                () -> DatabasePushPlan.Dialect.ofProductName("Oracle"));
        assertTrue(assertThrows(IllegalArgumentException.class,
                () -> DatabasePushPlan.Dialect.ofProductName(null)).getMessage()
                .contains(DatabasePushPlan.Dialect.supportedLabel()));
    }

    @Test
    @DisplayName("方言不支持时拒绝，且绝不把连接串原样回显——那串里通常带着口令")
    void unsupportedDialectNeverEchoesTheUrl() {
        String withCredentials = "mysql://root:hunter2@db.internal.example.com:3306/hr";
        IllegalArgumentException error = assertThrows(IllegalArgumentException.class,
                () -> DatabasePushPlan.Dialect.ofJdbcUrl(withCredentials));

        String message = error.getMessage();
        assertFalse(message.contains("hunter2"), "口令被写进了异常文本，它会一路进到审计日志");
        assertFalse(message.contains("db.internal.example.com"), "主机名被回显了");
        assertFalse(message.contains("root"), "用户名被回显了");
        assertTrue(message.contains("非 jdbc: 开头的连接串"), "不是 jdbc: 开头时应完全不回显原值: " + message);
        assertTrue(message.contains(DatabasePushPlan.Dialect.supportedLabel()), "报错要点名支持哪些目标库");

        IllegalArgumentException oracle = assertThrows(IllegalArgumentException.class,
                () -> DatabasePushPlan.Dialect.ofJdbcUrl("jdbc:oracle:thin:@db.internal:1521:orcl"));
        assertTrue(oracle.getMessage().contains("jdbc:oracle:"), "应只回显协议前缀: " + oracle.getMessage());
        assertFalse(oracle.getMessage().contains("db.internal"), "主机名被回显了");
        assertFalse(oracle.getMessage().contains("1521"), "端口被回显了");
        assertFalse(oracle.getMessage().contains("orcl"), "库名被回显了");
    }

    // ============================== 断言辅助 ==============================

    private static DatabasePushPlan plan() {
        return DatabasePushPlan.build(DatabasePushPlan.Dialect.POSTGRES,
                "hr_user", "external_id", MAPPING, null, null);
    }

    /** 把每个可推送字段都映射上一列，这样任何字段被拼进语句都能被 token 断言抓到。 */
    private static Map<String, String> fullMapping() {
        Map<String, String> mapping = new LinkedHashMap<>();
        mapping.put("externalId", "external_id");
        int index = 0;
        for (String field : DatabasePushPlan.PUSH_FIELDS) {
            if (!"externalId".equals(field)) {
                mapping.put(field, "col_" + (index++));
            }
        }
        return mapping;
    }

    private static Map<String, String> mapping(String... pairs) {
        Map<String, String> result = new LinkedHashMap<>();
        for (int i = 0; i < pairs.length; i += 2) {
            result.put(pairs[i], pairs[i + 1]);
        }
        return result;
    }

    /**
     * 统一配置里用户那一块的最小可写形态，再按键值对覆盖。
     *
     * <p>刻意走 {@link ObjectSyncConfig#parse} 而不是直接 new：这一层校验（词表、标识符、
     * 入站定位字段、主键列必须出现在映射里）是生产路径的一部分，绕过它得到的结果不代表真实配置。</p>
     */
    private static ObjectSyncConfig userConfig(Object... overrides) {
        Map<String, Object> block = new LinkedHashMap<>();
        block.put("table", "hr_user");
        block.put("primaryKeyColumn", "external_id");
        block.put("columnMapping", MAPPING);
        for (int i = 0; i < overrides.length; i += 2) {
            block.put(String.valueOf(overrides[i]), overrides[i + 1]);
        }
        return ObjectSyncConfig.parse(SyncConstants.OBJECT_USER, block);
    }

    private static OutboundUser user(String externalId, String username, String status) {
        return OutboundUser.builder()
                .userId(11L).externalId(externalId).username(username).status(status).build();
    }

    private static OutboundUser user(String externalId, String username, String status,
                                     List<String> orgExternalIds) {
        return OutboundUser.builder()
                .userId(11L).externalId(externalId).username(username).status(status)
                .orgExternalIds(orgExternalIds).build();
    }

    private static int placeholders(String sql) {
        int count = 0;
        for (int i = 0; i < sql.length(); i++) {
            if (sql.charAt(i) == '?') {
                count++;
            }
        }
        return count;
    }

    /** 把语句按结构字符切开，占位符丢掉，剩下的每个片段都必须能被解释。 */
    private static List<String> tokensOf(String sql) {
        List<String> tokens = new ArrayList<>();
        for (String token : sql.split("[(),\\s=.]+")) {
            if (!token.isBlank() && !"?".equals(token)) {
                tokens.add(token);
            }
        }
        return tokens;
    }

    /** 关键字 + 已通过校验的标识符；除此之外的任何片段都只可能是被拼进去的字面值。 */
    private static Set<String> allowedTokens(DatabasePushPlan plan) {
        Set<String> allowed = new LinkedHashSet<>(Set.of(
                "INSERT", "INTO", "VALUES", "ON", "DUPLICATE", "KEY", "UPDATE",
                "CONFLICT", "DO", "SET", "EXCLUDED"));
        allowed.add(plan.table().toUpperCase(Locale.ROOT));
        plan.columns().forEach(column -> allowed.add(column.toUpperCase(Locale.ROOT)));
        return allowed;
    }
}
