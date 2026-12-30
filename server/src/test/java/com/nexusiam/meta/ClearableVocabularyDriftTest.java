package com.nexusiam.meta;

import com.nexusiam.identity.service.UserService;
import com.nexusiam.sync.mapping.FieldMapper;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.Map;
import java.util.Set;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * 校验「可清空字段词表」与据此生成 SQL 的代码保持一致。
 *
 * <p>{@link UserService#CLEARABLE_USER_FIELDS} 是<b>判据</b>，不是实现：它只决定
 * {@code clearUserColumns} 是否接受一个字段名。将某一列写成 NULL 的是
 * {@code userClearWrapper} 中的 {@code set(toClear.contains("…"), …)}，
 * 而该列本次请求的值由 {@code clearableValuesOf} 的 {@code values.put("…", …)} 决定。
 * 三份清单各自独立，任一份缺少一项的表现都是<b>静默失效</b>：</p>
 *
 * <ul>
 *   <li>词表有、wrapper 没有：{@code toClear} 接受该名字，SET 子句中却没有对应列，
 *       清空请求被忽略，界面无异常表现；</li>
 *   <li>词表有、{@code values} 没有：该列取不到本次请求的值，
 *       {@code isBlank} 判定不会执行，同样无法清空；</li>
 *   <li>词表中包含 DDL 上 NOT NULL 的列：清空语句在运行期抛出 SQL 异常，
 *       使一次普通的表单保存返回 500。</li>
 * </ul>
 *
 * <p>这三种情形无法通过执行代码断言（需要完整 Spring 上下文与真实数据库），因此扫描源码与 DDL。
 * 扫描正则只匹配各自唯一的写法。</p>
 *
 * <p>另外固定一条<b>跨模块</b>不变式：同步能清空的列必须也是同步能写的列。
 * 若 {@code FieldMapper.SUPPORTED_TARGETS} 中出现可清空但不在 {@code MERGE_FIELDS} 中的名字，
 * 该列将只被同步清空、永不被赋值。</p>
 */
class ClearableVocabularyDriftTest {

    /** {@code userClearWrapper} 里逐列 SET 的那一种写法，全文件唯一。 */
    private static final Pattern WRAPPER_COLUMN = Pattern.compile("toClear\\.contains\\(\"([^\"]+)\"\\)");

    /** 控制台 / CSV 路径的取值表；{@code update.get} 把它与同步路径那一份（{@code request.get}）区分开。 */
    private static final Pattern ENTITY_VALUES = Pattern.compile("values\\.put\\(\"([^\"]+)\",\\s*update\\.get");

    /** 同步路径的取值表。 */
    private static final Pattern REQUEST_VALUES = Pattern.compile("values\\.put\\(\"([^\"]+)\",\\s*request\\.get");

    /** DDL 里的列定义行：四空格缩进 + 小写蛇形列名；PRIMARY/UNIQUE/KEY/CONSTRAINT 是大写，天然不匹配。 */
    private static final Pattern COLUMN_LINE = Pattern.compile("^ {4}([a-z][a-z0-9_]*)\\s");

    // ============================== 词表 ↔ wrapper ==============================

    @Test
    @DisplayName("userClearWrapper 逐列 SET 的字段名 == CLEARABLE_USER_FIELDS，逐项相等")
    void clearWrapperRecognisesEveryClearableField() throws IOException {
        Set<String> setColumns = literals(WRAPPER_COLUMN, sourceOf(UserService.class));
        assertEquals(UserService.CLEARABLE_USER_FIELDS, setColumns,
                "userClearWrapper 与 CLEARABLE_USER_FIELDS 不一致。词表中多出的名字会被 clearUserColumns 接受，"
                        + "但 SET 子句中没有对应列，清空请求被静默忽略；"
                        + "wrapper 中多出的列则永远进不了 toClear，属于无效代码。");
    }

    // ============================== 词表 ↔ 取值表 ==============================

    @Test
    @DisplayName("clearableValuesOf(UserEntity) 的键 == CLEARABLE_USER_FIELDS，逐项相等")
    void entityValueMapCarriesEveryClearableField() throws IOException {
        Set<String> keys = literals(ENTITY_VALUES, sourceOf(UserService.class));
        assertEquals(UserService.CLEARABLE_USER_FIELDS, keys,
                "取值表少一格，那一列就永远拿不到「本次请求的值」，isBlank 判定走不到，清空静默失效");
    }

    @Test
    @DisplayName("同步路径的取值表 == SUPPORTED_TARGETS ∩ CLEARABLE_USER_FIELDS：能清空的列必须带着值")
    void syncValueMapCarriesExactlyTheColumnsSyncCanGovern() throws IOException {
        Set<String> keys = literals(REQUEST_VALUES, sourceOf(UserService.class));
        Set<String> expected = new LinkedHashSet<>();
        for (String target : FieldMapper.SUPPORTED_TARGETS) {
            if (UserService.CLEARABLE_USER_FIELDS.contains(target)) {
                expected.add(target);
            }
        }
        assertFalse(expected.isEmpty(), "交集为空，判据已失效，需一并更新本测试");
        assertEquals(expected, keys,
                "UserUpsertRequest 的取值表与映射可列出的可清空列不一致。缺少一项的后果最严重："
                        + "映射规则已列出该字段、governed 中包含它、源值也确实为空，但取值表不提供该列的值，"
                        + "于是它永远不会被清空，源系统已删除的手机号在 IAM 中长期保留，"
                        + "继续为已离职人员接收找回口令与登录验证码。");
    }

    // ============================== 同步：能清空 ⇒ 能写入 ==============================

    @Test
    @DisplayName("同步能清空的每一列也必须出现在 FIELD_MERGE 的合并字段中：只清不写会使该列永不被赋值")
    void everyColumnSyncCanClearIsAlsoAColumnSyncCanMerge() {
        Set<String> clearableButNotMergeable = new LinkedHashSet<>();
        for (String target : FieldMapper.SUPPORTED_TARGETS) {
            if (UserService.CLEARABLE_USER_FIELDS.contains(target)
                    && !UserService.MERGE_FIELDS.contains(target)) {
                clearableButNotMergeable.add(target);
            }
        }
        assertTrue(clearableButNotMergeable.isEmpty(),
                "这些列同步能把它清空、却永远不会给它赋值: " + clearableButNotMergeable
                        + "。请把它们加进 MERGE_FIELDS，或从 CLEARABLE_USER_FIELDS 里去掉。");
    }

    // ============================== 词表 ↔ DDL ==============================

    @Test
    @DisplayName("CLEARABLE_USER_FIELDS 里的每个字段都是 nxi_user 上一列真实且可空的列")
    void everyClearableFieldIsANullableColumnOfNxiUser() throws IOException {
        Map<String, Boolean> columns = columnsOf("nxi_user");
        for (String field : UserService.CLEARABLE_USER_FIELDS) {
            String column = snakeOf(field);
            assertTrue(columns.containsKey(column),
                    "nxi_user 上没有 " + column + " 这一列，清空语句会在运行期报未知列");
            assertFalse(columns.get(column),
                    column + " 在 DDL 上是 NOT NULL：SET NULL 会让一次普通的表单保存直接抛 SQL 异常变成 500，"
                            + "请把它从 CLEARABLE_USER_FIELDS 里去掉（status/user_type/locale/mobile_country_code 就属于这一类）");
        }
    }

    @Test
    @DisplayName("组织表单清空的那三列都是 nxi_org 上真实且可空的列")
    void orgFormClearsOnlyNullableColumnsOfNxiOrg() throws IOException {
        Map<String, Boolean> columns = columnsOf("nxi_org");
        for (String column : new String[]{"leader_user_id", "phone", "email"}) {
            assertTrue(columns.containsKey(column), "nxi_org 上没有 " + column + " 这一列");
            assertFalse(columns.get(column), column + " 在 DDL 上是 NOT NULL，SET NULL 会让保存直接失败");
        }
    }

    @Test
    @DisplayName("上一条断言有效：nxi_user 上确实存在 NOT NULL 列，扫描能读到其修饰符")
    void theDdlScanReallyReadsNotNullModifiers() throws IOException {
        Map<String, Boolean> columns = columnsOf("nxi_user");
        assertTrue(columns.containsKey("status"));
        assertTrue(columns.get("status"), "status 是 NOT NULL，扫描将其读为可空，判据已失效");
        assertFalse(UserService.CLEARABLE_USER_FIELDS.contains("status"),
                "status 一旦进了可清空词表，一次留空的表单保存就会把账号状态写成 NULL");
    }

    // ============================== 源码与 DDL 定位 ==============================

    private static Set<String> literals(Pattern pattern, Path file) throws IOException {
        Set<String> found = new LinkedHashSet<>();
        Matcher matcher = pattern.matcher(Files.readString(file, StandardCharsets.UTF_8));
        while (matcher.find()) {
            found.add(matcher.group(1));
        }
        assertFalse(found.isEmpty(), "扫描 " + pattern + " 一个都没命中，源码结构或正则已经变了");
        return found;
    }

    /** 表名 → 「列名 → 是否 NOT NULL」。列定义行按四空格缩进 + 小写蛇形名识别，索引与约束行天然不匹配。 */
    private static Map<String, Boolean> columnsOf(String table) throws IOException {
        Path schema = schemaFile();
        Map<String, Boolean> columns = new LinkedHashMap<>();
        boolean inside = false;
        for (String line : Files.readAllLines(schema, StandardCharsets.UTF_8)) {
            if (!inside) {
                inside = line.contains("CREATE TABLE IF NOT EXISTS " + table + " (");
                continue;
            }
            if (line.startsWith(")")) {
                break;
            }
            Matcher matcher = COLUMN_LINE.matcher(line);
            if (matcher.find()) {
                columns.put(matcher.group(1), line.contains("NOT NULL"));
            }
        }
        assertFalse(columns.isEmpty(), schema + " 中未找到 " + table + " 的列定义，DDL 结构已变更");
        return columns;
    }

    /** {@code displayName} → {@code display_name}。 */
    private static String snakeOf(String camel) {
        StringBuilder builder = new StringBuilder();
        for (char c : camel.toCharArray()) {
            if (Character.isUpperCase(c)) {
                builder.append('_').append(Character.toLowerCase(c));
            } else {
                builder.append(c);
            }
        }
        return builder.toString();
    }

    private static Path sourceOf(Class<?> type) {
        String relative = "src/main/java/" + type.getName().replace('.', '/') + ".java";
        Path dir = Path.of("").toAbsolutePath();
        for (int depth = 0; depth < 6 && dir != null; depth++, dir = dir.getParent()) {
            Path candidate = dir.resolve(relative);
            if (Files.exists(candidate)) {
                return candidate;
            }
        }
        throw new AssertionError("未找到源文件 " + relative + "，扫描式断言无法进行");
    }

    /**
     * 定位 {@code nxi_user} 所在的 schema 脚本。
     *
     * <p>定位失败即<b>失败</b>，不静默跳过：未执行的扫描式断言不构成断言。</p>
     */
    private static Path schemaFile() {
        String relative = "src/main/resources/db/schema/01_core_identity.sql";
        Path dir = Path.of("").toAbsolutePath();
        for (int depth = 0; depth < 6 && dir != null; depth++, dir = dir.getParent()) {
            Path candidate = dir.resolve(relative);
            if (Files.exists(candidate)) {
                return candidate;
            }
        }
        throw new AssertionError("未找到 " + relative + "，扫描式断言无法进行");
    }
}
