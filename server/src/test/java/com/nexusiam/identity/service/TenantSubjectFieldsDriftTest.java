package com.nexusiam.identity.service;

import com.nexusiam.identity.support.SubjectIdentity;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * 租户主体身份的<b>四份</b>表述必须一致（扫描式断言，不起 Spring、不连库）。
 *
 * <p>{@code nxi_tenant} 的列注释、{@link SubjectIdentity} 的词表、控制台下拉框的选项、
 * 以及 {@code TenantsPage.tsx} 的表单字段各自独立记录同一批取值，任一份滞后
 * 都不会报错，只表现为选项不可见或该列无法筛选：</p>
 *
 * <ul>
 *   <li>Java 词表新增取值、DDL 注释未更新：依据建表脚本判断的取值范围不完整，新主体被归入 {@code OTHER}；</li>
 *   <li>Java 词表新增取值、前端选项未同步：后端按词表校验因此接受该值，但下拉框无法选择，
 *       该类型在控制台上不可用；</li>
 *   <li>前端存在词表以外的选项：提交返回「非法的租户类型」，而该选项是页面提供给管理员的唯一入口。</li>
 * </ul>
 *
 * <p>另外固定两条只能依据 DDL 判定的约束：{@code clearTenantColumns} 逐列 SET 的必须是<b>可空</b>列
 * （NOT NULL 列被 SET NULL 会返回 500），以及登记号码带有数据库级唯一键：应用层查重没有事务也没有锁，
 * 无法阻止并发，{@code client_id} 同样必须保留唯一键。
 *
 * <p>所有扫描均为定位失败即失败，不静默跳过：未执行的扫描式断言不构成断言。</p>
 */
class TenantSubjectFieldsDriftTest {

    private static final String TENANTS_PAGE = "console/src/pages/platform/TenantsPage.tsx";

    /** 列定义行：四空格缩进 + 小写蛇形列名；PRIMARY/UNIQUE/KEY/CONSTRAINT 是大写，天然不匹配。 */
    private static final Pattern COLUMN_LINE = Pattern.compile("^ {4}([a-z][a-z0-9_]*)\\s");

    private static final Pattern COMMENT = Pattern.compile("COMMENT\\s+'([^']*)'");

    /** 下拉框选项的取值那一行，label 与 value 成对出现，所以只扫 value。 */
    private static final Pattern OPTION_VALUE = Pattern.compile("value:\\s*'([^']+)'");

    private static final Pattern OPTION_LABEL = Pattern.compile("label:\\s*'([^']*)'");

    /**
     * {@code clearTenantColumns} 里逐列 SET NULL 的那一种写法：三参数、第三个是字面 null。
     * {@code set(TenantEntity::getUpdatedAt, LocalDateTime.now())} 这种赋真值的不会命中。
     */
    private static final Pattern CLEAR_SET =
            Pattern.compile("\\.set\\(([^,()]+),\\s*TenantEntity::get(\\w+),\\s*null\\)");

    /** 表单字段声明：{@code name: 'xxx'}。 */
    private static final Pattern FIELD_NAME = Pattern.compile("name:\\s*'([^']+)'");

    private static final String FIELDS_DECLARATION = "const fields: CrudField[] = [";

    /** 本页真正清空的列，逐一对应 DDL 上的可空列；少一格就是那一列清不掉。 */
    private static final Set<String> CLEARED_COLUMNS = new LinkedHashSet<>(List.of(
            "domain", "legal_name", "contact_name", "contact_email", "contact_phone",
            "social_credit_code", "expire_at"));

    // ============================== 词表：DDL ↔ Java ↔ 前端 ==============================

    @Test
    @DisplayName("tenant_type 的列注释与 SubjectIdentity.TYPES 取值与顺序都一致")
    void theDdlTypeCommentIsTheJavaVocabulary() throws IOException {
        assertEquals(new ArrayList<>(SubjectIdentity.TYPES),
                vocabulary("tenant_type"),
                "列注释就是这套词表在数据库侧的唯一表述，改了词表没改注释，"
                        + "下一个直接读建表脚本的人就会照着旧值写进来");
    }

    @Test
    @DisplayName("credential_type 的列注释与 SubjectIdentity.CREDENTIAL_TYPES 一致")
    void theDdlCredentialCommentIsTheJavaVocabulary() throws IOException {
        assertEquals(new ArrayList<>(SubjectIdentity.CREDENTIAL_TYPES),
                vocabulary("credential_type"),
                "注释里每一项都带着括号说明，那是「这一档号码该怎么验」的唯一文档");
    }

    @Test
    @DisplayName("控制台的两组下拉框选项 == 后端词表，逐项按序相等")
    void theConsoleOptionsAreTheJavaVocabulary() throws IOException {
        assertEquals(new ArrayList<>(SubjectIdentity.TYPES),
                optionValues("const TENANT_TYPE_OPTIONS = ["),
                "后端加了类型而这里没跟上，那一档在控制台上就选不出来——而下拉框是唯一的录入入口");
        assertEquals(new ArrayList<>(SubjectIdentity.CREDENTIAL_TYPES),
                optionValues("const CREDENTIAL_TYPE_OPTIONS = ["),
                "NONE 掉出去的话，「清空号码」在前端就成了一次必然 400 的提交");
    }

    @Test
    @DisplayName("每一档都有中文标签，且标签不重复：列表与详情都靠它回显")
    void everyOptionCarriesADistinctLabel() throws IOException {
        for (String block : List.of("const TENANT_TYPE_OPTIONS = [", "const CREDENTIAL_TYPE_OPTIONS = [")) {
            List<String> labels = optionLabels(block);
            List<String> values = optionValues(block);
            assertEquals(values.size(), labels.size(), block + " 里 label 与 value 数量对不上");
            assertFalse(labels.contains(""), "有一档没有中文名，列表上会显示成空白");
            assertEquals(labels.size(), new LinkedHashSet<>(labels).size(),
                    block + " 里有重复的标签，管理员无法从字面上区分两个选项");
        }
    }

    @Test
    @DisplayName("表单确实渲染这五列：字段在词表中而表单缺失时，该属性只能通过 API 写入")
    void theFormRendersEverySubjectField() throws IOException {
        List<String> rendered = formFieldNames();
        for (String name : List.of("tenantType", "credentialType", "socialCreditCode", "legalName", "contactName")) {
            assertTrue(rendered.contains(name),
                    name + " 不在 TenantsPage.tsx 的 fields 里；后端收得到它，但管理员在界面上看不见");
        }
    }

    // ============================== 默认值：DDL ↔ create() 的预置 ==============================

    @Test
    @DisplayName("DDL 的列默认值与 create() 预置的常量是同一对，否则绕过服务层的写入会落成另一种解释")
    void theDdlDefaultsMatchThePresetsInCreate() throws IOException {
        List<String> lines = schemaLines();
        assertTrue(findColumnLine(lines, "tenant_type").contains("DEFAULT '" + SubjectIdentity.TYPE_ENTERPRISE + "'"),
                "create() 里预置的是 ENTERPRISE，DDL 的默认值不是它，说明两边有人改了一个");
        assertTrue(findColumnLine(lines, "credential_type").contains("DEFAULT '" + SubjectIdentity.CREDENTIAL_NONE + "'"),
                "DDL 默认值必须是 NONE：它与「号码列为空」这条不变式是一对，单独改一边就会写出矛盾行");
    }

    // ============================== 清空语句 ↔ DDL 可空性 ==============================

    @Test
    @DisplayName("clearTenantColumns 逐列 SET NULL 的目标，恰好是那 7 列且全都是 DDL 上的可空列")
    void everyClearedColumnIsANullableColumn() throws IOException {
        Set<String> cleared = clearedColumns();
        assertEquals(CLEARED_COLUMNS, cleared,
                "清空语句覆盖的列与预期不一致。多出来的列若是 NOT NULL，一次普通的保存就会抛 SQL 异常变成 500；"
                        + "少掉的列则永远清不掉（管理员删空、保存 200、刷新还原样在那儿）。");

        Map<String, Boolean> columns = columnsOf("nxi_tenant");
        for (String column : cleared) {
            assertTrue(columns.containsKey(column), "nxi_tenant 上没有 " + column + " 这一列");
            assertFalse(columns.get(column), column + " 在 DDL 上是 NOT NULL，SET NULL 会让保存直接失败");
        }
    }

    @Test
    @DisplayName("上一条断言有效：tenant_type 与 credential_type 确实是 NOT NULL，因而绝不被清空")
    void theNotNullSubjectColumnsAreNeverCleared() throws IOException {
        Map<String, Boolean> columns = columnsOf("nxi_tenant");
        assertTrue(columns.get("tenant_type"), "扫描读不出 NOT NULL 修饰符，判据已失效");
        assertTrue(columns.get("credential_type"), "扫描读不出 NOT NULL 修饰符，判据已失效");
        assertFalse(clearedColumns().contains("tenant_type"),
                "类型被清成 NULL，前端按词表回显时会变成一个选不出来的空值");
        assertFalse(clearedColumns().contains("credential_type"));
    }

    // ============================== 数据库级唯一键 ==============================

    @Test
    @DisplayName("登记号码带数据库唯一键，且键部分是这一列本身")
    void theCreditCodeHasAnActualDatabaseUniqueKey() throws IOException {
        String ddl = String.join("\n", schemaLines());

        assertTrue(ddl.contains("UNIQUE KEY uk_tenant_credit (social_credit_code"),
                "只有 existsByCreditCode 那种裸查重的话，两个并发提交可以同时通过，"
                        + "同一个主体的号码就会有两行——而这条索引存在的意义正是「一个主体只开一个租户」");
    }

    @Test
    @DisplayName("五列都在 DDL 上，且号码/全称/联系人三列可空、类型两列不可空")
    void theFiveNewColumnsAreDeclaredAsPlanned() throws IOException {
        Map<String, Boolean> columns = columnsOf("nxi_tenant");
        for (String column : List.of("social_credit_code", "legal_name", "contact_name")) {
            assertTrue(columns.containsKey(column), column + " 这一列没找到");
            assertFalse(columns.get(column), column + " 必须是可空的：绝大多数租户本来就没有登记号码与联系人");
        }
        for (String column : List.of("tenant_type", "credential_type")) {
            assertTrue(columns.containsKey(column), column + " 这一列没找到");
            assertTrue(columns.get(column), column + " 必须 NOT NULL：没有默认解释的号码读不出含义");
        }
    }

    // ============================== 扫描辅助 ==============================

    /** 取某一列注释里的词表：按 {@code /} 切，每档丢掉括号里的说明。 */
    private static List<String> vocabulary(String column) throws IOException {
        String comment = columnComment(column);
        List<String> values = new ArrayList<>();
        for (String token : comment.split("/")) {
            int bracket = token.indexOf('(');
            String value = (bracket < 0 ? token : token.substring(0, bracket)).trim();
            assertFalse(value.isEmpty(), column + " 的注释里有一个空的取值项，切分方式已经不适用于它了");
            values.add(value);
        }
        return values;
    }

    private static String columnComment(String column) throws IOException {
        List<String> lines = schemaLines();
        int at = indexOfColumn(lines, column);
        for (int i = at; i <= Math.min(at + 2, lines.size() - 1); i++) {
            Matcher matcher = COMMENT.matcher(lines.get(i));
            if (matcher.find()) {
                return matcher.group(1);
            }
        }
        throw new AssertionError("nxi_tenant." + column + " 没有列注释，而这份注释就是词表在数据库侧的唯一表述");
    }

    /** 列定义行本身（注释在下一行时不含注释）。 */
    private static String findColumnLine(List<String> lines, String column) {
        return lines.get(indexOfColumn(lines, column));
    }

    private static int indexOfColumn(List<String> lines, String column) {
        String prefix = column;
        for (int i = 0; i < lines.size(); i++) {
            String trimmed = lines.get(i).trim();
            if (trimmed.startsWith(prefix) && trimmed.substring(prefix.length()).trim().startsWith("VARCHAR")) {
                return i;
            }
        }
        throw new AssertionError("建表脚本中未找到 " + column + " 的列定义行，DDL 结构已变更");
    }

    /** {@code clearTenantColumns} 里被写成 NULL 的列名（蛇形）。 */
    private static Set<String> clearedColumns() throws IOException {
        String source = Files.readString(sourceOf(TenantService.class), StandardCharsets.UTF_8);
        int at = source.indexOf("private void clearTenantColumns");
        assertTrue(at >= 0, "未找到 clearTenantColumns，方法已改名或内联，本测试的判据需一并重写");
        String body = source.substring(at, source.indexOf("\n    /**", at) < 0
                ? source.length() : source.indexOf("\n    /**", at));

        Set<String> columns = new LinkedHashSet<>();
        Matcher matcher = CLEAR_SET.matcher(body);
        while (matcher.find()) {
            columns.add(snakeOf(matcher.group(2)));
        }
        assertFalse(columns.isEmpty(), "一条 SET NULL 都没扫到，正则或方法体写法已经变了");
        return columns;
    }

    private static List<String> formFieldNames() throws IOException {
        List<String> lines = Files.readAllLines(consoleFile(), StandardCharsets.UTF_8);
        StringBuilder body = new StringBuilder();
        boolean inside = false;
        for (String line : lines) {
            if (!inside) {
                inside = line.contains(FIELDS_DECLARATION);
                continue;
            }
            if (line.trim().equals("];")) {
                break;
            }
            body.append(line).append('\n');
        }
        assertTrue(body.length() > 0, TENANTS_PAGE + " 中未找到 " + FIELDS_DECLARATION + "，扫描式断言无法进行");

        List<String> names = new ArrayList<>();
        Matcher matcher = FIELD_NAME.matcher(body);
        while (matcher.find()) {
            names.add(matcher.group(1));
        }
        return names;
    }

    private static List<String> optionValues(String declaration) throws IOException {
        return collected(declaration, OPTION_VALUE);
    }

    private static List<String> optionLabels(String declaration) throws IOException {
        return collected(declaration, OPTION_LABEL);
    }

    /** 截一组 {@code const XXX = [ … ];} 的正文，按正则把每一项的一个字段收集下来。 */
    private static List<String> collected(String declaration, Pattern pattern) throws IOException {
        List<String> lines = Files.readAllLines(consoleFile(), StandardCharsets.UTF_8);
        StringBuilder body = new StringBuilder();
        boolean inside = false;
        for (String line : lines) {
            if (!inside) {
                inside = line.startsWith(declaration);
                continue;
            }
            if (line.trim().equals("];")) {
                break;
            }
            body.append(line).append('\n');
        }
        assertTrue(body.length() > 0,
                TENANTS_PAGE + " 里找不到 " + declaration + "，前端词表的结构已经变了");

        List<String> found = new ArrayList<>();
        Matcher matcher = pattern.matcher(body);
        while (matcher.find()) {
            found.add(matcher.group(1));
        }
        assertFalse(found.isEmpty(), "选项块里一个 " + pattern + " 都没扫到，写法已经变了");
        return found;
    }

    /** 表名 → 「列名 → 是否 NOT NULL」。 */
    private static Map<String, Boolean> columnsOf(String table) throws IOException {
        List<String> lines = schemaLines();
        Map<String, Boolean> columns = new LinkedHashMap<>();
        boolean inside = false;
        for (String line : lines) {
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
        assertFalse(columns.isEmpty(), "建表脚本中未找到 " + table + " 的列定义");
        return columns;
    }

    private static List<String> schemaLines() throws IOException {
        return Files.readAllLines(schemaFile(), StandardCharsets.UTF_8);
    }

    /** {@code SocialCreditCode}（getter 去掉 get 后的属性名）→ {@code social_credit_code}。 */
    private static String snakeOf(String camel) {
        StringBuilder builder = new StringBuilder();
        for (int i = 0; i < camel.length(); i++) {
            char c = camel.charAt(i);
            if (Character.isUpperCase(c)) {
                // 首字母大写不加下划线：那是属性名的起点，不是驼峰分词
                if (builder.length() > 0) {
                    builder.append('_');
                }
                builder.append(Character.toLowerCase(c));
            } else {
                builder.append(c);
            }
        }
        return builder.toString();
    }

    private static Path sourceOf(Class<?> type) {
        return locate("src/main/java/" + type.getName().replace('.', '/') + ".java");
    }

    private static Path schemaFile() {
        return locate("src/main/resources/db/schema/01_core_identity.sql");
    }

    private static Path consoleFile() {
        return locate(TENANTS_PAGE);
    }

    /**
     * 从测试的工作目录往上找。surefire 的工作目录是 server 模块根，往上一层就是仓库根；
     * 向上多层查找以支持在 IDE 中将工作目录设为其它位置。定位失败即<b>失败</b>。
     */
    private static Path locate(String relative) {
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
