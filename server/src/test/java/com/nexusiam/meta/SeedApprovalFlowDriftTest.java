package com.nexusiam.meta;

import com.fasterxml.jackson.databind.JsonNode;
import com.nexusiam.common.util.JsonUtils;
import com.nexusiam.governance.dto.ApprovalMatchConditions;
import com.nexusiam.governance.dto.ApprovalStep;
import jakarta.validation.constraints.Pattern;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.io.IOException;
import java.lang.reflect.Field;
import java.lang.reflect.Modifier;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.Collection;
import java.util.Iterator;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * 校验 {@code 09_seed_reference.sql} 中的审批流种子与反序列化它的两个 DTO 保持一致。
 *
 * <p>种子是裸 SQL，其中的 JSON 不经过 {@code @Valid}，因此键名拼写错误与枚举值越界
 * 在启动阶段不产生任何错误。{@code JsonUtils} 关闭了 {@code FAIL_ON_UNKNOWN_PROPERTIES}，
 * {@code ApprovalFlowService.matches} 将「字段为空」视为「不限制」，两者叠加形成
 * <b>失败即开放</b>：一处拼写错误会使一条限制条件变为匹配全部申请。</p>
 *
 * <p>键名写作 {@code "riskLevel"}（单数）而 DTO 字段为 {@code riskLevels}（复数）时，
 * 三条 TEMP_PERMISSION 流程的命中条件全部退化为不受限，
 * {@code ORDER BY priority ASC} 使零审批节点的「低风险自动审批」始终第一个命中，
 * 申请 CRITICAL 角色会被自动批准且无人工审批人。</p>
 *
 * <p>词表一律<b>从 DTO 注解读取</b>，不在本文件另建副本，副本会产生不一致。</p>
 */
class SeedApprovalFlowDriftTest {

    private static final String SEED_FILE = "src/main/resources/db/schema/09_seed_reference.sql";
    private static final String INSERT_PREFIX = "INSERT INTO nxi_approval_flow (";

    // ============================== 命中条件的键 ==============================

    @Test
    @DisplayName("种子里每个 match_conditions 的键都是 ApprovalMatchConditions 的真实字段")
    void everyMatchConditionsKeyIsARealField() throws IOException {
        Set<String> declared = declaredFieldNames(ApprovalMatchConditions.class);
        assertTrue(declared.contains("riskLevels"),
                "ApprovalMatchConditions 已经没有 riskLevels 字段了，本测试的判据随之失效，请一并更新");
        for (Map<String, String> row : approvalFlowRows()) {
            for (String key : fieldNamesOf(json(row, "match_conditions"))) {
                assertTrue(declared.contains(key),
                        "审批流 " + row.get("code") + " 的 match_conditions 里有键「" + key + "」，"
                                + "但 ApprovalMatchConditions 没有这个字段。JsonUtils 关掉了"
                                + " FAIL_ON_UNKNOWN_PROPERTIES，这个键会被静默丢弃、对应字段留空，"
                                + "而 ApprovalFlowService.contains 把留空当成「不限制」——"
                                + "于是一条限制条件变成了匹配一切。可用的键：" + declared);
            }
        }
    }

    @Test
    @DisplayName("种子里每个审批节点的键都是 ApprovalStep 的真实字段")
    void everyStepKeyIsARealField() throws IOException {
        Set<String> declared = declaredFieldNames(ApprovalStep.class);
        assertTrue(declared.contains("approverType"),
                "ApprovalStep 已经没有 approverType 字段了，本测试的判据随之失效，请一并更新");
        for (Map<String, String> row : approvalFlowRows()) {
            for (JsonNode step : elementsOf(json(row, "steps"))) {
                for (String key : fieldNamesOf(step)) {
                    assertTrue(declared.contains(key),
                            "审批流 " + row.get("code") + " 的节点「" + text(step, "name") + "」里有键「"
                                    + key + "」，但 ApprovalStep 没有这个字段，它会被静默丢弃，"
                                    + "该节点随之解析出零个审批人。可用的键：" + declared);
                }
            }
        }
    }

    // ============================== 枚举值的词表 ==============================

    @Test
    @DisplayName("种子里每个带 @Pattern 的节点字段都落在 DTO 注解声明的词表内")
    void everyPatternedStepFieldIsOnTheVocabulary() throws IOException {
        Map<String, String> vocabularies = patternVocabularies(ApprovalStep.class);
        assertTrue(vocabularies.containsKey("approverType"),
                "ApprovalStep.approverType 上的 @Pattern 不见了，本测试的判据随之失效，请一并更新");
        for (Map<String, String> row : approvalFlowRows()) {
            for (JsonNode step : elementsOf(json(row, "steps"))) {
                vocabularies.forEach((field, regexp) -> {
                    String value = text(step, field);
                    if (value == null) {
                        return;
                    }
                    assertTrue(value.matches(regexp),
                            "审批流 " + row.get("code") + " 的节点「" + text(step, "name") + "」把 "
                                    + field + " 写成「" + value + "」，不在 @Pattern 声明的 "
                                    + regexp + " 之内。种子是裸 SQL、不经过 @Valid，"
                                    + "越界值只会在运行期让 GovDirectory 走 default 分支记一条 warn，"
                                    + "解析出零个审批人，整单按「无人可审」直通。");
                });
            }
        }
    }

    // ============================== 零节点流程必须确实带限制 ==============================

    @Test
    @DisplayName("零审批节点的流程必须带真实限制条件，否则它会自动裁决一切")
    void zeroStepFlowMustImposeARealConstraint() throws IOException {
        for (Map<String, String> row : approvalFlowRows()) {
            List<JsonNode> steps = elementsOf(json(row, "steps"));
            if (!steps.isEmpty()) {
                continue;
            }
            // 必须走生产的反序列化路径再反射 DTO 实例：原始 JSON 中存在限制字段
            // 与该限制在 matches() 中生效是两件事，键名拼写错误时两者结论相反
            ApprovalMatchConditions parsed = JsonUtils.parse(
                    row.get("match_conditions"), ApprovalMatchConditions.class);
            List<String> constraints = nonEmptyDtoFields(parsed);
            assertFalse(constraints.isEmpty(),
                    "审批流 " + row.get("code") + " 的 steps 是空数组（零个人工节点，"
                            + "ApprovalTaskService 会走 finishWithoutApprover 直接裁决），"
                            + "而它的 match_conditions 反序列化成 ApprovalMatchConditions 之后"
                            + "没有任何字段构成实际限制，表示它命中该业务类型的全部单据"
                            + "并自动裁决。原始 JSON 是 " + row.get("match_conditions")
                            + "，若其内容不表现为空条件，则说明键名与 DTO 字段不一致而被静默丢弃。"
                            + "零节点流程只应用于明确限定的低风险场景。");
        }
    }

    // ============================== 解析器自检（确认上述断言有效） ==============================

    @Test
    @DisplayName("SQL 解析器确实切分出行与列：上述断言有效")
    void parserActuallyReadsTheSeed() throws IOException {
        List<Map<String, String>> rows = approvalFlowRows();
        assertTrue(rows.size() >= 3, "仅解析出 " + rows.size() + " 行审批流种子，解析器或种子结构已变更");
        Map<String, String> lowRisk = rows.stream()
                .filter(row -> "FLOW_LOW_RISK".equals(row.get("code")))
                .findFirst()
                .orElseThrow(() -> new AssertionError("种子中未找到 FLOW_LOW_RISK，解析器或种子结构已变更"));
        assertEquals("TEMP_PERMISSION", lowRisk.get("business_type"),
                "列名与值的对应关系错误：SQL 行切分未正确处理引号内的逗号");
        assertTrue(elementsOf(json(lowRisk, "steps")).isEmpty(),
                "FLOW_LOW_RISK 的 steps 应为空数组，JSON 抽取错误");
    }

    // ============================== SQL 解析 ==============================

    /**
     * 把 {@code INSERT INTO nxi_approval_flow (…) VALUES …;} 解析成「列名 -> 字面值」的行列表。
     *
     * <p>不能用正则按逗号切：{@code 'INBOX,EMAIL'} 与节点 JSON 里都有逗号，
     * 而 JSON 里还有花括号与方括号。这里用一个引号感知的字符扫描器，
     * 并按 SQL 的 {@code ''} 转义处理字符串内的单引号。</p>
     */
    private static List<Map<String, String>> approvalFlowRows() throws IOException {
        String sql = Files.readString(seedFile(), StandardCharsets.UTF_8);
        int start = sql.indexOf(INSERT_PREFIX);
        if (start < 0) {
            throw new AssertionError("种子中未找到 " + INSERT_PREFIX + "…，扫描式断言无法进行");
        }
        int columnEnd = sql.indexOf(')', start + INSERT_PREFIX.length() - 1);
        if (columnEnd < 0) {
            throw new AssertionError("审批流种子的列清单没有闭合括号");
        }
        List<String> columns = splitOutsideQuotes(
                sql.substring(start + INSERT_PREFIX.length(), columnEnd), ',');
        int valuesAt = sql.indexOf("VALUES", columnEnd);
        if (valuesAt < 0) {
            throw new AssertionError("审批流种子中未找到 VALUES");
        }
        int end = sql.indexOf(';', valuesAt);
        if (end < 0) {
            throw new AssertionError("审批流种子没有以分号结束");
        }
        List<Map<String, String>> rows = new ArrayList<>();
        for (String body : parenthesizedGroups(sql.substring(valuesAt + "VALUES".length(), end))) {
            List<String> values = splitOutsideQuotes(body, ',');
            assertEquals(columns.size(), values.size(),
                    "审批流种子有一行的值个数（" + values.size() + "）与列个数（" + columns.size()
                            + "）不符：" + abbreviate(body));
            Map<String, String> row = new LinkedHashMap<>();
            for (int i = 0; i < columns.size(); i++) {
                row.put(columns.get(i), unquote(values.get(i)));
            }
            rows.add(row);
        }
        assertFalse(rows.isEmpty(), "审批流种子解析出零行");
        return rows;
    }

    /** 取出最外层的每一个 (…) 分组的内容，跳过分组之间的逗号与空白。 */
    private static List<String> parenthesizedGroups(String text) {
        List<String> groups = new ArrayList<>();
        int depth = 0;
        boolean quoted = false;
        StringBuilder current = null;
        for (int i = 0; i < text.length(); i++) {
            char c = text.charAt(i);
            if (quoted) {
                if (c == '\'') {
                    if (i + 1 < text.length() && text.charAt(i + 1) == '\'') {
                        current.append("''");
                        i++;
                    } else {
                        quoted = false;
                        current.append(c);
                    }
                } else {
                    current.append(c);
                }
                continue;
            }
            if (c == '\'') {
                quoted = true;
                if (current != null) {
                    current.append(c);
                }
            } else if (c == '(') {
                depth++;
                if (depth == 1) {
                    current = new StringBuilder();
                } else {
                    current.append(c);
                }
            } else if (c == ')') {
                depth--;
                if (depth == 0) {
                    groups.add(current.toString());
                    current = null;
                } else {
                    current.append(c);
                }
            } else if (current != null) {
                current.append(c);
            }
        }
        return groups;
    }

    /** 按分隔符切分，忽略单引号字符串内部的分隔符（并保留 {@code ''} 转义）。 */
    private static List<String> splitOutsideQuotes(String text, char delimiter) {
        List<String> parts = new ArrayList<>();
        StringBuilder current = new StringBuilder();
        boolean quoted = false;
        for (int i = 0; i < text.length(); i++) {
            char c = text.charAt(i);
            if (quoted) {
                current.append(c);
                if (c == '\'') {
                    if (i + 1 < text.length() && text.charAt(i + 1) == '\'') {
                        current.append('\'');
                        i++;
                    } else {
                        quoted = false;
                    }
                }
            } else if (c == '\'') {
                quoted = true;
                current.append(c);
            } else if (c == delimiter) {
                parts.add(current.toString().trim());
                current.setLength(0);
            } else {
                current.append(c);
            }
        }
        parts.add(current.toString().trim());
        return parts;
    }

    /** 剥掉 SQL 字符串字面量的外层单引号并还原 {@code ''} 转义；非字符串原样返回。 */
    private static String unquote(String literal) {
        String trimmed = literal.trim();
        if (trimmed.length() >= 2 && trimmed.charAt(0) == '\''
                && trimmed.charAt(trimmed.length() - 1) == '\'') {
            return trimmed.substring(1, trimmed.length() - 1).replace("''", "'");
        }
        return trimmed;
    }

    // ============================== JSON 与 DTO 反射 ==============================

    /** 用 {@code JsonUtils.mapper()} 而不是 {@code parse}：后者解析失败只记 warn 并返回 null。 */
    private static JsonNode json(Map<String, String> row, String column) throws IOException {
        String raw = row.get(column);
        if (raw == null) {
            throw new AssertionError("审批流种子里没有 " + column + " 这一列");
        }
        if (raw.isBlank() || "NULL".equalsIgnoreCase(raw)) {
            return JsonUtils.mapper().readTree("{}");
        }
        return JsonUtils.mapper().readTree(raw);
    }

    private static List<String> fieldNamesOf(JsonNode node) {
        List<String> names = new ArrayList<>();
        Iterator<String> it = node.fieldNames();
        while (it.hasNext()) {
            names.add(it.next());
        }
        return names;
    }

    private static List<JsonNode> elementsOf(JsonNode array) {
        List<JsonNode> elements = new ArrayList<>();
        if (array != null && array.isArray()) {
            array.forEach(elements::add);
        }
        return elements;
    }

    /**
     * 反序列化之后仍然构成真实限制的字段名：非 null，且集合非空、字符串非空白。
     *
     * <p>{@code bean} 为 null 时返回空列表——{@code JsonUtils.parse} 对空白输入返回 null，
     * 而 {@code ApprovalFlowService.matches} 对 null 条件直接返回 true，
     * 两者合起来正是「没有任何限制」。</p>
     */
    private static List<String> nonEmptyDtoFields(Object bean) {
        List<String> names = new ArrayList<>();
        if (bean == null) {
            return names;
        }
        for (Field field : bean.getClass().getDeclaredFields()) {
            if (field.isSynthetic() || Modifier.isStatic(field.getModifiers())) {
                continue;
            }
            field.setAccessible(true);
            Object value;
            try {
                value = field.get(bean);
            } catch (IllegalAccessException e) {
                throw new AssertionError("反射读不到 " + field.getName() + "，判据无法进行", e);
            }
            if (value == null) {
                continue;
            }
            if (value instanceof Collection<?> collection && collection.isEmpty()) {
                continue;
            }
            if (value instanceof String text && text.isBlank()) {
                continue;
            }
            names.add(field.getName());
        }
        return names;
    }

    private static String text(JsonNode node, String field) {
        JsonNode value = node.get(field);
        return value == null || value.isNull() ? null : value.asText();
    }

    private static Set<String> declaredFieldNames(Class<?> type) {
        Set<String> names = new LinkedHashSet<>();
        for (Field field : type.getDeclaredFields()) {
            if (!field.isSynthetic() && !Modifier.isStatic(field.getModifiers())) {
                names.add(field.getName());
            }
        }
        assertFalse(names.isEmpty(), type.getSimpleName() + " 反射不到任何字段");
        return names;
    }

    /** DTO 上每个带 {@code @Pattern} 的 String 字段 -> 它的正则，词表只有一个来源。 */
    private static Map<String, String> patternVocabularies(Class<?> type) {
        Map<String, String> vocabularies = new LinkedHashMap<>();
        for (Field field : type.getDeclaredFields()) {
            Pattern pattern = field.getAnnotation(Pattern.class);
            if (pattern != null && field.getType() == String.class) {
                vocabularies.put(field.getName(), pattern.regexp());
            }
        }
        return vocabularies;
    }

    // ============================== 源码定位 ==============================

    /** 从测试的工作目录往上找 {@code src/main/resources/…}，兼容 IDE 把工作目录设成仓库根。 */
    private static Path seedFile() {
        Path dir = Path.of("").toAbsolutePath();
        for (int depth = 0; depth < 6 && dir != null; depth++, dir = dir.getParent()) {
            Path candidate = dir.resolve(SEED_FILE);
            if (Files.exists(candidate)) {
                return candidate;
            }
        }
        throw new AssertionError("未找到 " + SEED_FILE + "，扫描式断言无法进行");
    }

    private static String abbreviate(String text) {
        return text.length() <= 120 ? text : text.substring(0, 120) + "…";
    }
}
