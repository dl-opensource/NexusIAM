package com.nexusiam.sync.connector;

import com.nexusiam.sync.SyncConstants;
import com.nexusiam.sync.outbound.OutboundFields;

import java.util.ArrayList;
import java.util.Collection;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;

/**
 * 一类对象的同步配置：一张表、一组主键列、一份列映射，<b>入站与出站共用</b>。
 *
 * <p>这是「同一份映射配两遍」那个问题的解法。映射只存一个方向 —— {@code columnByField}
 * 恒为「IAM 字段 → 目标列名」；出站直接用它拼 UPSERT，入站拿同一份当「IAM 字段 → 源列名」用：
 * {@code DatabaseConnector.resolveColumns} 交出这份映射，归一化那一段按字段名取出对应的列名，
 * 再从结果集里读值。既有的 {@code fieldMapping} 是「源列 → IAM 字段」，正好是这里的逆，
 * 所以老配置能无损折算过来。</p>
 *
 * <p>{@code sourceQuery} 是<b>可选</b>覆盖项。不给时入站按 {@code SELECT <映射到的列> FROM <table>}
 * 自动生成，管理员一行 SQL 都不用写，也就不存在「管理员书写的语句到达外部库」这个面；
 * 填写后仍执行 {@code DatabaseConnector.requireReadOnly}（只允许 SELECT / WITH、禁分号）。
 * 保留该覆盖项是因为真实客户库里读取常常要过视图或带 {@code WHERE active = 1}，
 * 去掉它会让一批现有部署不可用。</p>
 *
 * <p>本类是<b>唯一</b>的解析与校验入口。{@link DatabaseObjectPushPlan} 只负责在它之上拼 SQL，
 * 入站的 SELECT 生成也只读它：校验规则写两份会在「哪个字段名合法」上分叉，
 * 那时的现象是保存期放行、运行期报错。</p>
 *
 * @param objectType           {@code SyncConstants.OBJECT_*} 之一
 * @param table                目标表名，已过标识符校验；只配了 {@code sourceQuery} 时为 null
 * @param keyColumns           主键列，1 或 2 个。出站是 UPSERT 的冲突目标，入站不用
 * @param columnByField        IAM 字段 → 目标列名，保持管理员填写的顺序；入站按同一份反过来取列名
 * @param sourceQuery          入站读取语句；null 表示按 table + 映射自动生成
 * @param statusValueActive    出站时 IAM 的启用状态写成什么值，只有 USER 用；
 *                             没配就是 null，缺省值由出站绑定处按
 *                             {@link DatabasePushPlan#DEFAULT_STATUS_ACTIVE} 兜底 —— 不在这里补，
 *                             是因为另外五类对象没有状态列要写，补了只是让记录里多两个没人读的值
 * @param statusValueDisabled  出站时 IAM 的停用状态写成什么值，同上
 */
public record ObjectSyncConfig(String objectType,
                               String table,
                               List<String> keyColumns,
                               Map<String, String> columnByField,
                               String sourceQuery,
                               String statusValueActive,
                               String statusValueDisabled) {

    /** {@code config} 里承载六个块的键。 */
    public static final String KEY_OBJECTS = "objects";
    public static final String KEY_TABLE = "table";
    public static final String KEY_PRIMARY_KEY_COLUMN = "primaryKeyColumn";
    public static final String KEY_COLUMN_MAPPING = "columnMapping";
    public static final String KEY_SOURCE_QUERY = "sourceQuery";
    public static final String KEY_STATUS_VALUE_ACTIVE = "statusValueActive";
    public static final String KEY_STATUS_VALUE_DISABLED = "statusValueDisabled";

    /**
     * 六个块在配置里出现的顺序，也是同步执行与控制台渲染的顺序。
     *
     * <p>顺序有含义：入站必须先有组织才落得下用户的组织归属，必须先有权限点才落得下角色权限关系
     * （既有的 {@code SyncEngine.applyAuthorizations} 就是按 权限点 → 角色 → 关系 的次序）。
     * 出站同理 —— 关系表引用两端，两端得先写进去。</p>
     */
    public static final List<String> OBJECT_TYPES = List.of(
            SyncConstants.OBJECT_ORG,
            SyncConstants.OBJECT_USER,
            SyncConstants.OBJECT_USER_ORG,
            SyncConstants.OBJECT_PERMISSION,
            SyncConstants.OBJECT_ROLE,
            SyncConstants.OBJECT_ROLE_PERMISSION);

    /**
     * 关系类对象：一行代表两个对象之间的一条联系，所以主键列要填两个（两端各一个）。
     *
     * <p>这是给控制台渲染用的元数据（经 {@code SourceTypeVO.objectTypes} 下发），<b>不是</b>保存期
     * 闸门：只填一个键列在两种方言下都能拼出合法 SQL，但目标表上那条唯一约束通常覆盖两列，
     * 于是「一个用户属于三个组织」会被压成一行，或者反过来每轮插出重复行。</p>
     *
     * <p>不硬拒绝是因为客户方可能有以代理主键定位的关系表，那种情况下键列应填代理主键，
     * 两端的列仍要在映射里。控制台按这份清单提示、不改配置：自动补列名会把推断的列
     * 写进客户库的 UPSERT 冲突目标。</p>
     */
    public static final Set<String> RELATION_TYPES = Set.of(
            SyncConstants.OBJECT_USER_ORG, SyncConstants.OBJECT_ROLE_PERMISSION);

    /**
     * 解析 {@code config.objects} 下的全部块。
     *
     * <p>返回的 map 只含<b>已配置</b>的对象类型，键为 {@code SyncConstants.OBJECT_*}，
     * 顺序按 {@link #OBJECT_TYPES}。没配的类型不出现，而不是映射到 null ——
     * 调用方据此决定跳过哪一段，一个 null 值会把「没配」和「配了但解析失败」混成一件事。</p>
     */
    public static Map<String, ObjectSyncConfig> parseAll(Map<String, Object> config) {
        Object raw = config == null ? null : lookup(config, KEY_OBJECTS);
        if (!(raw instanceof Map<?, ?> blocks)) {
            if (raw != null) {
                throw new IllegalArgumentException(KEY_OBJECTS + " 必须是 JSON 对象（当前类型: "
                        + raw.getClass().getSimpleName() + "）");
            }
            return Map.of();
        }
        Map<String, ObjectSyncConfig> parsed = new LinkedHashMap<>();
        for (String objectType : OBJECT_TYPES) {
            Object block = lookup(blocks, objectType);
            if (block == null) {
                continue;
            }
            if (!(block instanceof Map<?, ?>)) {
                throw new IllegalArgumentException(label(objectType) + " 必须是 JSON 对象（当前类型: "
                        + block.getClass().getSimpleName() + "）");
            }
            @SuppressWarnings("unchecked")
            Map<String, Object> typed = (Map<String, Object>) block;
            ObjectSyncConfig parsedBlock = parse(objectType, typed);
            if (parsedBlock != null) {
                parsed.put(objectType, parsedBlock);
            }
        }
        // 词表外的对象类型必须指名拒绝：静默忽略时，管理员配了一个拼错的键，
        // 界面上看着配好了，同步时那一段根本没跑
        Set<String> known = new LinkedHashSet<>();
        OBJECT_TYPES.forEach(name -> known.add(name.toLowerCase(Locale.ROOT)));
        List<String> unknown = blocks.keySet().stream()
                .map(key -> String.valueOf(key))
                .filter(key -> !known.contains(key.trim().toLowerCase(Locale.ROOT)))
                .toList();
        if (!unknown.isEmpty()) {
            throw new IllegalArgumentException(KEY_OBJECTS + " 里有无法识别的对象类型 " + unknown
                    + "，可用取值 " + OBJECT_TYPES);
        }
        return Collections.unmodifiableMap(parsed);
    }

    /**
     * 解析一块配置。块缺失、或既没有表名也没有读取语句时返回 null，表示这一类不同步。
     *
     * <p>「块存在但什么都没填」返回 null 而不是报错：控制台把清空的块整个删掉，
     * 但手写的 JSON 可能留一个 {@code {}}，那不该是一次同步失败。</p>
     */
    public static ObjectSyncConfig parse(String objectType, Map<String, Object> block) {
        if (block == null || block.isEmpty()) {
            return null;
        }
        String table = requireIdentifierOrNull(text(lookup(block, KEY_TABLE)),
                label(objectType) + " 的表名 " + KEY_TABLE);
        String sourceQuery = trimToNull(text(lookup(block, KEY_SOURCE_QUERY)));
        if (table == null && sourceQuery == null) {
            return null;
        }
        Set<String> allowed = vocabularyOf(objectType);
        Map<String, String> columnByField =
                parseColumnMapping(lookup(block, KEY_COLUMN_MAPPING), label(objectType), objectType, allowed);
        List<String> keyColumns = parseKeyColumns(lookup(block, KEY_PRIMARY_KEY_COLUMN), label(objectType),
                columnByField, table != null);
        requireInboundKeys(objectType, label(objectType), columnByField);
        return new ObjectSyncConfig(objectType, table, keyColumns, columnByField,
                sourceQuery,
                trimToNull(text(lookup(block, KEY_STATUS_VALUE_ACTIVE))),
                trimToNull(text(lookup(block, KEY_STATUS_VALUE_DISABLED))));
    }

    /**
     * 用户这一类里<b>只有入站语义</b>的两个字段。
     *
     * <p>{@code lastModified} 是增量水位的来源，{@code hireDate} 是 {@code nxi_user} 的一列；
     * 两者都不在 {@link DatabasePushPlan#PUSH_FIELDS} 里，因为 {@code OutboundUser} 根本不携带它们
     * ——推过去只会是一个恒为 NULL 的列。统一映射是两个方向共用的一份，所以词表取并集，
     * 出站那一腿由 {@link #outboundColumnByField()} 把这两个剔掉。</p>
     *
     * <p>剔除不是静默忽略：控制台下拉里这两个字段的说明写明只用于入站。
     * 要避免的是给出一个后端不认的名字却不说明。</p>
     */
    public static final List<String> USER_INBOUND_ONLY = List.of("hireDate", "lastModified");

    /**
     * 每一类入站时用来把源行定位到 IAM 对象的字段。外层列表是「都要满足」，
     * 内层列表是「满足其一即可」。
     *
     * <p>取值直接对应连接器里那几个归一化方法的跳过条件（{@code toSourceOrg} 两个标识都缺就返回 null、
     * {@code toSourceRole} 缺 code 就返回 null……）。不配齐的后果不是报错，
     * 而是<b>每一行都被跳过</b>：同步日志显示成功、计数全是 0，管理员看不出是映射少了一列。</p>
     *
     * <p><b>角色与权限点只要 {@code code}</b>：{@code externalId} 是可选的。客户方的角色表常常
     * 只有一列自然键（{@code role_key} 之类），而统一配置下这张表既是出站目标又是入站来源，
     * 要求两个标识相当于要求管理员往客户库里加列，「把 IAM 自己建的角色推出去」这一常见形态
     * 就无法配置。映射里没有 {@code externalId} 这一列时，连接器
     * （{@code DatabaseConnector.externalIdOrCode}）拿 {@code code} 的值当外部标识，
     * 这与 {@code toSourceOrg} 早就在做的「没有 code 就拿 externalId 当 code」是同一类兜底。</p>
     *
     * <p>那个兜底是<b>配置级</b>的，不是行级的：只有「{@code externalId} 这一列没映射」才退回编码，
     * 映射了却某行为空仍然整行跳过。行级兜底会让同一张表混着两套身份口径：
     * 同一个角色在有外部标识的轮次按标识匹配、在空值的轮次按编码匹配，
     * 匹配不上就再建一个，授权目录里多出重复角色。</p>
     *
     * <p>关系类刻意只认外部标识、不认编码：IAM 侧解析两端用的是本轮落库后建立的
     * 「外部标识 → 内部 ID」映射表（{@code SyncRunContext.roleIdOf} 等），编码不在那张表里。
     * 源库按编码关联时，把关系表那一列映射到 {@code roleExternalId}，角色块只映射 {@code code}
     * 到同一列 —— 兜底会让两边的取值一致，关系仍解析得出来。</p>
     */
    private static final Map<String, List<List<String>>> INBOUND_KEY_GROUPS = Map.of(
            SyncConstants.OBJECT_ORG, List.of(List.of("externalId", "code")),
            SyncConstants.OBJECT_USER, List.of(List.of("externalId", "username")),
            SyncConstants.OBJECT_USER_ORG, List.of(List.of("userExternalId", "username"),
                    List.of("orgExternalId", "orgCode")),
            SyncConstants.OBJECT_ROLE, List.of(List.of("code")),
            SyncConstants.OBJECT_PERMISSION, List.of(List.of("code")),
            SyncConstants.OBJECT_ROLE_PERMISSION, List.of(List.of("roleExternalId"),
                    List.of("permissionExternalId")));

    /**
     * 该对象类型可映射的 IAM 字段名，即「这一份映射允许出现的名字」的全集。
     *
     * <p>USER 是 {@link DatabasePushPlan#PUSH_FIELDS} 并上 {@link #USER_INBOUND_ONLY}：
     * 那份推送词表已有 33 个测试覆盖，重复一份会在某个字段上产生不一致；并集是因为这份映射
     * 两个方向共用，只取推送词表会让管理员配不出入职日期与增量时间列。</p>
     */
    public static Set<String> vocabularyOf(String objectType) {
        if (!SyncConstants.OBJECT_USER.equals(objectType)) {
            return OutboundFields.namesOf(objectType);
        }
        Set<String> all = new LinkedHashSet<>(DatabasePushPlan.PUSH_FIELDS);
        all.addAll(USER_INBOUND_ONLY);
        return Collections.unmodifiableSet(all);
    }

    /** 入站必需字段的分组，控制台据此在映射编辑器里标出哪几行不能少。 */
    public static List<List<String>> inboundKeyGroupsOf(String objectType) {
        return INBOUND_KEY_GROUPS.getOrDefault(objectType, List.of());
    }

    /**
     * 出站要用的那一份映射：入站专用字段在这里被剔除。
     *
     * <p>剔完<b>不会</b>一个字段都不剩：{@code parse} 的 {@code requireInboundKeys} 已经要求
     * USER 至少映射 {@code externalId} 与 {@code username} 中的一个，两者都在推送词表里，
     * 所以出站这一腿必然非空。因此 {@code DatabasePushPlan.from} 不再检查空映射 ——
     * 只映射 {@code hireDate} / {@code lastModified} 的块走不到那里，
     * 它在 {@code parse} 阶段就被「缺少入站定位字段」拒绝了。</p>
     */
    public Map<String, String> outboundColumnByField() {
        if (!SyncConstants.OBJECT_USER.equals(objectType)) {
            return columnByField;
        }
        Map<String, String> filtered = new LinkedHashMap<>(columnByField.size());
        columnByField.forEach((field, column) -> {
            if (!USER_INBOUND_ONLY.contains(field)) {
                filtered.put(field, column);
            }
        });
        return Collections.unmodifiableMap(filtered);
    }

    /** 入站自动生成的 SELECT 要读的列：映射里出现过的目标列，保持填写顺序、去重。 */
    public List<String> selectColumns() {
        return List.copyOf(new LinkedHashSet<>(columnByField.values()));
    }

    /**
     * 入站读取语句：管理员写的 {@code sourceQuery} 原样返回，否则由表名 + 映射生成。
     *
     * <p>生成的形态固定为 {@code SELECT <映射到的列> FROM <table>}——一个列名都没多，
     * 一个字面值都没有。表名与列名都已经过 {@link DatabasePushPlan#SAFE_SQL_IDENTIFIER}，
     * 所以这条语句在构造上就是只读的；写侧那套「不接受管理员书写的语句」的口径，
     * 在读侧对不写 {@code sourceQuery} 的管理员同样成立。</p>
     *
     * <p>连接器对返回值<b>一律</b>再走一遍 {@code requireReadOnly}，不区分来源：
     * 少一个分支就少一处「生成语句被后来某次改动带进分号」的可能。</p>
     *
     * @return null 表示这一类不入站（既没给 {@code sourceQuery} 也没给表名）
     */
    public String readQuery() {
        if (sourceQuery != null) {
            return sourceQuery;
        }
        if (table == null) {
            return null;
        }
        return "SELECT " + String.join(", ", selectColumns()) + " FROM " + table;
    }

    /** 入站能否自动生成读取语句：给了 {@code sourceQuery} 就不需要表名。 */
    public boolean canRead() {
        return sourceQuery != null || table != null;
    }

    /** 出站能否拼出 UPSERT：必须有表名，主键列由 {@link #parseKeyColumns} 在有表名时强制要求。 */
    public boolean canWrite() {
        return table != null && !keyColumns.isEmpty();
    }

    public String label() {
        return label(objectType);
    }

    // ============================== 内部方法 ==============================

    private static String label(String objectType) {
        return "「" + objectType + "」同步配置";
    }

    private static List<String> parseKeyColumns(Object raw, String label, Map<String, String> columnByField,
                                                boolean required) {
        List<String> keys = new ArrayList<>(2);
        if (raw instanceof Collection<?> collection) {
            for (Object item : collection) {
                String key = requireIdentifier(text(item), label + " 的主键列 " + KEY_PRIMARY_KEY_COLUMN);
                if (keys.stream().noneMatch(existing -> existing.equalsIgnoreCase(key))) {
                    keys.add(key);
                }
            }
        } else {
            String key = trimToNull(text(raw));
            if (key != null) {
                keys.add(requireIdentifier(key, label + " 的主键列 " + KEY_PRIMARY_KEY_COLUMN));
            }
        }
        if (keys.isEmpty()) {
            if (required) {
                // 只有要写目标表时主键列才是必须的：入站读一遍不需要冲突目标。
                // 少了它两种方言都不触发冲突分支，于是每轮同步都插一条新行 —— 静默膨胀的表
                throw new IllegalArgumentException(label + " 配了表名 " + KEY_TABLE
                        + " 就必须配主键列 " + KEY_PRIMARY_KEY_COLUMN
                        + "，否则每次同步都会插入重复行而不是更新已有行");
            }
            return List.of();
        }
        if (keys.size() > 2) {
            throw new IllegalArgumentException(label + " 的主键列最多 2 个（关系表是两端的组合键），当前 "
                    + keys.size() + " 个");
        }
        for (String key : keys) {
            if (fieldOfColumn(columnByField, key) == null) {
                throw new IllegalArgumentException(label + " 的主键列 " + key + " 没有出现在列映射 "
                        + KEY_COLUMN_MAPPING + " 里，无法为它取值；请补上这一列");
            }
        }
        return List.copyOf(keys);
    }

    private static Map<String, String> parseColumnMapping(Object raw, String label, String objectType,
                                                          Set<String> allowed) {
        if (raw == null) {
            throw new IllegalArgumentException(label + " 缺少列映射 " + KEY_COLUMN_MAPPING
                    + "：入站要靠它把结果集的列还原成 IAM 字段，出站要靠它决定写哪些列");
        }
        if (!(raw instanceof Map<?, ?> map)) {
            throw new IllegalArgumentException(label + " 的 " + KEY_COLUMN_MAPPING + " 必须是 JSON 对象（当前类型: "
                    + raw.getClass().getSimpleName() + "）");
        }
        if (allowed.isEmpty()) {
            throw new IllegalArgumentException(label + " 不支持，没有对应的字段词表");
        }
        Map<String, String> mapping = new LinkedHashMap<>();
        Set<String> usedColumns = new LinkedHashSet<>();
        for (Map.Entry<?, ?> entry : map.entrySet()) {
            String field = text(entry.getKey());
            if (field.isEmpty()) {
                throw new IllegalArgumentException(label + " 的列映射里有一个空的 IAM 字段名");
            }
            String column = requireIdentifier(text(entry.getValue()),
                    label + " 的列映射里字段 " + field + " 对应的目标列名");
            if (!inVocabulary(objectType, field, allowed)) {
                throw new IllegalArgumentException(label + " 的列映射里有词表外的 IAM 字段 " + field
                        + "，可用取值 " + allowed + attributeHint(objectType));
            }
            if (!usedColumns.add(column.toLowerCase(Locale.ROOT))) {
                throw new IllegalArgumentException(label + " 的列映射里目标列 " + column + " 被多个字段占用："
                        + "入站还原时两列会争同一个 IAM 字段，谁赢取决于遍历顺序");
            }
            mapping.put(field, column);
        }
        if (mapping.isEmpty()) {
            throw new IllegalArgumentException(label + " 的列映射不能为空");
        }
        return Collections.unmodifiableMap(mapping);
    }

    /**
     * 字段名是否在词表里。用户这一类额外放行 {@code attributes.<属性名>} —— 那是取租户自定义属性的
     * 寻址形式，{@link DatabasePushPlan#ATTRIBUTE_PREFIX} 已经定义了它，推送侧一直接受；
     * 这里不接受的话，同一份映射在两个方向上的合法字段集就不一样，而它本该是同一份。
     */
    private static boolean inVocabulary(String objectType, String field, Set<String> allowed) {
        if (allowed.contains(field)) {
            return true;
        }
        return SyncConstants.OBJECT_USER.equals(objectType)
                && field.startsWith(DatabasePushPlan.ATTRIBUTE_PREFIX)
                && field.length() > DatabasePushPlan.ATTRIBUTE_PREFIX.length();
    }

    private static String attributeHint(String objectType) {
        return SyncConstants.OBJECT_USER.equals(objectType)
                ? "，以及 " + DatabasePushPlan.ATTRIBUTE_PREFIX + "<属性名> 形式的租户自定义属性"
                : "";
    }

    /**
     * 入站定位字段的保存期闸门。
     *
     * <p>连接器里那几个归一化方法对缺字段的行是<b>跳过</b>而不是报错（一行坏数据不该毁掉整轮同步），
     * 所以映射少配一列的表现是「同步成功、一条没落」。那种静默正是这里要在保存期挡住的。</p>
     *
     * <p>一次报全部缺失的组，而不是撞到第一个就抛：管理员改一次配置省一轮往返。</p>
     */
    private static void requireInboundKeys(String objectType, String label, Map<String, String> columnByField) {
        List<String> missing = new ArrayList<>();
        for (List<String> group : inboundKeyGroupsOf(objectType)) {
            if (group.stream().noneMatch(columnByField::containsKey)) {
                missing.add(group.size() == 1 ? group.get(0) : String.join(" 或 ", group) + "（至少一个）");
            }
        }
        if (!missing.isEmpty()) {
            throw new IllegalArgumentException(label + " 的列映射缺少入站定位字段: " + String.join("；", missing)
                    + "。连接器要靠它们把源行对应到 IAM 里的对象，缺了的话每一行都会被跳过 —— "
                    + "同步日志显示成功、计数全是 0");
        }
    }

    private static String fieldOfColumn(Map<String, String> columnByField, String column) {
        return columnByField.entrySet().stream()
                .filter(entry -> entry.getValue().equalsIgnoreCase(column))
                .map(Map.Entry::getKey)
                .findFirst()
                .orElse(null);
    }

    private static String requireIdentifier(String value, String label) {
        String name = value == null ? "" : value.trim();
        if (name.isEmpty()) {
            throw new IllegalArgumentException(label + " 不能为空");
        }
        if (!DatabasePushPlan.SAFE_SQL_IDENTIFIER.matcher(name).matches()) {
            throw new IllegalArgumentException(label + " 只能是字母、数字、下划线且不以数字开头"
                    + "（不允许空格、点号、分号、引号与 $，当前值: " + name + "）");
        }
        return name;
    }

    private static String requireIdentifierOrNull(String value, String label) {
        return value == null || value.isEmpty() ? null : requireIdentifier(value, label);
    }

    /** 大小写不敏感地取一个键：手写的 JSON 与前端序列化出来的大小写不一定一致。 */
    private static Object lookup(Map<?, ?> map, String key) {
        Object direct = map.get(key);
        if (direct != null) {
            return direct;
        }
        return map.entrySet().stream()
                .filter(entry -> key.equalsIgnoreCase(String.valueOf(entry.getKey()).trim()))
                .map(Map.Entry::getValue)
                .findFirst()
                .orElse(null);
    }

    private static String text(Object value) {
        return value == null ? "" : String.valueOf(value).trim();
    }

    private static String trimToNull(String value) {
        return value == null || value.isEmpty() ? null : value;
    }
}
