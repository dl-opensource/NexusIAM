package com.nexusiam.sync.connector;

import com.nexusiam.identity.support.UserStatusFlow;

import java.util.ArrayList;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.regex.Pattern;

/**
 * DATABASE 反向推送的 UPSERT 语句计划（纯函数，不碰 JDBC）。
 *
 * <p>管理员只提供<b>表名、主键列与「IAM 字段 → 列」映射</b>，SQL 由这里生成——
 * 系统任何一处都不接受管理员书写的写入语句。读侧（{@code userQuery}）之所以能接受整条 SELECT，
 * 是因为它由 {@code DatabaseConnector.requireReadOnly} 拦住了非 SELECT 与分号；
 * 写侧没有等价的安全边界，一条 {@code UPDATE … ; DROP TABLE …} 就能毁掉客户方的库，
 * 因此写路径根本不存在「语句」这个配置项。</p>
 *
 * <p><b>标识符安全</b>：表名与列名是 SQL 标识符，无法用 {@code ?} 参数化，只能拼接。
 * 因此每个标识符都必须匹配 {@link #SAFE_SQL_IDENTIFIER}，且校验通过后<b>不加引号</b>直接拼接——
 * 既避开反引号（MySQL）与双引号（PostgreSQL）的方言分歧，也从构造上排除了引号逃逸。
 * 所有<b>值</b>一律走 {@code PreparedStatement} 占位符，一个都不拼进 SQL。</p>
 *
 * <p>这里用的正则比 {@code DatabaseConnector.SAFE_IDENTIFIER} 严：那条放行 {@code $} 与
 * {@code 表名.列名}，因为读侧的 {@code incrementalColumn} 合法地可能写成 {@code t.updated_at}；
 * 写侧的表名与列名没有这种需要，收严一档就把「点号跨表引用」这类歧义一并排除了。
 * 两条正则各自服务一侧，不合并。</p>
 *
 * @param sql                  生成好的 UPSERT 语句，除标识符外不含任何字面值
 * @param table                推送目标表名，已通过标识符校验
 * @param primaryKeyColumn     冲突判定列，已通过标识符校验
 * @param columns              INSERT 的列顺序（主键列在最前），与 {@link #fields} 一一对应
 * @param fields               每列取值的 IAM 字段名
 * @param dialect              目标库方言
 * @param statusValueActive    IAM 侧账号有效时写入状态列的值
 * @param statusValueDisabled  IAM 侧账号停用/离职/锁定时写入状态列的值
 */
public record DatabasePushPlan(String sql,
                               String table,
                               String primaryKeyColumn,
                               List<String> columns,
                               List<String> fields,
                               Dialect dialect,
                               String statusValueActive,
                               String statusValueDisabled) {

    /**
     * 写侧标识符白名单：字母或下划线开头，其余只允许字母、数字、下划线。
     *
     * <p>刻意比读侧那条严——不放行 {@code $}、不放行 {@code 表名.列名}、不放行分号与空白。
     * 详见类注释。</p>
     */
    public static final Pattern SAFE_SQL_IDENTIFIER = Pattern.compile("^[A-Za-z_][A-Za-z0-9_]*$");

    /**
     * 可写回外部库的 IAM 字段。扩展属性用 {@code attributes.<属性名>} 寻址，不在此集合内。
     *
     * <p>{@code id} 与 {@code uuid} 是<b>只出不进</b>的两个字段：出站推送让对方保存一个回指本站的
     * 稳定引用，入站的写入目标与匹配键里刻意没有 {@code id}（{@code uuid} 只作为写入目标、且仅创建时生效）。
     * 原因是结构性的：{@code UserWritePort.UserUpsertRequest} 没有 id 字段、{@code updateById} 又以它为主键，
     * 开放入站映射只会得到「静默 no-op」或「改写自增主键、把所有引用该行的绑定表与台账指向其它用户」；
     * 作为匹配键时源系统那一列是它自己命名空间里的小整数，必然与本站主键重号且指向错误的用户。</p>
     */
    public static final Set<String> PUSH_FIELDS = Collections.unmodifiableSet(new LinkedHashSet<>(List.of(
            "id", "uuid", "externalId", "username", "displayName", "nickname", "realName",
            "email", "mobile", "status", "employeeNo", "jobTitle", "avatar", "orgExternalIds")));

    /** 扩展属性的寻址前缀，例如 {@code attributes.costCenter}。 */
    public static final String ATTRIBUTE_PREFIX = "attributes.";

    /** 状态列的缺省写入值：与 {@code nxi_user.status} 的字面量一致，客户方未配置也可用。 */
    public static final String DEFAULT_STATUS_ACTIVE = UserStatusFlow.ACTIVE;
    public static final String DEFAULT_STATUS_DISABLED = UserStatusFlow.SUSPENDED;

    /** 目标库方言。UPSERT 语法在两大开源库之间没有共同写法，只能分叉。 */
    public enum Dialect {

        /** MySQL / MariaDB：{@code ON DUPLICATE KEY UPDATE}。 */
        MYSQL,
        /** PostgreSQL：{@code ON CONFLICT (…) DO UPDATE SET … = EXCLUDED.…}。 */
        POSTGRES;

        /** 支持反向推送的方言名，用于报错文案。 */
        public static String supportedLabel() {
            return "MySQL / MariaDB / PostgreSQL";
        }

        /**
         * 按 JDBC 连接串前缀判定方言，保存配置时用（此时还没有连接）。
         *
         * @throws IllegalArgumentException 前缀不属于任何受支持的方言
         */
        public static Dialect ofJdbcUrl(String url) {
            String lower = url == null ? "" : url.trim().toLowerCase(Locale.ROOT);
            if (lower.startsWith("jdbc:mysql:") || lower.startsWith("jdbc:mariadb:")) {
                return MYSQL;
            }
            if (lower.startsWith("jdbc:postgresql:")) {
                return POSTGRES;
            }
            throw new IllegalArgumentException("反向推送的目标库只支持 " + supportedLabel()
                    + "，无法从当前 url 判定方言（前缀: " + prefixOf(lower) + "）");
        }

        /**
         * 按 {@code DatabaseMetaData.getDatabaseProductName()} 判定方言，推送时用（连接已建立）。
         *
         * @throws IllegalArgumentException 目标库不是受支持的方言
         */
        public static Dialect ofProductName(String productName) {
            String lower = productName == null ? "" : productName.trim().toLowerCase(Locale.ROOT);
            if (lower.contains("mysql") || lower.contains("mariadb")) {
                return MYSQL;
            }
            if (lower.contains("postgres")) {
                return POSTGRES;
            }
            throw new IllegalArgumentException("反向推送的目标库只支持 " + supportedLabel()
                    + "，当前目标库为: " + (productName == null || productName.isBlank() ? "unknown" : productName));
        }

        /**
         * 报错时只回显 {@code jdbc:xxx:} 协议前缀。
         *
         * <p>不是 {@code jdbc:} 开头时<b>完全不回显原值</b>——管理员手滑写成
         * {@code mysql://user:password@host/db} 的话，整串回显就等于把口令写进异常文本与审计日志。</p>
         */
        private static String prefixOf(String lower) {
            if (!lower.startsWith("jdbc:")) {
                return "非 jdbc: 开头的连接串";
            }
            int second = lower.indexOf(':', "jdbc:".length());
            return second < 0 ? "jdbc:" : lower.substring(0, second + 1);
        }
    }

    /**
     * 由统一对象配置（{@code config.objects.USER}）生成用户推送计划。
     *
     * <p>取值来源就是入站与出站共用的那一块，因此表名、主键列与列映射只需要配一次。
     * 生成的语句与其余五类完全相同 —— SQL 只有 {@link #build} 一份实现，
     * 不会出现「用户走一条路径、其余五类走另一条」的不一致。</p>
     *
     * <p>入站专用字段（{@link ObjectSyncConfig#USER_INBOUND_ONLY}）在这里被剔除：
     * {@code OutboundUser} 不携带它们，照绑只会得到一个恒为 NULL 的列。</p>
     *
     * @throws IllegalArgumentException 配置不足以写库；消息可直接回显给管理员
     */
    public static DatabasePushPlan from(ObjectSyncConfig config, Dialect dialect) {
        if (config == null) {
            throw new IllegalArgumentException("缺少用户同步配置，无法生成推送计划");
        }
        String label = config.label();
        if (config.table() == null) {
            throw new IllegalArgumentException(label + " 没有表名 " + ObjectSyncConfig.KEY_TABLE
                    + "，只配 " + ObjectSyncConfig.KEY_SOURCE_QUERY + " 的话这一类只能入站读取、不能出站推送");
        }
        if (config.keyColumns().size() != 1) {
            throw new IllegalArgumentException(label + " 的主键列必须恰好 1 个，当前 "
                    + config.keyColumns().size() + " 个：用户表的冲突目标就是一列，"
                    + "两列的组合键只有关系表（用户组织关系、角色权限关系）才用得上");
        }
        // 不必检查「剔掉入站专用字段后还剩不剩列」：parse 的 requireInboundKeys 已经要求
        // externalId 与 username 至少有一个，两者都在 PUSH_FIELDS 里，出站这一腿必然非空。
        return build(dialect, config.table(), config.keyColumns().get(0), config.outboundColumnByField(),
                orDefault(config.statusValueActive(), DEFAULT_STATUS_ACTIVE),
                orDefault(config.statusValueDisabled(), DEFAULT_STATUS_DISABLED));
    }

    /**
     * 组装计划。列顺序固定为「主键列在前，其余按管理员声明的顺序」，
     * 这样 {@link #values(OutboundUser)} 与占位符天然对齐。
     */
    public static DatabasePushPlan build(Dialect dialect, String table, String primaryKeyColumn,
                                         Map<String, String> columnByField,
                                         String statusValueActive, String statusValueDisabled) {
        String safeTable = requireIdentifier(table, "推送目标表名");
        String safePk = requireIdentifier(primaryKeyColumn, "主键列");
        if (dialect == null) {
            throw new IllegalArgumentException("缺少目标库方言，无法生成 UPSERT 语句");
        }
        if (columnByField == null || columnByField.isEmpty()) {
            throw new IllegalArgumentException("反向推送至少要映射一个 IAM 字段到目标列（columnMapping 为空）");
        }

        String pkField = null;
        Map<String, String> others = new LinkedHashMap<>();
        Set<String> usedColumns = new LinkedHashSet<>();
        for (Map.Entry<String, String> entry : columnByField.entrySet()) {
            String field = requirePushField(entry.getKey());
            String column = requireIdentifier(entry.getValue(), "字段 " + field + " 的目标列");
            if (!usedColumns.add(column.toLowerCase(Locale.ROOT))) {
                throw new IllegalArgumentException("列 " + column + " 被多个 IAM 字段重复映射，"
                        + "同一列只能由一个字段写入");
            }
            if (column.equalsIgnoreCase(safePk)) {
                pkField = field;
            } else {
                others.put(field, column);
            }
        }
        if (pkField == null) {
            throw new IllegalArgumentException("主键列 " + safePk + " 必须出现在 columnMapping 里——"
                    + "UPSERT 要靠它定位目标行，请把某个 IAM 字段映射到这一列");
        }
        if (others.isEmpty()) {
            throw new IllegalArgumentException("除主键列 " + safePk + " 之外至少还要映射一个列，"
                    + "否则冲突时无字段可更新");
        }

        List<String> columns = new ArrayList<>(others.size() + 1);
        List<String> fields = new ArrayList<>(others.size() + 1);
        columns.add(safePk);
        fields.add(pkField);
        others.forEach((field, column) -> {
            columns.add(column);
            fields.add(field);
        });

        String sql = dialect == Dialect.MYSQL
                ? mySqlUpsert(safeTable, List.of(safePk), columns)
                : postgreUpsert(safeTable, List.of(safePk), columns);
        return new DatabasePushPlan(sql, safeTable, safePk, List.copyOf(columns), List.copyOf(fields),
                dialect, statusValueActive, statusValueDisabled);
    }

    /**
     * MySQL / MariaDB 形态。
     *
     * <p>更新子句用占位符把每个值再绑一遍，而不是写 {@code VALUES(col)}：后者自 MySQL 8.0.20 起
     * 被标记废弃，而 {@code INSERT … AS new} 别名写法又要 8.0.19 以上。推送目标是<b>客户方的库</b>，
     * 版本不受本平台控制，重复绑定是唯一在 5.x 到 8.4 全线上都成立的写法。</p>
     *
     * <p>另注：MySQL 的 {@code ON DUPLICATE KEY UPDATE} 由<b>任意</b>唯一键冲突触发，
     * 不只是主键列；PostgreSQL 的 {@code ON CONFLICT} 只认括号里那些列。
     * 这是两种方言固有的语义差异，配置说明里会指明。</p>
     *
     * <p>{@code keyColumns} 是复数：关系表（用户组织关系、角色权限关系）没有单一自然键，
     * 冲突目标是两列的组合。单键调用方传 {@code List.of(pk)} 即可。包级可见是为了让
     * {@link DatabaseObjectPushPlan} 复用同一份 SQL 文本 —— 两处各写一遍会在
     * 「废弃的 VALUES() 写法」这类细节上产生不一致。</p>
     */
    static String mySqlUpsert(String table, List<String> keyColumns, List<String> columns) {
        List<String> assignments = new ArrayList<>(columns.size() - keyColumns.size());
        for (String column : columns) {
            if (!isKeyColumn(keyColumns, column)) {
                assignments.add(column + " = ?");
            }
        }
        return "INSERT INTO " + table + " (" + String.join(", ", columns) + ") VALUES ("
                + placeholders(columns.size()) + ") ON DUPLICATE KEY UPDATE "
                + String.join(", ", assignments);
    }

    static String postgreUpsert(String table, List<String> keyColumns, List<String> columns) {
        List<String> assignments = new ArrayList<>(columns.size() - keyColumns.size());
        for (String column : columns) {
            if (isKeyColumn(keyColumns, column)) {
                continue;
            }
            assignments.add(column + " = EXCLUDED." + column);
        }
        return "INSERT INTO " + table + " (" + String.join(", ", columns) + ") VALUES ("
                + placeholders(columns.size()) + ") ON CONFLICT (" + String.join(", ", keyColumns)
                + ") DO UPDATE SET " + String.join(", ", assignments);
    }

    /** 列名大小写不敏感地比：目标库的大小写规则不受本平台控制，MySQL 在 Windows 上不区分。 */
    static boolean isKeyColumn(List<String> keyColumns, String column) {
        return keyColumns.stream().anyMatch(key -> key.equalsIgnoreCase(column));
    }

    static String placeholders(int count) {
        return String.join(", ", Collections.nCopies(count, "?"));
    }

    /**
     * 主键列的取值。
     *
     * <p>调用方<b>必须</b>在它为空时跳过该用户，而不是照写：主键为空时 MySQL 的
     * {@code ON DUPLICATE KEY UPDATE} 不会触发，若目标表主键又是自增列，
     * 每轮同步都会插出一条新行——那是静默的数据损坏。</p>
     */
    public Object primaryKeyValue(OutboundUser user) {
        return valueOf(user, fields.get(0));
    }

    /**
     * 按计划的列顺序解析出待绑定的值，个数与 {@code sql} 里的 {@code ?} 严格相等。
     *
     * <p>MySQL 会把非主键列的值重复绑定两遍（INSERT 一遍、UPDATE 一遍），
     * PostgreSQL 只绑一遍，差异完全由这里吸收，调用方只管按顺序 {@code setObject}。</p>
     */
    public List<Object> values(OutboundUser user) {
        List<Object> insertValues = new ArrayList<>(columns.size());
        for (String field : fields) {
            insertValues.add(valueOf(user, field));
        }
        if (dialect != Dialect.MYSQL) {
            return insertValues;
        }
        List<Object> all = new ArrayList<>(insertValues.size() * 2 - 1);
        all.addAll(insertValues);
        for (int i = 0; i < columns.size(); i++) {
            if (!columns.get(i).equalsIgnoreCase(primaryKeyColumn)) {
                all.add(insertValues.get(i));
            }
        }
        return all;
    }

    /**
     * 状态归一：与 {@code ScimConnector.isActive} 同一套判定，
     * 保证同一个用户在 SCIM 与 DATABASE 两种目标上得到一致的启用/停用语义。
     */
    public boolean isActive(OutboundUser user) {
        String status = user == null ? null : user.getStatus();
        return !UserStatusFlow.SUSPENDED.equalsIgnoreCase(status)
                && !UserStatusFlow.OFFBOARDED.equalsIgnoreCase(status)
                && !UserStatusFlow.LOCKED.equalsIgnoreCase(status);
    }

    private Object valueOf(OutboundUser user, String field) {
        if (field.startsWith(ATTRIBUTE_PREFIX)) {
            return user == null ? null : user.safeAttributes().get(field.substring(ATTRIBUTE_PREFIX.length()));
        }
        if (user == null) {
            return null;
        }
        return switch (field) {
            // id 是 Long，交给 PreparedStatement.setObject 按目标列类型绑定
            case "id" -> user.getUserId();
            case "uuid" -> user.getUuid();
            case "externalId" -> user.getExternalId();
            case "username" -> user.getUsername();
            case "displayName" -> user.getDisplayName();
            case "nickname" -> user.getNickname();
            case "realName" -> user.getRealName();
            case "email" -> user.getEmail();
            case "mobile" -> user.getMobile();
            case "employeeNo" -> user.getEmployeeNo();
            case "jobTitle" -> user.getJobTitle();
            case "avatar" -> user.getAvatar();
            case "status" -> isActive(user) ? statusValueActive : statusValueDisabled;
            case "orgExternalIds" -> joined(user.safeOrgExternalIds());
            // build() 已经把字段名限定在 PUSH_FIELDS 与 attributes.* 之内，走不到这里
            default -> throw new IllegalStateException("未知的推送字段: " + field);
        };
    }

    private static String joined(List<String> values) {
        List<String> parts = new ArrayList<>(values.size());
        for (String value : values) {
            if (value != null && !value.isBlank()) {
                parts.add(value.trim());
            }
        }
        return parts.isEmpty() ? null : String.join(",", parts);
    }

    private static String requirePushField(String field) {
        String name = trimToNull(field);
        if (name == null) {
            throw new IllegalArgumentException("columnMapping 存在空的 IAM 字段名");
        }
        if (name.startsWith(ATTRIBUTE_PREFIX)) {
            if (trimToNull(name.substring(ATTRIBUTE_PREFIX.length())) == null) {
                throw new IllegalArgumentException("扩展属性映射必须写成 attributes.<属性名>（当前值: " + name + "）");
            }
            return name;
        }
        for (String candidate : PUSH_FIELDS) {
            if (candidate.equalsIgnoreCase(name)) {
                return candidate;
            }
        }
        throw new IllegalArgumentException("不支持写回的 IAM 字段: " + name + "；可选字段为 "
                + String.join(", ", PUSH_FIELDS) + "，扩展属性请写成 attributes.<属性名>");
    }

    /**
     * 标识符闸门：不通过就拒绝，绝不「猜一个安全的写法」。
     *
     * @throws IllegalArgumentException 值为空或含任何白名单外的字符
     */
    public static String requireIdentifier(String value, String label) {
        String name = trimToNull(value);
        if (name == null) {
            throw new IllegalArgumentException(label + " 不能为空");
        }
        if (!SAFE_SQL_IDENTIFIER.matcher(name).matches()) {
            throw new IllegalArgumentException(label + " 只能是字母、数字、下划线且不以数字开头"
                    + "（不允许空格、点号、分号、引号与 $，当前值: " + name + "）");
        }
        return name;
    }

    private static String orDefault(String value, String defaultValue) {
        return trimToNull(value) == null ? defaultValue : value.trim();
    }

    private static String trimToNull(String value) {
        return value == null || value.isBlank() ? null : value.trim();
    }
}
