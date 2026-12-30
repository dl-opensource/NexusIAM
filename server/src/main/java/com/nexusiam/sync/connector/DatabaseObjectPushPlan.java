package com.nexusiam.sync.connector;

import com.nexusiam.sync.outbound.OutboundObject;

import java.util.ArrayList;
import java.util.Collections;
import java.util.List;
import java.util.Map;

/**
 * 一类对象（组织 / 用户组织关系 / 角色 / 权限点 / 角色权限关系）的出站 UPSERT 计划。
 *
 * <p>本类<b>只做一件事：把一份已经校验过的 {@link ObjectSyncConfig} 拼成 SQL 与占位符顺序</b>。
 * 解析与校验全部在 {@link ObjectSyncConfig} 里，那里是入站与出站共用的唯一入口 ——
 * 校验规则写两份会在「哪个字段名合法」上产生不一致，表现为保存期放行、运行期报错。</p>
 *
 * <p>与 {@link DatabasePushPlan} 的分工：那一份只管用户，字段取值要在连接器里按字段名 switch
 * （{@code valueOf(OutboundUser, String)}），因为它服务五个连接器共用的 {@code OutboundUser} DTO；
 * 本类面对的是 {@link OutboundObject} —— 值在装配期已计算完成，这里只负责按列映射把它们排成
 * 占位符的顺序。因此新增一类对象不需要动本类，只需要在 {@code OutboundFields} 里加一份词表。</p>
 *
 * <p>写侧<b>不接受任何管理员书写的 SQL</b>：表名与列名都已经过
 * {@link DatabasePushPlan#SAFE_SQL_IDENTIFIER}，然后不带引号地拼进由本类生成的固定形态语句。
 * 那个正则刻意比读侧的 {@code DatabaseConnector.SAFE_IDENTIFIER} 严（不许 {@code $}、不许
 * {@code schema.table} 的点号）：读侧的语句本来就是管理员写的、还要过 SELECT-only 校验，
 * 写侧的标识符由本类拼进语句，放进一个点号就让配置决定写哪张表。</p>
 *
 * @param objectType {@code SyncConstants.OBJECT_*} 之一，只用于报错时指名是哪一块配置
 * @param sql        生成好的 UPSERT 语句，占位符数量与 {@link #values} 的返回长度一致
 * @param table      目标表名，已过标识符校验
 * @param keyColumns 冲突键列，1 或 2 个，且必定都出现在 {@link #columns} 里
 * @param columns    占位符顺序上的列名：键列在前，其余按管理员填写映射的顺序
 * @param fields     与 {@link #columns} 一一对应的 IAM 字段名
 * @param dialect    目标库方言
 */
public record DatabaseObjectPushPlan(String objectType,
                                     String sql,
                                     String table,
                                     List<String> keyColumns,
                                     List<String> columns,
                                     List<String> fields,
                                     DatabasePushPlan.Dialect dialect) {

    /**
     * 从一块对象配置生成计划。任何不合法都在<b>保存期</b>就抛 {@link IllegalArgumentException}，
     * 由 {@code SourceConfigValidator} 转成 400。拖到同步运行期才报错时，
     * 现象是一个失败的任务加一行看不出原因的错误。
     */
    public static DatabaseObjectPushPlan fromConfig(String objectType,
                                                    Map<String, Object> block,
                                                    DatabasePushPlan.Dialect dialect) {
        return from(ObjectSyncConfig.parse(objectType, block), dialect);
    }

    /** 从已解析的配置生成计划。{@code config} 为 null 或不足以写库时抛异常，不返回 null。 */
    public static DatabaseObjectPushPlan from(ObjectSyncConfig config, DatabasePushPlan.Dialect dialect) {
        if (config == null) {
            throw new IllegalArgumentException("缺少对象同步配置，无法生成推送计划");
        }
        String label = config.label();
        if (dialect == null) {
            throw new IllegalArgumentException(label + " 无法确定目标库方言，请检查 JDBC 连接串");
        }
        if (config.table() == null) {
            throw new IllegalArgumentException(label + " 没有表名 " + ObjectSyncConfig.KEY_TABLE
                    + "，只配 " + ObjectSyncConfig.KEY_SOURCE_QUERY + " 的话这一类只能入站读取、不能出站推送");
        }
        if (!config.canWrite()) {
            throw new IllegalArgumentException(label + " 缺少主键列 " + ObjectSyncConfig.KEY_PRIMARY_KEY_COLUMN
                    + "，无法拼出 UPSERT 的冲突目标");
        }

        List<String> keys = config.keyColumns();
        Map<String, String> columnByField = config.columnByField();
        List<String> columns = new ArrayList<>(columnByField.size());
        List<String> fields = new ArrayList<>(columnByField.size());
        for (String key : keys) {
            columns.add(key);
            fields.add(fieldOfColumn(columnByField, key, label));
        }
        columnByField.forEach((field, column) -> {
            if (DatabasePushPlan.isKeyColumn(keys, column)) {
                return;
            }
            columns.add(column);
            fields.add(field);
        });
        if (columns.size() == keys.size()) {
            throw new IllegalArgumentException(label + " 除了主键列之外至少还要映射一个列，否则冲突时无字段可更新");
        }

        String sql = dialect == DatabasePushPlan.Dialect.MYSQL
                ? DatabasePushPlan.mySqlUpsert(config.table(), keys, columns)
                : DatabasePushPlan.postgreUpsert(config.table(), keys, columns);
        return new DatabaseObjectPushPlan(config.objectType(), sql, config.table(), keys,
                List.copyOf(columns), List.copyOf(fields), dialect);
    }

    /**
     * 按 {@link #columns} 的顺序排出要绑定的值。
     *
     * <p>MySQL 需要 n + (n − 键列数) 个值：{@code ON DUPLICATE KEY UPDATE} 那一半用占位符
     * 把非键列再绑一遍，而不是写 {@code VALUES(col)}（8.0.20 起废弃）或 {@code AS new}
     * 别名（要 8.0.19 以上）：推送目标是客户方的库，版本不受本平台控制。
     * PostgreSQL 走 {@code EXCLUDED.col}，只需要 n 个。</p>
     */
    public List<Object> values(OutboundObject object) {
        List<Object> insert = new ArrayList<>(columns.size());
        for (String field : fields) {
            insert.add(object.value(field));
        }
        if (dialect == DatabasePushPlan.Dialect.POSTGRES) {
            return insert;
        }
        List<Object> all = new ArrayList<>(insert);
        for (int i = 0; i < columns.size(); i++) {
            if (!DatabasePushPlan.isKeyColumn(keyColumns, columns.get(i))) {
                all.add(insert.get(i));
            }
        }
        return all;
    }

    /**
     * 键列有空值的行必须跳过，不能推。
     *
     * <p>键值为 NULL 时两种方言都不触发冲突分支，于是每次同步都插入一条新行 ——
     * 一个静默膨胀的目标表，比一次显式失败难查得多。</p>
     */
    public boolean missingKey(OutboundObject object) {
        for (int i = 0; i < keyColumns.size(); i++) {
            Object value = object.value(fields.get(i));
            if (value == null || (value instanceof String s && s.isBlank())) {
                return true;
            }
        }
        return false;
    }

    /** 只读的列名清单，连接器用它核对目标表真的有这些列。 */
    public List<String> requiredColumns() {
        return Collections.unmodifiableList(columns);
    }

    /** 键列的人话描述，报错与日志用。 */
    public String describeKey() {
        return String.join(" + ", keyColumns);
    }

    private static String fieldOfColumn(Map<String, String> columnByField, String column, String label) {
        return columnByField.entrySet().stream()
                .filter(entry -> entry.getValue().equalsIgnoreCase(column))
                .map(Map.Entry::getKey)
                .findFirst()
                // ObjectSyncConfig.parseKeyColumns 已经保证主键列一定在映射里，
                // 走到这里说明两个类的约束不一致 —— 那是代码缺陷，不是配置问题
                .orElseThrow(() -> new IllegalStateException(
                        label + " 的主键列 " + column + " 不在列映射里，解析与建计划的约束不一致"));
    }
}
