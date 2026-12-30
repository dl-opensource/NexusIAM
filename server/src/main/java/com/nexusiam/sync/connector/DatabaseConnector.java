package com.nexusiam.sync.connector;

import com.nexusiam.sync.SyncConstants;
import com.nexusiam.sync.outbound.OutboundObject;
import lombok.extern.slf4j.Slf4j;
import org.springframework.scheduling.annotation.Scheduled;
import org.springframework.stereotype.Component;

import java.sql.Connection;
import java.sql.DatabaseMetaData;
import java.sql.DriverManager;
import java.sql.PreparedStatement;
import java.sql.ResultSet;
import java.sql.ResultSetMetaData;
import java.sql.SQLException;
import java.sql.Savepoint;
import java.sql.Statement;
import java.sql.Timestamp;
import java.time.Instant;
import java.time.LocalDate;
import java.time.LocalDateTime;
import java.time.OffsetDateTime;
import java.time.ZoneId;
import java.time.format.DateTimeFormatter;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Properties;
import java.util.Set;
import java.util.concurrent.ConcurrentHashMap;
import java.util.regex.Pattern;

/**
 * 外部数据库身份源连接器（{@code nxi_id_source.type = DATABASE}）。
 *
 * <p>实现 {@code 01_core_identity.sql} 的 type 注释里声明的 DATABASE：
 * 用身份源 config 描述的外部 JDBC 数据源（driver / url / username / password）读六类对象 ——
 * 用户 {@link SourceUser}、组织 {@link SourceOrg}、用户组织关系 {@link SourceUserOrg}、
 * 角色 {@link SourceRole}、权限点 {@link SourcePermission} 与角色权限关系
 * {@link SourceRolePermission}。除用户外五类都是可选的，不配就不读。</p>
 *
 * <p>每一类的读取来源有两种给法，由 {@link #resolveQuery} 统一解析：</p>
 * <ul>
 *   <li><b>{@code config.objects.<类型>}</b> —— 表名 + 主键列 + 列映射，SELECT 由
 *       {@link ObjectSyncConfig#readQuery()} 生成。这一份配置<b>入站与出站共用</b>；</li>
 *   <li><b>历史键</b>（{@code userQuery} / {@code orgQuery} / {@code userOrgQuery} /
 *       {@code roleQuery} / {@code permissionQuery} / {@code rolePermissionQuery}）——
 *       管理员手写整句 SELECT，配 {@code *ColumnMapping} 覆盖内置候选列名。
 *       两处同时给出时以 {@code objects} 为准并记录一条 INFO 指明冲突键。</li>
 * </ul>
 *
 * <p>本连接器是唯一声明 {@code authorization} 能力的：角色、权限点与角色权限关系都是关系型结构，
 * LDAP、SCIM 与企业 IM 的协议里没有对应的权威数据，映射出来会被误认为可信授权。</p>
 *
 * <p>设计要点：</p>
 * <ul>
 *   <li>连接一律 try-with-resources 打开即关，不做跨调用的连接池：身份源数量有限、同步频次低，
 *       池化会把外部库的连接长期保持在 IAM 进程里；</li>
 *   <li>查询语句原样执行、绝不拼接业务数据，唯一的动态拼接是增量列名，
 *       而列名必须先通过 {@link #SAFE_IDENTIFIER} 白名单校验才允许进 SQL；</li>
 *   <li>增量支持两种写法：语句里自带恰好一个 {@code ?}（绑定水位时间），或配置
 *       {@code incrementalColumn} 由连接器包一层派生表过滤；都没配则退化为全量；</li>
 *   <li>凭据只进 JDBC 连接属性，异常文本统一过 {@link #safeMessage} 脱敏，
 *       防止 {@code jdbc:mysql://h/db?password=xxx} 这类 URL 把口令带进日志与同步明细；</li>
 *   <li>反向推送（写回外部库）<b>不接受任何管理员书写的语句</b>：读侧可以原样执行
 *       {@code userQuery}，依据是 {@link #requireReadOnly} 拦住非 SELECT 与分号，而写侧没有
 *       等价的安全边界。因此管理员只能给出表名、主键列与「IAM 字段 → 列」映射，
 *       UPSERT 语句由 {@link DatabasePushPlan} 生成，标识符过白名单、值全部走占位符；</li>
 *   <li>推送只做 UPSERT，<b>不删除客户方的行</b>（{@code capabilities().remoteDelete()} 为假）：
 *       在外部权威库里删数据不可逆，IAM 侧停用/离职的用户写成映射后的停用状态值。</li>
 * </ul>
 */
@Slf4j
@Component
public class DatabaseConnector implements IdentitySourceConnector {

    /** 本连接器处理的身份源类型，与 DDL 的 type 注释一致。 */
    public static final String TYPE_DATABASE = "DATABASE";

    public static final int DEFAULT_MAX_RECORDS = 200000;
    public static final int DEFAULT_QUERY_TIMEOUT_SECONDS = 120;
    public static final int DEFAULT_LOGIN_TIMEOUT_SECONDS = 10;
    public static final int DEFAULT_FETCH_SIZE = 500;

    private static final String STATE_USERS_STARTED = "db.usersStarted";

    /** 同时存活的读取会话上限：正常并发由同步线程池决定，该上限只用于限制被遗弃的会话。 */
    private static final int MAX_LIVE_SESSIONS = 32;
    private static final long SESSION_IDLE_MS = 10 * 60 * 1000L;

    private final Map<Long, DbSession> sessions = new ConcurrentHashMap<>();

    /**
     * 允许拼进<b>读侧</b> SQL 的标识符：列名或 {@code 表名.列名}，杜绝注入。
     *
     * <p>放行 {@code $} 与点号是因为 {@code incrementalColumn} 可以写成 {@code t.updated_at}
     * （userQuery 里带了表别名）。写侧没有这种需要，走 {@link DatabasePushPlan#SAFE_SQL_IDENTIFIER}
     * 那条更严的白名单；收严这一条会让已配好的增量列名失效。</p>
     */
    private static final Pattern SAFE_IDENTIFIER =
            Pattern.compile("^[A-Za-z_][A-Za-z0-9_$]*(\\.[A-Za-z_][A-Za-z0-9_$]*)?$");

    /** URL / 异常消息里可能夹带的凭据片段。 */
    private static final Pattern CREDENTIAL_IN_TEXT = Pattern.compile(
            "(?i)(password|passwd|pwd|secret|token|credential|userPassword|authentication)=([^&\\s;\"']+)");

    private static final Map<String, List<String>> DEFAULT_USER_COLUMNS = Map.ofEntries(
            Map.entry("externalId", List.of("externalId", "external_id", "uuid", "guid", "objectGuid",
                    "employeeId", "employee_id", "employeeNo", "employee_no", "staffId", "staff_id",
                    "工号", "员工编号", "唯一标识")),
            Map.entry("username", List.of("username", "userName", "user_name", "loginName", "login_name",
                    "account", "uid", "sAMAccountName", "用户名", "账号", "登录名")),
            Map.entry("displayName", List.of("displayName", "display_name", "name", "fullName", "full_name",
                    "realName", "real_name", "cn", "姓名", "名称", "真实姓名")),
            Map.entry("email", List.of("email", "mail", "eMail", "workEmail", "work_email",
                    "userPrincipalName", "邮箱", "电子邮箱", "邮件")),
            Map.entry("mobile", List.of("mobile", "phone", "phoneNumber", "phone_number", "telephone",
                    "telephoneNumber", "手机", "手机号", "电话")),
            Map.entry("status", List.of("status", "state", "accountStatus", "account_status", "enabled",
                    "active", "userAccountControl", "状态", "启用")),
            Map.entry("nickname", List.of("nickname", "nickName", "nick_name", "alias", "昵称", "别名")),
            Map.entry("realName", List.of("realName", "real_name", "trueName", "true_name", "cn",
                    "真实姓名", "姓名")),
            Map.entry("employeeNo", List.of("employeeNo", "employee_no", "employeeNumber", "employee_number",
                    "jobNumber", "job_number", "工号", "员工号")),
            Map.entry("jobTitle", List.of("jobTitle", "job_title", "title", "position", "职位", "岗位", "职务")),
            Map.entry("avatar", List.of("avatar", "photo", "picture", "头像")),
            Map.entry("hireDate", List.of("hireDate", "hire_date", "entryDate", "entry_date", "joinDate",
                    "join_date", "入职日期", "入职时间")),
            Map.entry("lastModified", List.of("lastModified", "last_modified", "updatedAt", "updated_at",
                    "modifyTime", "modify_time", "modifyTimestamp", "gmt_modified", "更新时间", "修改时间")),
            Map.entry("orgExternalIds", List.of("orgId", "org_id", "deptId", "dept_id", "departmentId",
                    "department_id", "ou", "部门", "组织")));

    private static final Map<String, List<String>> DEFAULT_ORG_COLUMNS = Map.ofEntries(
            Map.entry("externalId", List.of("externalId", "external_id", "id", "orgId", "org_id",
                    "deptId", "dept_id", "uuid", "编码")),
            Map.entry("parentExternalId", List.of("parentExternalId", "parent_external_id", "parentId",
                    "parent_id", "pid", "上级", "父级")),
            Map.entry("parentCode", List.of("parentCode", "parent_code", "parentOrgCode", "parent_org_code",
                    "上级编码", "父级编码")),
            Map.entry("code", List.of("code", "orgCode", "org_code", "编码")),
            Map.entry("name", List.of("name", "orgName", "org_name", "deptName", "dept_name",
                    "title", "名称", "部门名称")),
            Map.entry("type", List.of("type", "orgType", "org_type", "category", "类型")),
            Map.entry("sortNo", List.of("sortNo", "sort_no", "sort", "orderNo", "order_no", "排序")),
            Map.entry("phone", List.of("phone", "telephone", "telephoneNumber", "电话")),
            Map.entry("email", List.of("email", "mail", "邮箱")));

    private static final Map<String, List<String>> DEFAULT_ROLE_COLUMNS = Map.ofEntries(
            Map.entry("externalId", List.of("externalId", "external_id", "id", "roleId", "role_id",
                    "uuid", "编码")),
            Map.entry("code", List.of("code", "roleCode", "role_code", "roleKey", "role_key",
                    "角色编码", "编码")),
            Map.entry("name", List.of("name", "roleName", "role_name", "title", "角色名称", "名称")),
            Map.entry("description", List.of("description", "desc", "remark", "remarks", "描述", "备注")),
            Map.entry("type", List.of("type", "roleType", "role_type", "category", "类型")),
            Map.entry("riskLevel", List.of("riskLevel", "risk_level", "risk", "riskGrade", "风险等级", "风险")),
            Map.entry("status", List.of("status", "state", "enabled", "active", "状态", "启用")));

    private static final Map<String, List<String>> DEFAULT_PERMISSION_COLUMNS = Map.ofEntries(
            Map.entry("externalId", List.of("externalId", "external_id", "id", "permissionId", "permission_id",
                    "permId", "perm_id", "uuid", "编码")),
            Map.entry("code", List.of("code", "permissionCode", "permission_code", "permCode", "perm_code",
                    "privilegeCode", "privilege_code", "权限编码", "权限码", "编码")),
            Map.entry("name", List.of("name", "permissionName", "permission_name", "permName", "perm_name",
                    "title", "权限名称", "名称")),
            Map.entry("description", List.of("description", "desc", "remark", "remarks", "描述", "备注")),
            Map.entry("resourceType", List.of("resourceType", "resource_type", "resource", "资源类型", "资源")),
            Map.entry("resourcePattern", List.of("resourcePattern", "resource_pattern", "pattern",
                    "resourceUri", "resource_uri", "资源模式")),
            Map.entry("action", List.of("action", "operation", "op", "operate", "操作", "动作")),
            Map.entry("category", List.of("category", "module", "moduleName", "module_name", "groupName",
                    "group_name", "模块", "分类", "分组")),
            Map.entry("riskLevel", List.of("riskLevel", "risk_level", "risk", "riskGrade", "风险等级", "风险")),
            Map.entry("status", List.of("status", "state", "enabled", "active", "状态", "启用")));

    /**
     * 关联表两端取的都是<b>外部标识</b>：上游 {@code sys_role_permission.role_id} 存的就是
     * {@code sys_role} 的主键，而那正是角色行的 {@code externalId}，所以两侧词表刻意与
     * 上面两张表的 {@code externalId} 候选保持一致。
     */
    private static final Map<String, List<String>> DEFAULT_ROLE_PERMISSION_COLUMNS = Map.ofEntries(
            Map.entry("roleExternalId", List.of("roleExternalId", "role_external_id", "roleId", "role_id",
                    "roleCode", "role_code", "角色", "角色ID")),
            Map.entry("permissionExternalId", List.of("permissionExternalId", "permission_external_id",
                    "permissionId", "permission_id", "permId", "perm_id", "permissionCode", "permission_code",
                    "权限", "权限ID")),
            Map.entry("effect", List.of("effect", "effectType", "effect_type", "grantType", "grant_type", "效果")));

    /**
     * 用户组织关系表的候选列名。键取自 {@code OutboundFields.USER_ORG}，与出站词表同一套：
     * 统一配置下两个方向共用一份映射，键名不一致会导致「出站能配、入站读不到」。
     *
     * <p>{@code userUuid} 与 {@code orgName} 刻意不在这里：入站把关系行对应到本轮用户靠的是
     * {@code SyncRunContext} 里那张「外部标识 → 内部 ID」表，uuid 要等 {@code FieldMapper}
     * 执行完才存在（{@code SourceUser} 上没有这个字段），组织名则根本不是键。
     * 它们只在出站有意义，出站的词表里有。</p>
     */
    private static final Map<String, List<String>> DEFAULT_USER_ORG_COLUMNS = Map.ofEntries(
            Map.entry("userExternalId", List.of("userExternalId", "user_external_id", "userId", "user_id",
                    "empId", "emp_id", "staffId", "staff_id", "account_id", "用户", "用户ID")),
            Map.entry("username", List.of("username", "userName", "user_name", "loginName", "login_name",
                    "account", "uid", "账号", "用户名", "登录名")),
            Map.entry("orgExternalId", List.of("orgExternalId", "org_external_id", "orgId", "org_id",
                    "deptId", "dept_id", "departmentId", "department_id", "ou", "组织", "部门", "部门ID")),
            Map.entry("orgCode", List.of("orgCode", "org_code", "deptCode", "dept_code",
                    "组织编码", "部门编码")),
            Map.entry("primaryFlag", List.of("primaryFlag", "primary_flag", "isPrimary", "is_primary",
                    "primary", "mainFlag", "main_flag", "主组织", "是否主部门")),
            Map.entry("jobTitle", List.of("jobTitle", "job_title", "title", "position", "职位", "岗位", "职务")),
            Map.entry("sortNo", List.of("sortNo", "sort_no", "sort", "orderNo", "order_no", "排序")));

    private static final Set<String> ACTIVE_WORDS = Set.of("active", "enabled", "enable", "normal", "true",
            "1", "y", "yes", "在职", "启用", "正常", "有效");
    private static final Set<String> SUSPENDED_WORDS = Set.of("disabled", "disable", "inactive", "frozen",
            "locked", "resigned", "terminated", "false", "0", "n", "no", "停用", "禁用", "离职", "冻结", "锁定", "无效");

    /** {@code nxi_role.type} 的全部合法值，与 {@code RoleSaveRequest.type} 的 {@code @Pattern} 一致。 */
    private static final Set<String> ROLE_TYPES = Set.of("SYSTEM", "CUSTOM", "APP");

    /** {@code nxi_role.risk_level} / {@code nxi_permission.risk_level} 的全部合法值。 */
    private static final Set<String> RISK_LEVELS = Set.of("LOW", "MEDIUM", "HIGH", "CRITICAL");

    /**
     * 风险等级的常见别名。只收那些语义无歧义的写法：上游写 {@code 低/中/高} 或 {@code L1/L2}
     * 时能直接对上，而 {@code normal} 这类词在不同系统里既可能表示低风险也可能表示中风险，
     * 一律不收，交给 {@link #normalizeRiskLevel} 的兜底 WARN。
     */
    private static final Map<String, String> RISK_LEVEL_ALIASES = Map.ofEntries(
            Map.entry("低", "LOW"), Map.entry("中", "MEDIUM"), Map.entry("高", "HIGH"),
            Map.entry("严重", "CRITICAL"), Map.entry("极高", "CRITICAL"), Map.entry("危急", "CRITICAL"),
            Map.entry("低风险", "LOW"), Map.entry("中风险", "MEDIUM"), Map.entry("高风险", "HIGH"),
            Map.entry("L", "LOW"), Map.entry("M", "MEDIUM"), Map.entry("H", "HIGH"), Map.entry("C", "CRITICAL"),
            Map.entry("L1", "LOW"), Map.entry("L2", "MEDIUM"), Map.entry("L3", "HIGH"), Map.entry("L4", "CRITICAL"),
            Map.entry("MINOR", "LOW"), Map.entry("MODERATE", "MEDIUM"), Map.entry("MAJOR", "HIGH"),
            Map.entry("IMPORTANT", "MEDIUM"), Map.entry("SEVERE", "CRITICAL"), Map.entry("URGENT", "CRITICAL"));

    /** 关系表 effect 列的拒绝词。留空即授权，所以这张表只需要认得「不授权」。 */
    private static final Set<String> DENY_WORDS = Set.of("deny", "denied", "forbid", "forbidden", "block",
            "blocked", "reject", "rejected", "revoke", "revoked", "0", "false", "n", "no",
            "拒绝", "禁止", "阻止", "否决", "已撤销", "否");

    /** AD 语义的 userAccountControl 停用位，源库直接同步该列时也能正确归一。 */
    private static final int UAC_ACCOUNTDISABLE = 0x0002;

    /** 秒级时间戳（10 位）与毫秒级（13 位）的分界。 */
    private static final long EPOCH_MILLIS_THRESHOLD = 100_000_000_000L;

    private static final DateTimeFormatter DATE_FORMAT = DateTimeFormatter.ofPattern("yyyy-MM-dd");

    @Override
    public String type() {
        return TYPE_DATABASE;
    }

    @Override
    public ConnectorCapabilities capabilities() {
        // 全量 + 增量 + 组织树 + 授权主数据 + 反向推送 + 逐页拉取。remoteDelete 刻意保持 false：
        // 推送目标是客户方的权威库，删行不可逆，IAM 侧停用/离职的用户写成映射后的停用状态值。
        // authorization 只有本连接器为真：角色/权限点/角色权限关系都是关系型数据，
        // LDAP、SCIM、企业 IM 这些协议里没有对应的权威结构。
        // paging 是类型级声明，配了 userOrgQuery 的源例外（用户不分页，见 pull 里的说明）：
        // 关系行只能并到同一页的用户上，分页会让后续页丢掉关系表给出的部门归属。
        return new ConnectorCapabilities(true, true, true, true, true, false, true);
    }

    // ============================== 连通性自检 ==============================

    @Override
    public void testConnection(SourceConfig cfg) {
        String url = requireUrl(cfg);
        String userQuery = resolveQuery(cfg, objectBlocks(cfg), SyncConstants.OBJECT_USER,
                "userQuery", "userSql", true);
        try (Connection connection = openConnection(cfg)) {
            DatabaseMetaData meta = connection.getMetaData();
            try (Statement probe = connection.createStatement()) {
                probe.setMaxRows(1);
                probe.setFetchSize(1);
                applyTimeout(probe, cfg);
                try (ResultSet rs = probe.executeQuery(userQuery)) {
                    // 只验证语句可执行、结果集可读，不消费数据
                    rs.getMetaData().getColumnCount();
                }
            }
            log.info("数据库身份源自检成功 sourceId={} product={}", cfg.getSourceId(), safeProduct(meta));
        } catch (SQLException e) {
            throw ConnectorException.connectFailed("数据库连接或查询失败（url=" + maskUrl(url) + "）: "
                    + safeMessage(e), e);
        }
    }

    // ============================== 反向推送 ==============================

    /**
     * 推送单个用户。委托给 {@link #pushUsers}，保持「一批一条连接」的实现只有一份。
     */
    @Override
    public void pushUser(SourceConfig cfg, OutboundUser user) {
        Map<Long, String> failures = pushUsers(cfg, List.of(user));
        if (!failures.isEmpty()) {
            throw ConnectorException.connectFailed("数据库反向推送失败: "
                    + failures.values().iterator().next(), null);
        }
    }

    /**
     * 批量 UPSERT 到 {@code config.objects.USER} 指定的表。
     *
     * <p><b>连接开销</b>：一批（引擎按 {@code pushConfig.batchSize}，缺省 500 行）一条连接。
     * 连接器契约无状态，跨批持有连接需要在 SPI 上加开/关生命周期方法；读侧本来就是
     * 「打开即关、不做跨调用连接池」，推送沿用同一口径。</p>
     *
     * <p><b>安全</b>：语句由 {@link DatabasePushPlan} 生成，表名与列名过白名单后不加引号拼接，
     * 所有值一律占位符。写路径不调用 {@link #requireReadOnly}：那个守卫只约束管理员书写的读语句，
     * 写侧不存在「语句」这个配置项。</p>
     *
     * @return 用户 ID → 失败原因；不在返回里的即已写入
     */
    @Override
    public Map<Long, String> pushUsers(SourceConfig cfg, List<OutboundUser> users) {
        Map<Long, String> failures = new LinkedHashMap<>();
        if (users == null || users.isEmpty()) {
            return failures;
        }
        try (Connection connection = openConnection(cfg)) {
            DatabasePushPlan plan = userPushPlan(cfg, connection);
            verifyPushTarget(connection, plan);
            failures.putAll(pushPage(connection, cfg, plan, users));
        } catch (SQLException e) {
            throw ConnectorException.connectFailed("数据库反向推送失败: " + safeMessage(e), e);
        } catch (IllegalArgumentException e) {
            // 配置层面的问题（标识符不合法、方言不支持、主键列没进映射……）：
            // 消息已经是可直接回显给管理员的中文，原样带出去
            throw ConnectorException.connectFailed("数据库反向推送配置不合法: " + e.getMessage(), e);
        }
        return failures;
    }

    /**
     * 用户推送计划，来自 {@code config.objects.USER} —— 与入站读取共用同一份表名 + 主键列 + 列映射。
     *
     * <p>块缺失或只配了 {@code sourceQuery}（入站专用）时，{@link DatabasePushPlan#from} 抛出
     * 可直接回显的中文说明，由 {@link #pushUsers} 转成连接失败带出去。</p>
     */
    private DatabasePushPlan userPushPlan(SourceConfig cfg, Connection connection) throws SQLException {
        DatabasePushPlan.Dialect dialect = DatabasePushPlan.Dialect.ofProductName(
                connection.getMetaData().getDatabaseProductName());
        return DatabasePushPlan.from(objectBlocks(cfg).get(SyncConstants.OBJECT_USER), dialect);
    }

    /**
     * 本份配置下能写哪些对象：{@code config.objects} 里给出了表名 + 主键列的那些块。
     *
     * <p>一个都写不了时抛异常而不是返回空集：调用方只在 {@code reversePushEnabled} 为真时才会问，
     * 「什么都不推」的 SUCCESS 会掩盖配置错误。</p>
     */
    @Override
    public Set<String> pushableObjectTypes(SourceConfig cfg) {
        Set<String> types = new LinkedHashSet<>();
        try {
            Map<String, ObjectSyncConfig> blocks = objectBlocks(cfg);
            for (Map.Entry<String, ObjectSyncConfig> entry : blocks.entrySet()) {
                if (entry.getValue().canWrite()) {
                    types.add(entry.getKey());
                }
            }
        } catch (IllegalArgumentException e) {
            throw ConnectorException.connectFailed("数据库反向推送配置不合法: " + e.getMessage(), e);
        }
        if (types.isEmpty()) {
            throw ConnectorException.connectFailed("已开启反向推送，但没有任何可写的对象配置："
                    + "请在 " + ObjectSyncConfig.KEY_OBJECTS + ".<类型> 里给出 "
                    + ObjectSyncConfig.KEY_TABLE + " + " + ObjectSyncConfig.KEY_PRIMARY_KEY_COLUMN
                    + " + " + ObjectSyncConfig.KEY_COLUMN_MAPPING, null);
        }
        return types;
    }

    /**
     * 本连接器的数据分类按<b>这份配置</b>判定，而不是按能力位一律放行六类。
     *
     * <p>其余连接器的协议只有一套对象模型，类型层与实例层同一个答案，用默认实现即可。
     * DATABASE 的六类各有一份读取来源与一个 {@code objects} 块，只配 {@code userQuery} 的源
     * 同步不了角色。分类禁选与保存期闸门读这个答案，才能把「勾了角色但没配 roleQuery」在保存时拦下，
     * 否则表现为一轮 SUCCESS、计数全 0。</p>
     *
     * <p>{@code cfg} 为 {@code null} 时回到类型层（全六类）：控制台的禁选判定发生在配置尚未填完的
     * 表单上，用实例层判定会把「暂未填写」错读成「不支持」。</p>
     */
    @Override
    public Set<String> supportedDataTypes(SourceConfig cfg) {
        if (cfg == null) {
            return IdentitySourceConnector.super.supportedDataTypes(null);
        }
        Map<String, ObjectSyncConfig> blocks;
        try {
            blocks = objectBlocks(cfg);
        } catch (ConnectorException e) {
            // {@code objects} 本身解析不了时不猜：保存期的 config 校验会给出更准确的报错
            return IdentitySourceConnector.super.supportedDataTypes(null);
        }
        Set<String> supported = new LinkedHashSet<>();
        for (String objectType : ObjectSyncConfig.OBJECT_TYPES) {
            if (readableInbound(cfg, blocks, objectType) || writableOutbound(blocks, objectType)) {
                supported.add(objectType);
            }
        }
        // 用户与组织的关系还可能折在用户行的某一列里（columnMapping.orgExternalIds 逗号拼接）：
        // 那种表结构没有独立的关系查询，但入站确实拿得到归属，不能报「不支持」
        if (!supported.contains(SyncConstants.OBJECT_USER_ORG)
                && supported.contains(SyncConstants.OBJECT_USER)) {
            supported.add(SyncConstants.OBJECT_USER_ORG);
        }
        return supported;
    }

    /** 这一类有没有入站读取来源：统一配置块（表名或 sourceQuery）优先，其次历史平铺键。 */
    private boolean readableInbound(SourceConfig cfg, Map<String, ObjectSyncConfig> blocks, String objectType) {
        String[] legacy = legacyQueryKeys(objectType);
        try {
            return resolveQuery(cfg, blocks, objectType, legacy[0], legacy[1], false) != null;
        } catch (ConnectorException e) {
            // 语句形态不合法（非 SELECT / 带分号）等于这一类读不出来，报错仍由 config 校验负责
            return false;
        }
    }

    /** 这一类有没有出站可写目标：只有 {@code objects.<类型>} 给了表名 + 主键列的块才算。 */
    private boolean writableOutbound(Map<String, ObjectSyncConfig> blocks, String objectType) {
        ObjectSyncConfig block = blocks.get(objectType);
        return block != null && block.canWrite();
    }

    /**
     * 每一类的入站历史键（{@code xxxQuery} / {@code xxxSql}），与 {@link #pull} 里的调用逐字一致。
     *
     * <p>集中一份是因为 {@link #pull} 里六个键名都是写在调用点上的字面量：
     * 两处各写一遍会出现「同步跑得起来但保存被拒」。</p>
     */
    private static String[] legacyQueryKeys(String objectType) {
        return switch (objectType) {
            case SyncConstants.OBJECT_USER -> new String[]{"userQuery", "userSql"};
            case SyncConstants.OBJECT_ORG -> new String[]{"orgQuery", "orgSql"};
            case SyncConstants.OBJECT_USER_ORG -> new String[]{"userOrgQuery", "userOrgSql"};
            case SyncConstants.OBJECT_ROLE -> new String[]{"roleQuery", "roleSql"};
            case SyncConstants.OBJECT_PERMISSION -> new String[]{"permissionQuery", "permissionSql"};
            case SyncConstants.OBJECT_ROLE_PERMISSION ->
                    new String[]{"rolePermissionQuery", "rolePermissionSql"};
            default -> new String[]{objectType == null ? "query" : objectType.toLowerCase(Locale.ROOT)
                    + "Query", "sql"};
        };
    }

    /**
     * 批量 UPSERT 一类非用户对象到 {@code config.objects.<类型>} 指定的表。
     *
     * <p>与 {@link #pushUsers} 同一套写法与同一套安全边界：一条连接跑完整批，
     * 语句由 {@link DatabaseObjectPushPlan} 生成（标识符过白名单、值全部占位符），
     * 整批失败后逐行 savepoint 重放定位坏数据。</p>
     *
     * @return 批次下标 → 失败原因；不在返回里的即已写入
     */
    @Override
    public Map<Integer, String> pushObjects(SourceConfig cfg, String objectType, List<OutboundObject> objects) {
        Map<Integer, String> failures = new LinkedHashMap<>();
        if (objects == null || objects.isEmpty()) {
            return failures;
        }
        try (Connection connection = openConnection(cfg)) {
            ObjectSyncConfig block = objectBlocks(cfg).get(objectType);
            DatabaseObjectPushPlan plan = DatabaseObjectPushPlan.from(block,
                    DatabasePushPlan.Dialect.ofProductName(
                            connection.getMetaData().getDatabaseProductName()));
            verifyObjectPushTarget(connection, plan);
            failures.putAll(pushObjectPage(connection, cfg, plan, objects));
        } catch (SQLException e) {
            throw ConnectorException.connectFailed("数据库反向推送 " + objectType + " 失败: "
                    + safeMessage(e), e);
        } catch (IllegalArgumentException e) {
            throw ConnectorException.connectFailed("数据库反向推送 " + objectType + " 配置不合法: "
                    + e.getMessage(), e);
        }
        return failures;
    }

    /** 写法与 {@link #pushPage} 一致：先整批走快路径，失败再逐行重放定位坏数据。 */
    private Map<Integer, String> pushObjectPage(Connection connection, SourceConfig cfg,
                                                DatabaseObjectPushPlan plan, List<OutboundObject> objects)
            throws SQLException {
        Map<Integer, String> failures = new LinkedHashMap<>();
        List<Integer> pushable = new ArrayList<>(objects.size());
        for (int i = 0; i < objects.size(); i++) {
            OutboundObject object = objects.get(i);
            if (plan.missingKey(object)) {
                failures.put(i, "无法定位目标行：主键列 " + plan.describeKey() + " 取到的值为空（IAM 字段 "
                        + String.join(" + ", plan.fields().subList(0, plan.keyColumns().size()))
                        + "）；IAM 自建的对象没有外部标识，这种情况请把主键列映射到编码字段");
            } else {
                pushable.add(i);
            }
        }
        if (pushable.isEmpty()) {
            return failures;
        }

        connection.setAutoCommit(false);
        try (PreparedStatement statement = connection.prepareStatement(plan.sql())) {
            applyTimeout(statement, cfg);
            for (int index : pushable) {
                bind(statement, plan.values(objects.get(index)));
                statement.addBatch();
            }
            try {
                statement.executeBatch();
                connection.commit();
                return failures;
            } catch (SQLException batchError) {
                rollback(connection);
                log.warn("数据库反向推送 {} 整批失败，改为逐行重放定位坏数据 sourceId={} table={}: {}",
                        plan.objectType(), cfg.getSourceId(), plan.table(), safeMessage(batchError));
            }
        }

        try (PreparedStatement statement = connection.prepareStatement(plan.sql())) {
            applyTimeout(statement, cfg);
            for (int index : pushable) {
                String reason = pushObjectRow(connection, statement, plan, objects.get(index));
                if (reason != null) {
                    failures.put(index, reason);
                }
            }
        }
        connection.commit();
        return failures;
    }

    private String pushObjectRow(Connection connection, PreparedStatement statement,
                                 DatabaseObjectPushPlan plan, OutboundObject object) {
        Savepoint savepoint = null;
        try {
            savepoint = connection.setSavepoint();
            bind(statement, plan.values(object));
            statement.executeUpdate();
            return null;
        } catch (SQLException e) {
            if (savepoint != null) {
                try {
                    connection.rollback(savepoint);
                } catch (SQLException rollbackError) {
                    log.debug("回滚到 savepoint 失败 table={}: {}", plan.table(), safeMessage(rollbackError));
                }
            }
            return safeMessage(e);
        }
    }

    /** 与 {@link #verifyPushTarget} 同口径：元数据读不到时降级放行并 warn。 */
    private void verifyObjectPushTarget(Connection connection, DatabaseObjectPushPlan plan) throws SQLException {
        Set<String> present = columnsOf(connection, plan.table());
        if (present.isEmpty()) {
            log.warn("读不到目标表 {} 的列元数据，跳过 {} 的列存在性预检（第一条写入若失败会由驱动报出原因）",
                    plan.table(), plan.objectType());
            return;
        }
        List<String> missing = plan.requiredColumns().stream()
                .filter(column -> !containsIgnoreCase(present, column))
                .toList();
        if (!missing.isEmpty()) {
            throw ConnectorException.connectFailed("目标表 " + plan.table() + " 中不存在这些列: "
                    + String.join(", ", missing) + "；请核对 " + plan.objectType() + " 的列映射", null);
        }
    }

    /**
     * 写一批：先整批执行走快路径，失败再逐行重放定位坏数据。
     *
     * <p>重放的原因：PostgreSQL 在事务内任一语句出错后中止整个事务，后续语句被忽略；
     * MySQL 的批量执行也可能中途停下。此时已写入的行不可信，只能整批回滚。
     * 整批的笼统错误无法定位到行与列，因此回滚后逐行重放，每行一个 savepoint，失败行只回滚自己。
     * UPSERT 幂等，重放已成功的行没有副作用。</p>
     */
    private Map<Long, String> pushPage(Connection connection, SourceConfig cfg, DatabasePushPlan plan,
                                       List<OutboundUser> users) throws SQLException {
        Map<Long, String> failures = new LinkedHashMap<>();
        List<OutboundUser> pushable = new ArrayList<>(users.size());
        for (OutboundUser user : users) {
            String reason = missingPrimaryKey(plan, user);
            if (reason == null) {
                pushable.add(user);
            } else {
                failures.put(user.getUserId(), reason);
            }
        }
        if (pushable.isEmpty()) {
            return failures;
        }

        connection.setAutoCommit(false);
        try (PreparedStatement statement = connection.prepareStatement(plan.sql())) {
            applyTimeout(statement, cfg);
            for (OutboundUser user : pushable) {
                bind(statement, plan, user);
                statement.addBatch();
            }
            try {
                statement.executeBatch();
                connection.commit();
                return failures;
            } catch (SQLException batchError) {
                rollback(connection);
                log.warn("数据库反向推送整批失败，改为逐行重放定位坏数据 sourceId={} table={}: {}",
                        cfg.getSourceId(), plan.table(), safeMessage(batchError));
            }
        }

        try (PreparedStatement statement = connection.prepareStatement(plan.sql())) {
            applyTimeout(statement, cfg);
            for (OutboundUser user : pushable) {
                String reason = pushRow(connection, statement, plan, user);
                if (reason != null) {
                    failures.put(user.getUserId(), reason);
                }
            }
        }
        connection.commit();
        return failures;
    }

    /** 逐行重放：一行一个 savepoint，失败只回滚这一行，其余照常提交。 */
    private String pushRow(Connection connection, PreparedStatement statement, DatabasePushPlan plan,
                           OutboundUser user) {
        Savepoint savepoint = null;
        try {
            savepoint = connection.setSavepoint();
            bind(statement, plan, user);
            statement.executeUpdate();
            return null;
        } catch (SQLException e) {
            if (savepoint != null) {
                try {
                    connection.rollback(savepoint);
                } catch (SQLException rollbackError) {
                    // 连不上 savepoint 说明连接本身已经不可用，后续的提交/关连接会把真因抛出来
                    log.debug("回滚到 savepoint 失败 table={}: {}", plan.table(), safeMessage(rollbackError));
                }
            }
            return safeMessage(e);
        }
    }

    private void bind(PreparedStatement statement, DatabasePushPlan plan, OutboundUser user)
            throws SQLException {
        bind(statement, plan.values(user));
    }

    private void bind(PreparedStatement statement, List<Object> values) throws SQLException {
        for (int i = 0; i < values.size(); i++) {
            // setObject(i, null) 在 MySQL 与 PostgreSQL 驱动上都按「未指定类型的 NULL」下发，
            // 比 setNull(i, Types.VARCHAR) 稳：后者在 PostgreSQL 上会因为类型 OID 与列不匹配而报错
            statement.setObject(i + 1, values.get(i));
        }
    }

    /**
     * 主键取不到值的用户不能写。
     *
     * <p>这是数据安全闸门而非参数校验：主键为空时 MySQL 的 {@code ON DUPLICATE KEY UPDATE}
     * 不触发，若目标表主键是自增列，每轮同步都插出一条新行，目标表持续膨胀且不报错。</p>
     */
    private String missingPrimaryKey(DatabasePushPlan plan, OutboundUser user) {
        Object value = plan.primaryKeyValue(user);
        if (value != null && !String.valueOf(value).isBlank()) {
            return null;
        }
        return "无法定位目标行：主键列 " + plan.primaryKeyColumn() + " 取到的值为空（IAM 字段 "
                + plan.fields().get(0) + "）；请确认该用户在本身份源有外部标识，或把主键列映射到 username";
    }

    /**
     * 作业开头用列元数据预检表与列是否存在。
     *
     * <p>目的是消息质量：{@code 目标表 users 中不存在这些列: mail} 比驱动的
     * {@code Unknown column 'mail' in 'field list'} 更易定位，且在写下任何一行之前。</p>
     *
     * <p>元数据读不到（驱动不支持、账号没有 information_schema 权限）时<b>降级放行</b>并 warn：
     * 真正的错误会在第一条 UPSERT 上由驱动报出，不因元数据不可用而判整次推送失败。</p>
     */
    private void verifyPushTarget(Connection connection, DatabasePushPlan plan) throws SQLException {
        Set<String> present = columnsOf(connection, plan.table());
        if (present.isEmpty()) {
            log.warn("读不到目标表 {} 的列元数据，跳过列存在性预检（第一条写入若失败会由驱动报出原因）",
                    plan.table());
            return;
        }
        List<String> missing = plan.columns().stream()
                .filter(column -> !containsIgnoreCase(present, column))
                .toList();
        if (!missing.isEmpty()) {
            throw ConnectorException.connectFailed("目标表 " + plan.table() + " 中不存在这些列: "
                    + String.join(", ", missing) + "；请核对反向推送的列映射", null);
        }
    }

    /**
     * 表名的大小写语义在两种方言之间不一致：MySQL（Linux）区分大小写，
     * PostgreSQL 把未加引号的标识符一律折叠成小写。因此依次试原样、小写、大写。
     */
    private Set<String> columnsOf(Connection connection, String table) throws SQLException {
        DatabaseMetaData meta = connection.getMetaData();
        Set<String> exact = readColumns(meta, table);
        if (!exact.isEmpty()) {
            return exact;
        }
        Set<String> lower = readColumns(meta, table.toLowerCase(Locale.ROOT));
        return lower.isEmpty() ? readColumns(meta, table.toUpperCase(Locale.ROOT)) : lower;
    }

    private Set<String> readColumns(DatabaseMetaData meta, String table) throws SQLException {
        Set<String> columns = new LinkedHashSet<>();
        try (ResultSet rs = meta.getColumns(null, null, table, "%")) {
            while (rs.next()) {
                // getColumns 的第三个参数是模式串，下划线在里头是单字符通配符，
                // 因此再按 TABLE_NAME 精确比一次，避免把 user_info 的列当成 userXinfo 的
                if (!table.equalsIgnoreCase(trimToNull(rs.getString("TABLE_NAME")))) {
                    continue;
                }
                String name = trimToNull(rs.getString("COLUMN_NAME"));
                if (name != null) {
                    columns.add(name);
                }
            }
        }
        return columns;
    }

    private boolean containsIgnoreCase(Set<String> values, String target) {
        return values.stream().anyMatch(value -> value.equalsIgnoreCase(target));
    }

    private void rollback(Connection connection) throws SQLException {
        connection.rollback();
    }

    // ============================== 拉取 ==============================

    @Override
    public PullResult pullFull(SourceConfig cfg, PullCursor cursor) {
        return pull(cfg, cursor, null);
    }

    @Override
    public PullResult pullIncremental(SourceConfig cfg, Instant since, PullCursor cursor) {
        return pull(cfg, cursor, since);
    }

    /**
     * 用户查询逐页交出，翻页由 {@code SyncEngine} 依据 {@code hasMore} + cursor 驱动。
     *
     * <p><b>第一轮</b>读五类辅助查询（组织、用户组织关系、权限点、角色、角色权限关系）
     * 加上第一页用户；<b>后续轮次</b>只读下一页用户。辅助查询不能拆到后面的页里去：
     * 引擎的 {@code applyRolePermissions} 会把「本轮落地过、却在这一页里没有关系的角色」
     * 清空成零权限，关系行分页会让每一页都去清掉别页的角色绑定。</p>
     *
     * <p><b>配了用户组织关系查询时用户不分页</b>，一次交完。引擎的
     * {@code mergeUserOrgRelations} 只把关系并到<i>同一个 PullResult 里</i>的用户上，
     * 分页会让第二页起的用户拿不到关系表给出的部门，退回用户行上那个粗粒度的部门列。</p>
     *
     * <p>分页靠留着 {@link ResultSet} 往下读，不改写管理员给的 SQL：读侧语句是任意 SELECT，
     * 套 LIMIT/OFFSET 既要按数据库方言分别拼，又要求源侧有稳定排序，两者都不成立。
     * 每页交出多少行是确定的；驱动是否真的流式取数仍取决于 {@code fetchSize} 与 autoCommit。</p>
     */
    private PullResult pull(SourceConfig cfg, PullCursor cursor, Instant since) {
        PullCursor state = cursor == null ? PullCursor.first(cfg.intVal("pageSize", DEFAULT_FETCH_SIZE)) : cursor;
        if (state.getPageSize() <= 0) {
            state.setPageSize(cfg.intVal("pageSize", DEFAULT_FETCH_SIZE));
        }
        int maxRecords = Math.min(Math.max(cfg.intVal("maxRecords", DEFAULT_MAX_RECORDS), 1), DEFAULT_MAX_RECORDS);
        Map<String, ObjectSyncConfig> blocks = objectBlocks(cfg);
        String userQuery = resolveQuery(cfg, blocks, SyncConstants.OBJECT_USER, "userQuery", "userSql", true);
        String orgQuery = resolveQuery(cfg, blocks, SyncConstants.OBJECT_ORG, "orgQuery", "orgSql", false);
        String userOrgQuery = resolveQuery(cfg, blocks, SyncConstants.OBJECT_USER_ORG,
                "userOrgQuery", "userOrgSql", false);
        String permissionQuery = resolveQuery(cfg, blocks, SyncConstants.OBJECT_PERMISSION,
                "permissionQuery", "permissionSql", false);
        String roleQuery = resolveQuery(cfg, blocks, SyncConstants.OBJECT_ROLE, "roleQuery", "roleSql", false);
        String rolePermissionQuery = resolveQuery(cfg, blocks, SyncConstants.OBJECT_ROLE_PERMISSION,
                "rolePermissionQuery", "rolePermissionSql", false);
        Map<String, List<String>> userColumns =
                resolveColumns(cfg, blocks, SyncConstants.OBJECT_USER, "columnMapping", DEFAULT_USER_COLUMNS);
        Map<String, List<String>> orgColumns =
                resolveColumns(cfg, blocks, SyncConstants.OBJECT_ORG, "orgColumnMapping", DEFAULT_ORG_COLUMNS);
        Map<String, List<String>> userOrgColumns = resolveColumns(cfg, blocks, SyncConstants.OBJECT_USER_ORG,
                "userOrgColumnMapping", DEFAULT_USER_ORG_COLUMNS);
        Map<String, List<String>> roleColumns =
                resolveColumns(cfg, blocks, SyncConstants.OBJECT_ROLE, "roleColumnMapping", DEFAULT_ROLE_COLUMNS);
        Map<String, List<String>> permissionColumns = resolveColumns(cfg, blocks, SyncConstants.OBJECT_PERMISSION,
                "permissionColumnMapping", DEFAULT_PERMISSION_COLUMNS);
        Map<String, List<String>> rolePermissionColumns = resolveColumns(cfg, blocks,
                SyncConstants.OBJECT_ROLE_PERMISSION, "rolePermissionColumnMapping",
                DEFAULT_ROLE_PERMISSION_COLUMNS);

        boolean firstRound = !Boolean.TRUE.equals(state.getState().get(STATE_USERS_STARTED));
        if (firstRound) {
            // 新一轮同步必须从第一行开始：上一个任务被取消时留下的会话还停在半路
            discardSession(cfg);
        }
        List<SourceOrg> orgs = new ArrayList<>();
        List<SourceUserOrg> userOrgs = new ArrayList<>();
        List<SourceUser> users = new ArrayList<>();
        List<SourceRole> roles = new ArrayList<>();
        List<SourcePermission> permissions = new ArrayList<>();
        List<SourceRolePermission> rolePermissions = new ArrayList<>();
        Instant highest = null;
        boolean usersDone;
        DbSession session = sessions.get(sessionKey(cfg));

        // 六类查询共用一条连接：身份源数量有限、同步频次低，逐类开连接只会把外部库的握手成本乘六。
        try {
            if (session == null) {
                session = new DbSession(openConnection(cfg));
            }
            session.touchedAt = System.currentTimeMillis();
            if (firstRound) {
                if (orgQuery != null) {
                    orgs = readOrgs(session, cfg, orgQuery, orgColumns, maxRecords);
                }
                if (userOrgQuery != null) {
                    userOrgs = readUserOrgs(session, cfg, userOrgQuery, userOrgColumns, maxRecords);
                }
                if (permissionQuery != null) {
                    permissions = readPermissions(session, cfg, permissionQuery, permissionColumns, maxRecords);
                }
                if (roleQuery != null) {
                    roles = readRoles(session, cfg, roleQuery, roleColumns, maxRecords);
                }
                if (rolePermissionQuery != null) {
                    rolePermissions = readRolePermissions(session, cfg, rolePermissionQuery,
                            rolePermissionColumns, maxRecords);
                }
                state.getState().put(STATE_USERS_STARTED, Boolean.TRUE);
            }
            UserQueryPlan plan = planUserQuery(cfg, userQuery, since);
            int limit = userOrgQuery != null ? maxRecords : state.getPageSize();
            UserPage page = readUserPage(cfg, session, plan, userColumns, since, maxRecords, limit);
            users = page.users();
            highest = page.highest();
            usersDone = session.exhausted;
        } catch (SQLException e) {
            closeSession(session);
            sessions.remove(sessionKey(cfg));
            throw ConnectorException.connectFailed("数据库同步查询失败: " + safeMessage(e), e);
        } catch (RuntimeException e) {
            // planUserQuery 等会在会话建好、却还没登记进 sessions 之前抛 ConnectorException：
            // 不接住它，这条连接既不会被 closeSession 关掉、也不在清扫器的 map 里，永久泄漏。
            closeSession(session);
            sessions.remove(sessionKey(cfg));
            throw e;
        }

        if (usersDone) {
            closeSession(session);
            sessions.remove(sessionKey(cfg));
            state.getState().remove(STATE_USERS_STARTED);
        } else {
            sessions.put(sessionKey(cfg), session);
        }

        // 增量水位取到目前为止见过的最大修改时间；本页没有带时间戳的行、或本页的时间都比前几页早，
        // 都沿用已推进到的水位，避免水位倒退后重复拉取。
        Instant carried = toInstant(state.getWatermark());
        if (carried != null && (highest == null || carried.isAfter(highest))) {
            highest = carried;
        }
        String watermark = highest == null ? null : highest.toString();
        state.setWatermark(watermark);
        state.setHasMore(!usersDone);
        state.setCookie(null);
        return PullResult.builder()
                .users(users)
                .orgs(orgs)
                .userOrgs(userOrgs)
                .roles(roles)
                .permissions(permissions)
                .rolePermissions(rolePermissions)
                // 只有真正交出关系行的这一轮才置位：后续用户页带着 true 会让引擎把已落地的角色清空
                .rolePermissionsRead(firstRound && rolePermissionQuery != null)
                .cursor(state)
                .hasMore(!usersDone)
                .truncated(session.truncated)
                .readCount(users.size() + orgs.size() + userOrgs.size() + roles.size() + permissions.size()
                        + rolePermissions.size())
                .watermark(watermark)
                .build();
    }

    private record UserPage(List<SourceUser> users, Instant highest) {
    }

    /** 从存活的 {@link ResultSet} 上再读 {@code limit} 行；结果集读完或达到 maxRecords 就置 exhausted。 */
    private UserPage readUserPage(SourceConfig cfg, DbSession session, UserQueryPlan plan,
                                  Map<String, List<String>> columns, Instant since,
                                  int maxRecords, int limit) throws SQLException {
        if (session.rows == null) {
            PreparedStatement statement = session.connection.prepareStatement(plan.sql());
            session.statement = statement;
            applyTimeout(statement, cfg);
            applyFetchSize(statement, cfg);
            // 多取一行专供截断探测：读满 maxRecords 后还能 next() 出源侧下一行才算截断
            statement.setMaxRows(maxRecords + 1);
            if (plan.bindSince()) {
                statement.setTimestamp(1, Timestamp.from(since));
            }
            session.rows = statement.executeQuery();
            session.index = columnIndex(session.rows);
        }
        List<SourceUser> users = new ArrayList<>();
        Instant highest = null;
        while (users.size() < limit) {
            if (session.read >= maxRecords) {
                session.exhausted = true;
                break;
            }
            if (!session.rows.next()) {
                session.exhausted = true;
                break;
            }
            session.read++;
            SourceUser user = toSourceUser(readRow(session.rows, session.index), columns);
            users.add(user);
            if (user.getLastModified() != null && (highest == null || user.getLastModified().isAfter(highest))) {
                highest = user.getLastModified();
            }
        }
        // 读满上限后再探一行，区分「恰好读满、源已尽」与「源里还有更多、被截断」。
        // 截断轮 hasMore 仍为 false 让翻页收尾，但 SyncEngine 据此拒绝删除检测、不推进水位。
        if (session.read >= maxRecords && session.rows.next()) {
            session.truncated = true;
            log.warn("数据库身份源读取达到 maxRecords 上限 {}，源侧仍有未读记录，已截断 sourceId={}", maxRecords, cfg.getSourceId());
        }
        return new UserPage(users, highest);
    }

    /**
     * 一次用户读取的存活会话。
     *
     * <p>连接器是单例 bean，连接与结果集不能挂字段（两个身份源会互相覆盖）。按 sourceId 存一份，
     * 与 {@code syncLock}「同一身份源同时只有一个任务」一致。</p>
     *
     * <p>会话被空闲清扫回收或进程重启后，续翻那一轮<b>从第一行重读</b>：结果集随连接失效，
     * 而读侧 SQL 是任意 SELECT，没有可用于续翻的稳定排序键。重读会把前几页用户再交一遍，
     * 落地是幂等 upsert 所以结果不变，只有 readCount 偏大。</p>
     */
    private static final class DbSession {
        private final Connection connection;
        private PreparedStatement statement;
        private ResultSet rows;
        private Map<String, Integer> index;
        private int read;
        private boolean exhausted;
        private boolean truncated;
        private long touchedAt = System.currentTimeMillis();

        private DbSession(Connection connection) {
            this.connection = connection;
        }
    }

    private long sessionKey(SourceConfig cfg) {
        return cfg.getSourceId() == null ? -1L : cfg.getSourceId();
    }

    private void discardSession(SourceConfig cfg) {
        closeSession(sessions.remove(sessionKey(cfg)));
    }

    private void closeSession(DbSession session) {
        if (session == null) {
            return;
        }
        closeQuietly(session.rows);
        closeQuietly(session.statement);
        closeQuietly(session.connection);
    }

    private void closeQuietly(AutoCloseable closeable) {
        if (closeable == null) {
            return;
        }
        try {
            closeable.close();
        } catch (Exception e) {
            log.trace("关闭数据库同步资源失败: {}", e.getMessage());
        }
    }

    /**
     * 回收被取消或崩溃的任务留下的连接与结果集。
     *
     * <p>任务取消时引擎只是停止翻页，不会通知连接器「这一轮结束了」。没有这个清扫，
     * 那条外部库连接会一直挂到进程退出。</p>
     */
    @Scheduled(fixedDelayString = "${nexusiam.identity-source.database.session-sweep-ms:60000}")
    public void sweepIdleSessions() {
        long deadline = System.currentTimeMillis() - SESSION_IDLE_MS;
        sessions.entrySet().removeIf(entry -> {
            if (entry.getValue().touchedAt >= deadline) {
                return false;
            }
            closeSession(entry.getValue());
            return true;
        });
        if (sessions.size() >= MAX_LIVE_SESSIONS) {
            sessions.entrySet().stream()
                    .min(Comparator.comparingLong(entry -> entry.getValue().touchedAt))
                    .ifPresent(oldest -> {
                        closeSession(oldest.getValue());
                        sessions.remove(oldest.getKey());
                    });
        }
    }

    /** 增量查询的三种落法：语句自带恰好一个 {@code ?} / 配 incrementalColumn 包派生表 / 退化为全量。 */
    private UserQueryPlan planUserQuery(SourceConfig cfg, String userQuery, Instant since) {
        if (since == null) {
            return new UserQueryPlan(userQuery, false);
        }
        int placeholders = countPlaceholders(userQuery);
        if (placeholders == 1) {
            return new UserQueryPlan(userQuery, true);
        }
        if (placeholders > 1) {
            throw ConnectorException.connectFailed("数据库身份源的 userQuery 含 " + placeholders
                    + " 个 ? 占位符，增量模式下只允许恰好一个（用于绑定水位时间）", null);
        }
        String column = trimToNull(cfg.str("incrementalColumn"));
        if (column == null) {
            log.info("数据库身份源 {} 未配置 incrementalColumn，增量同步退化为全量拉取", cfg.getSourceId());
            return new UserQueryPlan(userQuery, false);
        }
        if (!SAFE_IDENTIFIER.matcher(column).matches()) {
            throw ConnectorException.connectFailed(
                    "incrementalColumn 只能是列名或 表名.列名 形式（当前值：" + column + "）", null);
        }
        return new UserQueryPlan(
                "SELECT * FROM (" + userQuery + ") nxi_sync_src WHERE " + column + " > ?", true);
    }

    private record UserQueryPlan(String sql, boolean bindSince) {
    }

    private List<SourceOrg> readOrgs(DbSession session, SourceConfig cfg, String orgQuery,
                                     Map<String, List<String>> columns, int maxRecords) throws SQLException {
        return readRows(session, cfg, orgQuery, columns, maxRecords, this::toSourceOrg);
    }

    private List<SourceUserOrg> readUserOrgs(DbSession session, SourceConfig cfg, String query,
                                             Map<String, List<String>> columns, int maxRecords) throws SQLException {
        return readRows(session, cfg, query, columns, maxRecords, this::toSourceUserOrg);
    }

    private List<SourceRole> readRoles(DbSession session, SourceConfig cfg, String query,
                                       Map<String, List<String>> columns, int maxRecords) throws SQLException {
        return readRows(session, cfg, query, columns, maxRecords, this::toSourceRole);
    }

    private List<SourcePermission> readPermissions(DbSession session, SourceConfig cfg, String query,
                                                   Map<String, List<String>> columns, int maxRecords) throws SQLException {
        return readRows(session, cfg, query, columns, maxRecords, this::toSourcePermission);
    }

    private List<SourceRolePermission> readRolePermissions(DbSession session, SourceConfig cfg, String query,
                                                           Map<String, List<String>> columns, int maxRecords)
            throws SQLException {
        return readRows(session, cfg, query, columns, maxRecords, this::toSourceRolePermission);
    }

    /**
     * 组织、用户组织关系、角色、权限点与角色权限关系五类查询共用的读取骨架：一律 {@link Statement} 原样执行
     * （这些语句不接受任何绑定参数，增量水位只作用于 userQuery），超时/抓取批量/行数上限三处
     * 保护与用户读取路径完全一致。
     *
     * <p>{@code mapper} 返回 {@code null} 表示该行缺少落地所必需的标识，跳过且不占行数配额。</p>
     *
     * @param ordinal 行序号（从 0 起，含被跳过的行），供组织排序号这类需要稳定顺序的字段使用
     */
    private <T> List<T> readRows(DbSession session, SourceConfig cfg, String query,
                                 Map<String, List<String>> columns, int maxRecords,
                                 RowMapper<T> mapper) throws SQLException {
        List<T> results = new ArrayList<>();
        try (Statement statement = session.connection.createStatement()) {
            applyTimeout(statement, cfg);
            applyFetchSize(statement, cfg);
            // 多取一行专供截断探测，口径与用户读取路径一致
            statement.setMaxRows(maxRecords + 1);
            try (ResultSet rs = statement.executeQuery(query)) {
                Map<String, Integer> index = columnIndex(rs);
                int ordinal = 0;
                while (results.size() < maxRecords) {
                    if (!rs.next()) {
                        break;
                    }
                    T mapped = mapper.map(readRow(rs, index), columns, ordinal++);
                    if (mapped != null) {
                        results.add(mapped);
                    }
                }
                // 配额读满后再探一行：源里还有未读记录即为截断（跳过行不占配额，故以结果数为准）
                if (results.size() >= maxRecords && rs.next()) {
                    session.truncated = true;
                    log.warn("数据库身份源辅助查询达到 maxRecords 上限 {}，源侧仍有未读记录，已截断 sourceId={}",
                            maxRecords, cfg.getSourceId());
                }
            }
        }
        return results;
    }

    @FunctionalInterface
    private interface RowMapper<T> {
        /** @return {@code null} 表示该行无法落库，调用方跳过 */
        T map(Map<String, Object> row, Map<String, List<String>> columns, int ordinal);
    }

    // ============================== 行归一化 ==============================

    private SourceUser toSourceUser(Map<String, Object> row, Map<String, List<String>> columns) {
        String username = pickText(row, columns.get("username"));
        String displayName = pickText(row, columns.get("displayName"));
        String externalId = pickText(row, columns.get("externalId"));
        if (isBlank(externalId)) {
            // 没有稳定外部 ID 时用用户名兜底；二者都没有则整行无法落库，由 SyncEngine 记 SKIP
            externalId = isBlank(username) ? null : username;
        }
        List<String> orgExternalIds = new ArrayList<>();
        for (String part : splitMulti(pickText(row, columns.get("orgExternalIds")))) {
            orgExternalIds.add(part);
        }
        return SourceUser.builder()
                .externalId(externalId)
                .uuid(pickText(row, columns.get("uuid")))
                .username(username)
                .displayName(displayName)
                .realName(pickText(row, columns.get("realName")))
                .nickname(pickText(row, columns.get("nickname")))
                .email(pickText(row, columns.get("email")))
                .mobile(pickText(row, columns.get("mobile")))
                .employeeNo(pickText(row, columns.get("employeeNo")))
                .jobTitle(pickText(row, columns.get("jobTitle")))
                .avatar(pickText(row, columns.get("avatar")))
                .hireDate(pickDateText(row, columns.get("hireDate")))
                .status(normalizeStatus(pick(row, columns.get("status"))))
                .orgExternalIds(orgExternalIds)
                .rawAttributes(row)
                .lastModified(pickInstant(row, columns.get("lastModified")))
                .build();
    }

    private SourceOrg toSourceOrg(Map<String, Object> row, Map<String, List<String>> columns, int sortNo) {
        String externalId = externalIdOrCode(row, columns);
        if (isBlank(externalId)) {
            return null;
        }
        String code = pickText(row, columns.get("code"));
        // 上级既可能存组织 ID 也可能存组织编码，两列都认：出站词表里 parentCode 与 parentExternalId
        // 并列摆着，入站只读其中一个的话，管理员按下拉选了 parentCode 就会让整棵树都挂到根上
        String parent = firstNonBlank(pickText(row, columns.get("parentExternalId")),
                pickText(row, columns.get("parentCode")));
        String name = pickText(row, columns.get("name"));
        String type = pickText(row, columns.get("type"));
        Integer configuredSort = asInteger(pick(row, columns.get("sortNo")));
        return SourceOrg.builder()
                .externalId(externalId)
                // 自引用（根节点常写成 parent_id = id 或 0）按无父处理，否则拓扑排序会判定成环
                .parentExternalId(isBlank(parent) || parent.equals(externalId) || "0".equals(parent) ? null : parent)
                .code(isBlank(code) ? externalId : code)
                .name(isBlank(name) ? (isBlank(code) ? externalId : code) : name)
                .type(isBlank(type) ? "DEPARTMENT" : type.toUpperCase(Locale.ROOT))
                .sortNo(configuredSort == null ? sortNo : configuredSort)
                .phone(pickText(row, columns.get("phone")))
                .email(pickText(row, columns.get("email")))
                .rawAttributes(row)
                .build();
    }

    /** 两个候选列里第一个非空的取值；都空则返回 null。 */
    private String firstNonBlank(String first, String second) {
        return isBlank(first) ? (isBlank(second) ? null : second) : first;
    }

    /**
     * 用户组织关系行归一。两端任一侧解析不出标识就整行跳过并 WARN。
     *
     * <p>用户侧先认 {@code userExternalId}，为空时退到 {@code username}；组织侧同理退到 {@code orgCode}。
     * 「两种键都收」的口径由 {@link SourceUserOrg#userKey()} 定义，这里只调用它：关系表那两个外键列
     * 可能存自增主键也可能存编码，而 {@code SyncEngine} 匹配本轮用户与组织用的是同一对候选。</p>
     *
     * <p>{@code primaryFlag} 空值与读不懂的值一律按<b>非主组织</b>处理，与 {@link #normalizeStatus}
     * 的「读不懂当 ACTIVE」刻意相反：误判成主组织会直接改写用户的主部门归属，
     * 漏判只是让主部门由落地侧的既有规则决定。</p>
     */
    private SourceUserOrg toSourceUserOrg(Map<String, Object> row, Map<String, List<String>> columns, int ordinal) {
        SourceUserOrg relation = SourceUserOrg.builder()
                .userExternalId(pickText(row, columns.get("userExternalId")))
                .username(pickText(row, columns.get("username")))
                .orgExternalId(pickText(row, columns.get("orgExternalId")))
                .orgCode(pickText(row, columns.get("orgCode")))
                .primary(normalizeFlag(pick(row, columns.get("primaryFlag"))))
                .jobTitle(pickText(row, columns.get("jobTitle")))
                .sortNo(asInteger(pick(row, columns.get("sortNo"))))
                .rawAttributes(row)
                .build();
        if (relation.userKey() == null || relation.orgKey() == null) {
            log.warn("数据库身份源的用户组织关系行缺少两端标识（user={}, org={}），已跳过",
                    relation.userKey(), relation.orgKey());
            return null;
        }
        return relation;
    }

    /**
     * 角色行归一。<b>只有 code 是必须的</b>，externalId 缺省时由 {@link #externalIdOrCode} 退回用 code 的值。
     *
     * <p>code 不允许用自增主键兜底：角色编码会写进 subject_role、审批流的 roleCodes 匹配条件
     * 与 OIDC 令牌的 roles 声明，主键兜底出的编码对下游无意义但形式上合法。
     * externalId 只是本源对该行的叫法，仅用于把关系表两端对应到本轮落库的角色，没有下游读它。</p>
     *
     * <p>组织侧是同一个兜底的反方向（没有 code 就拿 externalId 当 code），因为组织的 code
     * 只在 IAM 内部用于展示与人工匹配。</p>
     */
    private SourceRole toSourceRole(Map<String, Object> row, Map<String, List<String>> columns, int ordinal) {
        String code = pickText(row, columns.get("code"));
        String externalId = externalIdOrCode(row, columns);
        if (isBlank(code) || isBlank(externalId)) {
            log.warn("数据库身份源的角色行缺少 code 或 externalId（code={}, externalId={}），已跳过",
                    code, externalId);
            return null;
        }
        String name = pickText(row, columns.get("name"));
        return SourceRole.builder()
                .externalId(externalId.trim())
                .code(code.trim())
                .name(isBlank(name) ? code.trim() : name)
                .description(pickText(row, columns.get("description")))
                .type(normalizeRoleType(pickText(row, columns.get("type")), code))
                .riskLevel(normalizeRiskLevel(pickText(row, columns.get("riskLevel")), code))
                .status(normalizeCatalogStatus(pick(row, columns.get("status"))))
                .rawAttributes(row)
                .build();
    }

    /**
     * 权限点行归一。code 是权限点在系统里的全部身份 —— 它直接进 access token 的 permissions 声明，
     * 应用侧按它做鉴权判断，所以缺 code 整行跳过；externalId 可以缺，理由同 {@link #toSourceRole}。
     */
    private SourcePermission toSourcePermission(Map<String, Object> row, Map<String, List<String>> columns,
                                                int ordinal) {
        String code = pickText(row, columns.get("code"));
        String externalId = externalIdOrCode(row, columns);
        if (isBlank(code) || isBlank(externalId)) {
            log.warn("数据库身份源的权限点行缺少 code 或 externalId（code={}, externalId={}），已跳过",
                    code, externalId);
            return null;
        }
        String name = pickText(row, columns.get("name"));
        return SourcePermission.builder()
                .externalId(externalId.trim())
                .code(code.trim())
                .name(isBlank(name) ? code.trim() : name)
                .description(pickText(row, columns.get("description")))
                .resourceType(pickText(row, columns.get("resourceType")))
                .resourcePattern(pickText(row, columns.get("resourcePattern")))
                .action(pickText(row, columns.get("action")))
                .category(pickText(row, columns.get("category")))
                .riskLevel(normalizeRiskLevel(pickText(row, columns.get("riskLevel")), code))
                .status(normalizeCatalogStatus(pick(row, columns.get("status"))))
                .rawAttributes(row)
                .build();
    }

    /**
     * 角色权限关系行归一。两端都是<b>外部标识</b>，任一端为空则整行无法解释，跳过并 WARN。
     *
     * <p>{@code effect} 留空按 ALLOW 处理：绝大多数上游关联表（{@code sys_role_permission} 之类）
     * 没有效果列，一行存在即代表授权。</p>
     */
    private SourceRolePermission toSourceRolePermission(Map<String, Object> row, Map<String, List<String>> columns,
                                                        int ordinal) {
        String roleExternalId = pickText(row, columns.get("roleExternalId"));
        String permissionExternalId = pickText(row, columns.get("permissionExternalId"));
        if (isBlank(roleExternalId) || isBlank(permissionExternalId)) {
            log.warn("数据库身份源的角色权限关系行缺少两端标识（role={}, permission={}），已跳过",
                    roleExternalId, permissionExternalId);
            return null;
        }
        return SourceRolePermission.builder()
                .roleExternalId(roleExternalId.trim())
                .permissionExternalId(permissionExternalId.trim())
                .effect(normalizeEffect(pickText(row, columns.get("effect"))))
                .rawAttributes(row)
                .build();
    }

    /** AD 位标志、布尔、数值与中英文状态词统一归一到 ACTIVE / SUSPENDED。 */
    private String normalizeStatus(Object value) {
        if (value instanceof Boolean flag) {
            return flag ? "ACTIVE" : "SUSPENDED";
        }
        String text = asText(value);
        if (isBlank(text)) {
            return "ACTIVE";
        }
        String normalized = text.trim();
        Integer flags = asInteger(normalized);
        if (flags != null) {
            // 数值既可能是 userAccountControl 位标志，也可能是 0/1 启用位，两种语义在停用判定上一致
            return (flags & UAC_ACCOUNTDISABLE) != 0 || flags == 0 ? "SUSPENDED" : "ACTIVE";
        }
        String lower = normalized.toLowerCase(Locale.ROOT);
        if (SUSPENDED_WORDS.contains(lower) || SUSPENDED_WORDS.contains(normalized)) {
            return "SUSPENDED";
        }
        if (ACTIVE_WORDS.contains(lower) || ACTIVE_WORDS.contains(normalized)) {
            return "ACTIVE";
        }
        log.debug("数据库身份源无法识别的状态值 {}，按 ACTIVE 处理", normalized);
        return "ACTIVE";
    }

    /**
     * 布尔标志位归一，供关系表的「是否主组织」这类列使用。
     *
     * <p>真值词表复用 {@link #ACTIVE_WORDS}（{@code 1/0}、{@code Y/N}、{@code true/false}、{@code 启用/停用}）：
     * 同一个库里标志位与状态列写法通常一致，两套词表会在某个值上分叉。
     * 额外只补 {@code 是/否}，它们在 {@code ACTIVE_WORDS} 里没有对应词，
     * 而中文 HR 库的 {@code is_primary} 列这么存。</p>
     *
     * <p>空值与读不懂的值一律 false，与 {@link #normalizeStatus} 的「读不懂当 ACTIVE」相反，
     * 理由见 {@link #toSourceUserOrg}。</p>
     */
    private boolean normalizeFlag(Object value) {
        if (value instanceof Boolean flag) {
            return flag;
        }
        String text = asText(value);
        if (isBlank(text)) {
            return false;
        }
        String normalized = text.trim();
        Integer numeric = asInteger(normalized);
        if (numeric != null) {
            return numeric != 0;
        }
        if ("是".equals(normalized)) {
            return true;
        }
        if ("否".equals(normalized)) {
            return false;
        }
        String lower = normalized.toLowerCase(Locale.ROOT);
        return ACTIVE_WORDS.contains(lower) || ACTIVE_WORDS.contains(normalized);
    }

    /**
     * 角色与权限点的状态归一到 ACTIVE / DISABLED —— 与用户的 ACTIVE/SUSPENDED 是两套词表，
     * 因为 {@code nxi_role.status} 与 {@code nxi_permission.status} 只认 DISABLED。
     *
     * <p>与 {@link #normalizeStatus} 有两处刻意相反的选择：</p>
     * <ul>
     *   <li>空值返回 {@code null} 而不是 ACTIVE：源库没有状态列时不该由连接器替它决定，
     *       落地侧按自己的默认值处理；</li>
     *   <li>识别不出的非空值归到 DISABLED 并打 WARN，而用户侧是归到 ACTIVE 只打 debug。
     *       授权目录里「读不懂的状态当启用」是失败即开放：一条读不懂的角色被同步成可用，
     *       紧接着就能被绑给用户、进令牌。反向失败是可见的：被停用的角色在控制台里显示 DISABLED，
     *       运维可据此修正列映射；多授出去的权限不会报错。</li>
     * </ul>
     */
    private String normalizeCatalogStatus(Object value) {
        if (value instanceof Boolean flag) {
            return flag ? "ACTIVE" : "DISABLED";
        }
        String text = asText(value);
        if (isBlank(text)) {
            return null;
        }
        String normalized = text.trim();
        Integer numeric = asInteger(normalized);
        if (numeric != null) {
            // 授权目录的状态列是 0/1 启用位，不像用户侧还要兼容 AD 的 userAccountControl 位标志
            return numeric == 0 ? "DISABLED" : "ACTIVE";
        }
        String lower = normalized.toLowerCase(Locale.ROOT);
        if (ACTIVE_WORDS.contains(lower) || ACTIVE_WORDS.contains(normalized)) {
            return "ACTIVE";
        }
        if (SUSPENDED_WORDS.contains(lower) || SUSPENDED_WORDS.contains(normalized)) {
            return "DISABLED";
        }
        log.warn("数据库身份源的角色/权限状态值无法识别（{}），按 DISABLED 落地，请检查状态列映射", normalized);
        return "DISABLED";
    }

    /**
     * 角色类型只接受 IAM 自己的三个词。上游 {@code role_type} 通常是业务自定的数字编码，
     * 语义与 SYSTEM/CUSTOM/APP 无关，因此识别不出一律返回 null，由落地侧取默认值 CUSTOM。
     * 只打 debug 不打 WARN：数字型 role_type 很普遍，逐行 WARN 会刷满同步日志，
     * 而落地的 CUSTOM 是正确且可编辑的值。
     */
    private String normalizeRoleType(String text, String code) {
        if (isBlank(text)) {
            return null;
        }
        String normalized = text.trim().toUpperCase(Locale.ROOT);
        if (ROLE_TYPES.contains(normalized)) {
            return normalized;
        }
        log.debug("数据库身份源角色 {} 的类型值 {} 不在 SYSTEM/CUSTOM/APP 内，按 CUSTOM 落地", code, normalized);
        return null;
    }

    /**
     * 风险等级归一到 LOW/MEDIUM/HIGH/CRITICAL。
     *
     * <p>必须归一：{@code RoleService.upsertFromSource} 直接构造保存请求，
     * {@code RoleSaveRequest.riskLevel} 上的 {@code @Pattern} 不会执行，{@code "3"} 会原样落进
     * {@code nxi_role.risk_level}，导致控制台的风险筛选查不到该行，
     * 临时权限申请的风险匹配也认不出它，而后者决定走哪条审批流。</p>
     *
     * <p>识别不出时返回 null（落地默认 LOW）并 WARN，带上角色/权限编码便于定位。
     * 不整行失败：一个属性列不足以拦下整轮授权同步。</p>
     */
    private String normalizeRiskLevel(String text, String code) {
        if (isBlank(text)) {
            return null;
        }
        String normalized = text.trim();
        String upper = normalized.toUpperCase(Locale.ROOT);
        if (RISK_LEVELS.contains(upper)) {
            return upper;
        }
        String mapped = RISK_LEVEL_ALIASES.get(normalized);
        if (mapped == null) {
            mapped = RISK_LEVEL_ALIASES.get(upper);
        }
        if (mapped != null) {
            return mapped;
        }
        Integer numeric = asInteger(normalized);
        if (numeric != null) {
            return switch (numeric) {
                case 1 -> "LOW";
                case 2 -> "MEDIUM";
                case 3 -> "HIGH";
                default -> numeric >= 4 ? "CRITICAL" : null;
            };
        }
        log.warn("数据库身份源 {} 的风险等级值无法识别（{}），按默认 LOW 落地，请检查风险列映射", code, normalized);
        return null;
    }

    /** 关系表绝大多数没有 effect 列：一行存在即授权。有值时按拒绝词表判定，其余一律 ALLOW。 */
    private String normalizeEffect(String text) {
        if (isBlank(text)) {
            return SyncConstants.EFFECT_ALLOW;
        }
        String normalized = text.trim();
        String lower = normalized.toLowerCase(Locale.ROOT);
        return DENY_WORDS.contains(lower) || DENY_WORDS.contains(normalized)
                ? SyncConstants.EFFECT_DENY
                : SyncConstants.EFFECT_ALLOW;
    }

    // ============================== 结果集读取 ==============================

    /** 列名 → 列序号（同名列保留第一个），后续取值一律大小写/下划线不敏感。 */
    private Map<String, Integer> columnIndex(ResultSet rs) throws SQLException {
        ResultSetMetaData meta = rs.getMetaData();
        Map<String, Integer> index = new LinkedHashMap<>();
        for (int i = 1; i <= meta.getColumnCount(); i++) {
            String label = meta.getColumnLabel(i);
            if (isBlank(label)) {
                label = meta.getColumnName(i);
            }
            if (!isBlank(label)) {
                index.putIfAbsent(label.trim(), i);
            }
        }
        return index;
    }

    private Map<String, Object> readRow(ResultSet rs, Map<String, Integer> index) throws SQLException {
        Map<String, Object> row = new LinkedHashMap<>(index.size());
        for (Map.Entry<String, Integer> entry : index.entrySet()) {
            row.put(entry.getKey(), materialize(rs.getObject(entry.getValue())));
        }
        return row;
    }

    private Object materialize(Object value) throws SQLException {
        if (value instanceof java.sql.Clob clob) {
            long length = clob.length();
            return length == 0 ? null : clob.getSubString(1, (int) Math.min(length, 65536));
        }
        if (value instanceof java.sql.Blob) {
            // 二进制列（头像、objectGUID 等）不做字符串化，需要时由 field_mapping 显式处理
            return null;
        }
        if (value instanceof java.sql.Array array) {
            return array.getArray();
        }
        if (value instanceof Timestamp ts) {
            return ts.toLocalDateTime();
        }
        if (value instanceof java.sql.Date date) {
            return date.toLocalDate();
        }
        if (value instanceof java.sql.Time time) {
            return time.toLocalTime();
        }
        return value;
    }

    /**
     * 解析「IAM 字段 → 候选源列名列表」。config 里显式给的列名排在最前（优先生效），
     * 其余按内置候选顺序回退；取值时对每个候选依次尝试，命中即停。
     */
    private Map<String, List<String>> columnMapping(SourceConfig cfg, String key,
                                                    Map<String, List<String>> defaults) {
        Map<String, Object> explicit = cfg.map(key);
        Map<String, List<String>> resolved = new LinkedHashMap<>();
        defaults.forEach((field, candidates) -> {
            List<String> ordered = new ArrayList<>();
            Object configured = lookupIgnoreCase(explicit, field);
            String configuredColumn = asText(configured);
            if (!isBlank(configuredColumn)) {
                ordered.add(configuredColumn.trim());
            }
            for (String candidate : candidates) {
                if (!ordered.contains(candidate)) {
                    ordered.add(candidate);
                }
            }
            resolved.put(field, ordered);
        });
        return resolved;
    }

    /** 依次尝试候选列名，返回第一个非空值。 */
    private Object pick(Map<String, Object> row, List<String> candidates) {
        if (row == null || candidates == null) {
            return null;
        }
        for (String candidate : candidates) {
            Object value = pickByName(row, candidate);
            if (value != null && !isBlank(asText(value))) {
                return value;
            }
        }
        return null;
    }

    private String pickText(Map<String, Object> row, List<String> candidates) {
        return asText(pick(row, candidates));
    }

    /**
     * 组织 / 角色 / 权限点三类共用的外部标识取值：<b>映射里没有 externalId 这一项时</b>退回用编码。
     *
     * <p>客户方的组织表、角色表常常只有一列自然键（{@code dept_no} / {@code role_key}）。统一配置下
     * 这张表既是出站目标又是入站来源，要求独立的 externalId 列相当于要求管理员往客户库里加列，
     * 「把 IAM 自己建的角色推出去再读回来」这一常见形态就无法配置。而三个
     * {@code upsertFromSource} 本来就都带 (idSourceId, code) 这一级兜底匹配，
     * 外部标识在这里只是「本源给这一行的叫法」，用编码当它是如实的。</p>
     *
     * <p>兜底是<b>配置级</b>的，不是行级的：{@code columns} 里有 externalId 这一项却某行取不到值时，
     * 原样返回空值让调用方跳过该行。行级兜底会让同一张表混着两套身份口径：
     * 同一个角色在有标识的轮次按标识匹配、在空值的轮次按编码匹配，匹配不上就再建一个，
     * 授权目录里多出重复角色，且多出来的授权没有任何报错。</p>
     *
     * <p>历史键那条路径（{@link #columnMapping}）永远把内置候选的全部字段都放进 {@code columns}，
     * 因此这个兜底只对统一配置 {@code config.objects} 生效，存量配置行为不变。</p>
     */
    private String externalIdOrCode(Map<String, Object> row, Map<String, List<String>> columns) {
        String externalId = pickText(row, columns.get("externalId"));
        if (!isBlank(externalId) || columns.containsKey("externalId")) {
            return externalId;
        }
        return pickText(row, columns.get("code"));
    }

    private String pickDateText(Map<String, Object> row, List<String> candidates) {
        return asDateText(pick(row, candidates));
    }

    private Instant pickInstant(Map<String, Object> row, List<String> candidates) {
        return toInstant(pick(row, candidates));
    }

    /** 按列名取值：先精确匹配，再大小写不敏感，最后忽略下划线/中划线差异匹配。 */
    private Object pickByName(Map<String, Object> row, String column) {
        if (row == null || isBlank(column)) {
            return null;
        }
        String key = column.trim();
        if (row.containsKey(key)) {
            return row.get(key);
        }
        for (Map.Entry<String, Object> entry : row.entrySet()) {
            if (entry.getKey().equalsIgnoreCase(key)) {
                return entry.getValue();
            }
        }
        String compact = compact(key);
        for (Map.Entry<String, Object> entry : row.entrySet()) {
            if (compact(entry.getKey()).equalsIgnoreCase(compact)) {
                return entry.getValue();
            }
        }
        return null;
    }

    private Object lookupIgnoreCase(Map<String, ?> map, String key) {
        if (map == null || isBlank(key)) {
            return null;
        }
        if (map.containsKey(key)) {
            return map.get(key);
        }
        for (Map.Entry<String, ?> entry : map.entrySet()) {
            if (entry.getKey() != null && entry.getKey().equalsIgnoreCase(key.trim())) {
                return entry.getValue();
            }
        }
        return null;
    }

    // ============================== 连接 ==============================

    /**
     * 打开一次外部库连接。{@code protected} 是<b>唯一的测试接缝</b>：{@code pull} 与 {@code pushUsers}
     * 都需要真连接，而服务端 classpath 上没有内存库，{@code DriverManager} 由引导类加载器加载、
     * 静态桩打不上去，六类对象的行归一化在单元测试里走不到。子类覆盖本方法即可注入假连接。
     *
     * <p>生产代码里没有子类；本类是 {@code @Component} 单例，接缝不改变运行时行为。</p>
     */
    protected Connection openConnection(SourceConfig cfg) throws SQLException {
        String url = requireUrl(cfg);
        String driver = trimToNull(cfg.str("driver", cfg.str("driverClassName")));
        if (driver != null) {
            try {
                Class.forName(driver);
            } catch (ClassNotFoundException e) {
                throw ConnectorException.connectFailed("JDBC 驱动类不在服务端 classpath 上: " + driver
                        + "（请确认已引入对应数据库的驱动依赖）", e);
            } catch (LinkageError e) {
                throw ConnectorException.connectFailed("JDBC 驱动加载失败: " + driver, e);
            }
        }
        Properties props = new Properties();
        String username = trimToNull(cfg.str("username", cfg.str("user")));
        String password = cfg.str("password");
        if (username != null) {
            props.setProperty("user", username);
        }
        if (password != null) {
            props.setProperty("password", password);
        }
        cfg.map("connectionProperties").forEach((name, value) -> {
            if (!isBlank(name) && value != null) {
                props.setProperty(name.trim(), String.valueOf(value));
            }
        });
        try {
            // DriverManager 的登录超时是 JVM 级静态配置；同步线程池 core=1、任务串行，
            // 因此每次建连前按当前身份源的配置重设，避免一个慢库拖住其它身份源的建连
            DriverManager.setLoginTimeout(
                    Math.min(Math.max(cfg.intVal("loginTimeoutSeconds", DEFAULT_LOGIN_TIMEOUT_SECONDS), 1), 120));
            return DriverManager.getConnection(url, props);
        } catch (SQLException e) {
            throw ConnectorException.connectFailed("无法连接数据库（url=" + maskUrl(url) + "）: " + safeMessage(e), e);
        }
    }

    private void applyTimeout(Statement statement, SourceConfig cfg) {
        int seconds = Math.min(Math.max(cfg.intVal("queryTimeoutSeconds", DEFAULT_QUERY_TIMEOUT_SECONDS), 1), 3600);
        try {
            statement.setQueryTimeout(seconds);
        } catch (SQLException e) {
            // 部分驱动不支持查询超时，只削弱保护能力，不影响本次查询
            log.debug("数据库身份源不支持 setQueryTimeout: {}", e.getMessage());
        }
    }

    private void applyFetchSize(Statement statement, SourceConfig cfg) {
        int fetchSize = Math.min(Math.max(cfg.intVal("fetchSize", DEFAULT_FETCH_SIZE), 1), 10000);
        try {
            statement.setFetchSize(fetchSize);
        } catch (SQLException e) {
            log.debug("数据库身份源不支持 setFetchSize: {}", e.getMessage());
        }
    }

    private String requireUrl(SourceConfig cfg) {
        String url = trimToNull(cfg.str("url", cfg.str("jdbcUrl")));
        if (url == null) {
            throw ConnectorException.connectFailed("数据库身份源缺少 url（JDBC 连接串）配置", null);
        }
        if (!url.toLowerCase(Locale.ROOT).startsWith("jdbc:")) {
            throw ConnectorException.connectFailed(
                    "数据库身份源的 url 必须是以 jdbc: 开头的连接串（当前值：" + maskUrl(url) + "）", null);
        }
        // 驱动参数那一批在两个入口（保存期与连接期）都只有一份规则，见 JdbcSourceGuard
        String violation = JdbcSourceGuard.urlViolation(url);
        if (violation != null) {
            throw ConnectorException.connectFailed("数据库身份源的 url 不可用：" + violation, null);
        }
        return url;
    }

    // ============================== 统一配置解析 ==============================

    /**
     * 六类对象的统一配置块。
     *
     * <p>解析失败是配置缺陷，保存期 {@code SourceConfigValidator.validateObjectBlocks} 已经拦过一遍；
     * 这里再兜一层是因为连接期读到的 {@code SourceConfig} 不一定来自那次保存
     * （历史数据、直接改库、导入的配置），放过去会在客户方的库上执行未校验的语句。</p>
     */
    private Map<String, ObjectSyncConfig> objectBlocks(SourceConfig cfg) {
        try {
            return ObjectSyncConfig.parseAll(cfg.safeConfig());
        } catch (IllegalArgumentException e) {
            throw ConnectorException.connectFailed("数据库身份源的 " + ObjectSyncConfig.KEY_OBJECTS
                    + " 配置不合法: " + e.getMessage(), null);
        }
    }

    /**
     * 解析某一类对象的入站读取语句：统一配置块优先，其次历史键（{@code userQuery} / {@code orgQuery} / …）。
     *
     * <p>块里给了 {@code sourceQuery} 就原样用它；只给了表名 + 列映射时由
     * {@link ObjectSyncConfig#readQuery()} 生成 {@code SELECT <映射到的列> FROM <表>}。
     * 两种来源<b>一律</b>再走一遍 {@link #requireReadOnly}，避免生成的语句日后被带进分号。</p>
     *
     * <p>历史键继续生效，统一配置是新增写法而非替代，现有部署不因升级失效。
     * 两处同时给出时以块为准并在日志中指名，避免管理员修改的是不生效的那一份。
     * 用户类的两处并存已在保存期被 {@code validateDatabasePush} 拒绝；读侧历史键有六个，
     * 逐个强制拒绝会使升级变成一次性大改，所以这里是「块优先 + 说明」。</p>
     *
     * <p>除用户外五类<b>可选且各自独立</b>：只配 {@code roleQuery} 就只同步角色。
     * 关系类查询依赖两端的主数据查询把外部标识解析成 IAM 主键，只配关系查询会拉回一批两端都解析不出的行。
     * 连接器不为这种配置错误兜底，也不在这里抛异常：由 SyncEngine 汇总成一条带计数的告警写进同步日志，
     * 逐行记 FAIL 会让一轮本来健康的同步显示为全线失败。</p>
     *
     * @param required 只对用户为真：其余五类不配就是不读，用户不读则整轮同步没有意义
     * @return null 表示这一类不入站
     */
    private String resolveQuery(SourceConfig cfg, Map<String, ObjectSyncConfig> blocks, String objectType,
                                String legacyKey, String legacyAlias, boolean required) {
        ObjectSyncConfig block = blocks.get(objectType);
        String query = block == null ? null : block.readQuery();
        String label = legacyKey;
        if (query != null) {
            label = ObjectSyncConfig.KEY_OBJECTS + "." + objectType + "."
                    + (block.sourceQuery() == null ? ObjectSyncConfig.KEY_TABLE : ObjectSyncConfig.KEY_SOURCE_QUERY);
        } else {
            query = cfg.str(legacyKey, cfg.str(legacyAlias));
        }
        query = stripTrailingSemicolon(query);
        if (query == null) {
            if (required) {
                throw ConnectorException.connectFailed("数据库身份源缺少用户的读取来源：要么给 userQuery"
                        + "（读取用户的 SELECT 语句），要么在 " + ObjectSyncConfig.KEY_OBJECTS + "."
                        + SyncConstants.OBJECT_USER + " 里给 " + ObjectSyncConfig.KEY_TABLE + " + "
                        + ObjectSyncConfig.KEY_COLUMN_MAPPING + "（由系统生成 SELECT）", null);
            }
            return null;
        }
        if (block != null && cfg.str(legacyKey, cfg.str(legacyAlias)) != null) {
            log.info("数据库身份源 {} 的 {} 与 {} 两处都配了读取来源，以 {} 为准，{} 不生效",
                    cfg.getSourceId(), legacyKey, label, label, legacyKey);
        }
        requireReadOnly(query, label);
        return query;
    }

    /**
     * 解析某一类对象的「IAM 字段 → 候选源列名」。
     *
     * <p>统一配置块给出的是<b>显式且完整</b>的一份，因此不再叠加内置候选列名：自动生成的 SELECT
     * 只选映射里出现过的列，猜出来的候选列不在结果集里；而管理员写了 {@code sourceQuery} 时，
     * 叠加候选列会让未配置的列被读进 rawAttributes，并经 {@code FieldMapper} 落到用户属性上，
     * 属于数据面的意外写入。</p>
     *
     * <p>值仍是单元素列表：归一化方法读的是「候选列名列表」这个既有形状，
     * 另开一条取值路径会让两种配置的读法分叉。</p>
     */
    private Map<String, List<String>> resolveColumns(SourceConfig cfg, Map<String, ObjectSyncConfig> blocks,
                                                     String objectType, String legacyKey,
                                                     Map<String, List<String>> defaults) {
        ObjectSyncConfig block = blocks.get(objectType);
        if (block == null) {
            return columnMapping(cfg, legacyKey, defaults);
        }
        Map<String, List<String>> resolved = new LinkedHashMap<>(block.columnByField().size());
        block.columnByField().forEach((field, column) -> resolved.put(field, List.of(column)));
        return resolved;
    }

    /**
     * 读语句的只读闸门，规则本体在 {@link JdbcSourceGuard#queryViolation}。
     *
     * <p>不在这里另写一份：保存期的 {@code SourceConfigValidator.requireSelectStatement}
     * 校验同一批语句，两边规则分叉会出现「保存得下去、然后在客户库上执行未校验的语句」。</p>
     *
     * <p>分号判定只看字符串字面量与注释之外的部分，因此 {@code WHERE remark = 'a;b'} 放行，
     * 真正的多语句拼接仍被拦住。</p>
     */
    private void requireReadOnly(String query, String key) {
        String violation = JdbcSourceGuard.queryViolation(query);
        if (violation != null) {
            throw ConnectorException.connectFailed(
                    "数据库身份源的 " + key + " " + violation, null);
        }
    }

    private String stripTrailingSemicolon(String sql) {
        String text = trimToNull(sql);
        if (text == null) {
            return null;
        }
        while (text.endsWith(";")) {
            text = text.substring(0, text.length() - 1).trim();
        }
        return text.isEmpty() ? null : text;
    }

    /** 统计 SQL 里真正生效的 {@code ?} 个数，跳过字符串字面量与注释里的问号。 */
    private int countPlaceholders(String sql) {
        int count = 0;
        boolean inSingleQuote = false;
        boolean inLineComment = false;
        boolean inBlockComment = false;
        for (int i = 0; i < sql.length(); i++) {
            char c = sql.charAt(i);
            char next = i + 1 < sql.length() ? sql.charAt(i + 1) : '\0';
            if (inLineComment) {
                if (c == '\n') {
                    inLineComment = false;
                }
                continue;
            }
            if (inBlockComment) {
                if (c == '*' && next == '/') {
                    inBlockComment = false;
                    i++;
                }
                continue;
            }
            if (c == '-' && next == '-') {
                inLineComment = true;
                i++;
                continue;
            }
            if (c == '/' && next == '*') {
                inBlockComment = true;
                i++;
                continue;
            }
            if (c == '\'') {
                inSingleQuote = !inSingleQuote;
                continue;
            }
            if (!inSingleQuote && c == '?') {
                count++;
            }
        }
        return count;
    }

    // ============================== 值转换 ==============================

    private String asText(Object value) {
        if (value == null) {
            return null;
        }
        if (value instanceof Object[] array) {
            return joinAll(array);
        }
        if (value instanceof Iterable<?> iterable) {
            List<Object> items = new ArrayList<>();
            iterable.forEach(items::add);
            return joinAll(items.toArray());
        }
        if (value instanceof LocalDate date) {
            return date.format(DATE_FORMAT);
        }
        if (value instanceof LocalDateTime dateTime) {
            return dateTime.toString();
        }
        if (value instanceof byte[] bytes) {
            return bytes.length == 0 ? null : new String(bytes, java.nio.charset.StandardCharsets.UTF_8);
        }
        String text = String.valueOf(value).trim();
        return text.isEmpty() ? null : text;
    }

    private String joinAll(Object[] array) {
        List<String> parts = new ArrayList<>(array.length);
        for (Object item : array) {
            String text = asText(item);
            if (!isBlank(text)) {
                parts.add(text);
            }
        }
        return parts.isEmpty() ? null : String.join(",", parts);
    }

    private String asDateText(Object value) {
        if (value instanceof LocalDate date) {
            return date.format(DATE_FORMAT);
        }
        if (value instanceof LocalDateTime dateTime) {
            return dateTime.toLocalDate().format(DATE_FORMAT);
        }
        if (value instanceof Instant instant) {
            return instant.atZone(ZoneId.systemDefault()).toLocalDate().format(DATE_FORMAT);
        }
        String text = asText(value);
        if (isBlank(text)) {
            return null;
        }
        // 只取日期部分，兼容 "2024-05-01 10:00:00" 与 "2024/05/01" 两种常见写法
        String trimmed = text.trim();
        return trimmed.length() >= 10 ? trimmed.substring(0, 10).replace('/', '-') : trimmed;
    }

    private Instant toInstant(Object value) {
        if (value == null) {
            return null;
        }
        try {
            if (value instanceof Instant instant) {
                return instant;
            }
            if (value instanceof LocalDateTime dateTime) {
                return dateTime.atZone(ZoneId.systemDefault()).toInstant();
            }
            if (value instanceof OffsetDateTime offset) {
                return offset.toInstant();
            }
            if (value instanceof LocalDate date) {
                return date.atStartOfDay(ZoneId.systemDefault()).toInstant();
            }
            if (value instanceof Number number) {
                return fromEpoch(number.longValue());
            }
            String text = asText(value);
            if (isBlank(text)) {
                return null;
            }
            String trimmed = text.trim();
            if (trimmed.chars().allMatch(Character::isDigit)) {
                return fromEpoch(Long.parseLong(trimmed));
            }
            try {
                return Instant.parse(trimmed);
            } catch (RuntimeException ignored) {
                // 继续尝试带偏移量的写法
            }
            try {
                return OffsetDateTime.parse(trimmed).toInstant();
            } catch (RuntimeException ignored) {
                // 继续尝试无时区的 LocalDateTime
            }
            return LocalDateTime.parse(trimmed.replace(' ', 'T')).atZone(ZoneId.systemDefault()).toInstant();
        } catch (RuntimeException e) {
            log.debug("数据库身份源无法解析时间值 {}: {}", value, e.getMessage());
            return null;
        }
    }

    private Instant fromEpoch(long epoch) {
        return Instant.ofEpochMilli(epoch < EPOCH_MILLIS_THRESHOLD ? epoch * 1000L : epoch);
    }

    private Integer asInteger(Object value) {
        if (value instanceof Number number) {
            return number.intValue();
        }
        String text = asText(value);
        if (isBlank(text)) {
            return null;
        }
        try {
            return Integer.valueOf(text.trim());
        } catch (NumberFormatException e) {
            return null;
        }
    }

    private List<String> splitMulti(String value) {
        List<String> parts = new ArrayList<>();
        if (isBlank(value)) {
            return parts;
        }
        for (String part : value.split("[,;|]")) {
            if (!part.isBlank()) {
                parts.add(part.trim());
            }
        }
        return parts;
    }

    private String compact(String value) {
        return value == null ? "" : value.replace("_", "").replace("-", "").replace(" ", "");
    }

    private boolean isBlank(String value) {
        return value == null || value.isBlank();
    }

    private String trimToNull(String value) {
        return isBlank(value) ? null : value.trim();
    }

    private String safeProduct(DatabaseMetaData meta) {
        try {
            return meta.getDatabaseProductName() + " " + meta.getDatabaseProductVersion();
        } catch (SQLException e) {
            return "unknown";
        }
    }

    /** 对外暴露的错误文本一律脱敏：JDBC URL 与驱动异常消息里都可能带口令。 */
    public static String safeMessage(Throwable throwable) {
        if (throwable == null) {
            return "unknown";
        }
        String message = throwable.getMessage() == null
                ? throwable.getClass().getSimpleName()
                : throwable.getMessage();
        return CREDENTIAL_IN_TEXT.matcher(message).replaceAll("$1=***");
    }

    private String maskUrl(String url) {
        return url == null ? null : CREDENTIAL_IN_TEXT.matcher(url).replaceAll("$1=***");
    }
}
