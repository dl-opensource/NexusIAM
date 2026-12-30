package com.nexusiam.ueba.support;

import java.util.List;
import java.util.Map;

/**
 * UEBA 与告警模块的取值字典。
 *
 * <p>把散落在 {@code 06_audit_ueba.sql} 各列 COMMENT 里的枚举字面量集中成唯一事实来源：
 * 检测器、规则表、告警表与前端下拉框必须使用同一套取值，任何一处写错字符串都会让规则静默失配
 * （例如 {@code FREQ_DEVIATION} 写成 {@code FREQUENCY_DEVIATION}，规则永远匹配不上且不报错）。</p>
 *
 * <p>严重度取值与 {@link com.nexusiam.risk.impl.RiskScoring} 的风险等级同名同义，
 * 排序与归一直接复用风险模块的常量，避免两套等级在联动时错位。</p>
 */
public final class UebaConstants {

    private UebaConstants() {
    }

    // ============================== 主体类型 ==============================

    /** {@code subject_type}：自然人账号，行为基线的主要对象。 */
    public static final String SUBJECT_USER = "USER";
    /** {@code subject_type}：服务账号，按 IP/凭据维度建基线。 */
    public static final String SUBJECT_SERVICE_ACCOUNT = "SERVICE_ACCOUNT";
    /** {@code subject_type}：AI Agent，基线维度为工具调用。 */
    public static final String SUBJECT_AGENT = "AGENT";
    /** {@code subject_type}：以来源 IP 为主体（暴力破解按 IP 聚合时用）。 */
    public static final String SUBJECT_IP = "IP";

    /**
     * 把非数字主体（来源 IP、尚未建号的被尝试用户名）折算成稳定的正整数主体 ID。
     *
     * <p>{@code nxi_alert.subject_id} 是 BIGINT 且告警表无 {@code ip} 列，以 IP 为主体的暴力破解告警
     * 需要一个能落库、分组、跨轮次识别的标识，故用哈希派生代理 ID，真实 IP 放在
     * {@code subject_name} 与证据里。</p>
     *
     * <p>用 SHA-256 而非 {@code String.hashCode()}：后者仅 32 位，在数万出口 IP 的租户里碰撞不可忽略，
     * 两个 IP 撞到同一主体 ID 会让冷却期连带抑制另一个 IP 的告警（静默漏报）。
     * 取前 15 位十六进制（60 bit）既保证正数落在 BIGINT 内，也把碰撞概率压到可忽略。</p>
     *
     * @param subjectType 主体类型，参与哈希，避免 IP 与用户名撞出同一个 ID
     * @param naturalKey  主体的自然标识（IP 文本或用户名）
     */
    public static long pseudoSubjectId(String subjectType, String naturalKey) {
        String hex = com.nexusiam.common.util.CodecUtils.sha256Hex(
                (subjectType == null ? "" : subjectType.trim().toUpperCase()) + "|"
                        + (naturalKey == null ? "" : naturalKey.trim()));
        return Long.parseUnsignedLong(hex.substring(0, 15), 16);
    }

    // ============================== 基线维度 ==============================

    /** 登录时段：bucket_key 形如 {@code H07}，表示 07:00-07:59。 */
    public static final String DIM_LOGIN_HOUR = "LOGIN_HOUR";
    /** 登录地点：bucket_key 为国家/地区码，内网记为 {@code LAN}。 */
    public static final String DIM_LOGIN_GEO = "LOGIN_GEO";
    /** 使用设备：bucket_key 为设备指纹。 */
    public static final String DIM_LOGIN_DEVICE = "LOGIN_DEVICE";
    /** 访问频率：bucket_key 固定为 {@link #BUCKET_DAILY_LOGIN_COUNT}。 */
    public static final String DIM_LOGIN_FREQ = "LOGIN_FREQ";
    /** 资源访问：bucket_key 形如 {@code APP:12} 或资源标识。 */
    public static final String DIM_RESOURCE_ACCESS = "RESOURCE_ACCESS";
    /** 工具使用：Agent 的工具调用分布，bucket_key 为工具名。 */
    public static final String DIM_TOOL_USAGE = "TOOL_USAGE";

    /** {@code LOGIN_FREQ} 维度只有一个桶，存「每日登录次数」的分布。 */
    public static final String BUCKET_DAILY_LOGIN_COUNT = "DAILY_LOGIN_COUNT";

    public static final List<String> DIMENSIONS = List.of(
            DIM_LOGIN_HOUR, DIM_LOGIN_GEO, DIM_LOGIN_DEVICE,
            DIM_LOGIN_FREQ, DIM_RESOURCE_ACCESS, DIM_TOOL_USAGE);

    /**
     * 基线可用性的置信度下限。
     *
     * <p>取值 0.7 与置信度公式对应：当某个桶的样本数刚好达到配置的
     * {@code min-samples-for-baseline} 时，公式第一项贡献 0.7，
     * 样本量达到该值即视为可用。低于此值时检测器不据此判定异常——
     * 用两三次登录就给一个账号扣上「异地登录」的帽子，是 UEBA 最容易失去管理员信任的方式。</p>
     */
    public static final double USABLE_CONFIDENCE = 0.7d;

    // ============================== 检测类型 ==============================

    public static final String DT_IMPOSSIBLE_TRAVEL = "IMPOSSIBLE_TRAVEL";
    public static final String DT_NEW_GEO = "NEW_GEO";
    public static final String DT_NEW_DEVICE = "NEW_DEVICE";
    public static final String DT_BRUTE_FORCE = "BRUTE_FORCE";
    public static final String DT_ANOMALY_HOUR = "ANOMALY_HOUR";
    public static final String DT_FREQ_DEVIATION = "FREQ_DEVIATION";
    public static final String DT_PRIVILEGE_ESCALATION = "PRIVILEGE_ESCALATION";
    public static final String DT_DORMANT_ACCOUNT = "DORMANT_ACCOUNT";
    public static final String DT_AGENT_ANOMALY = "AGENT_ANOMALY";
    /**
     * 异常批量导出。
     *
     * <p>检测器读审计表里的导出类事件，目前只有 {@code user.export} 一种：
     * 审计日志与国际化词条的 CSV 导出端点不写审计记录，因此不在监测范围内
     * （见 {@code AnomalyDetectionService.EXPORT_EVENT_TYPES}）。</p>
     *
     * <p>本检测项需要平台种子规则 {@code RULE_BULK_EXPORT} 与列注释取值同时存在：
     * 检测器已实现且在批量执行序列里，但缺少可匹配的规则行时永远不执行，且不报错。</p>
     */
    public static final String DT_BULK_EXPORT = "BULK_EXPORT";
    /**
     * 会话劫持迹象。
     *
     * <p>判定本身不由 UEBA 做：{@code SessionService.detectHijack} 在每次会话续期时就已经比对
     * 「IP 跨网段 + 设备指纹变化」，命中即置 {@code hijack_suspected}、写一条 CRITICAL 审计、
     * 发 {@code session.hijack_suspected} 事件并强制终止会话。本检测类型消费<b>该事件</b>并
     * 把它转成一条告警；否则处置虽然即时，安全控制台里却始终不可见，也没有通知发出。</p>
     *
     * <p>刻意读事件而不读那条审计记录：审计写入走 {@code @Async(EXECUTOR_AUDIT)}，
     * 事件到达时它很可能尚未落库，按事件类型查询只会读到空集。</p>
     *
     * <p>平台种子规则 {@code RULE_SESSION_HIJACK} 必须登记为独立检测类型：若登记成
     * {@code FREQ_DEVIATION} 就与 {@code RULE_FREQ_DEVIATION} 同型，而一个检测类型只可能有一条规则生效，
     * 后出现的会被静默丢弃，那条 CRITICAL / 强制终止会话 / 5 分钟窗口的规则永不执行，
     * 管理员在控制台里却仍可查看和修改它。该类缺陷不报错，只表现为规则永远不生效。</p>
     */
    public static final String DT_SESSION_HIJACK = "SESSION_HIJACK";

    /** 全部检测类型，顺序即 UI 展示顺序。 */
    public static final List<String> DETECTION_TYPES = List.of(
            DT_IMPOSSIBLE_TRAVEL, DT_NEW_GEO, DT_NEW_DEVICE, DT_BRUTE_FORCE, DT_ANOMALY_HOUR,
            DT_FREQ_DEVIATION, DT_PRIVILEGE_ESCALATION, DT_DORMANT_ACCOUNT, DT_AGENT_ANOMALY,
            DT_BULK_EXPORT, DT_SESSION_HIJACK);

    /** 检测类型的中文名，用于生成人类可读的告警标题与解释。 */
    public static final Map<String, String> DETECTION_TYPE_LABELS = Map.ofEntries(
            Map.entry(DT_IMPOSSIBLE_TRAVEL, "不可能旅行"),
            Map.entry(DT_NEW_GEO, "新地理位置登录"),
            Map.entry(DT_NEW_DEVICE, "新设备登录"),
            Map.entry(DT_BRUTE_FORCE, "暴力破解"),
            Map.entry(DT_ANOMALY_HOUR, "非常规时间登录"),
            Map.entry(DT_FREQ_DEVIATION, "访问频率异常"),
            Map.entry(DT_PRIVILEGE_ESCALATION, "权限滥用/提权"),
            Map.entry(DT_DORMANT_ACCOUNT, "休眠账号激活"),
            Map.entry(DT_AGENT_ANOMALY, "Agent 行为异常"),
            Map.entry(DT_BULK_EXPORT, "异常批量导出"),
            Map.entry(DT_SESSION_HIJACK, "会话劫持迹象"));

    // ============================== 规则分类 ==============================

    public static final String RULE_CATEGORY_UEBA = "UEBA";
    public static final String RULE_CATEGORY_THRESHOLD = "THRESHOLD";
    public static final String RULE_CATEGORY_PATTERN = "PATTERN";
    public static final String RULE_CATEGORY_COMPLIANCE = "COMPLIANCE";

    public static final List<String> RULE_CATEGORIES = List.of(
            RULE_CATEGORY_UEBA, RULE_CATEGORY_THRESHOLD, RULE_CATEGORY_PATTERN, RULE_CATEGORY_COMPLIANCE);

    // ============================== 严重度 ==============================

    public static final String SEVERITY_LOW = "LOW";
    public static final String SEVERITY_MEDIUM = "MEDIUM";
    public static final String SEVERITY_HIGH = "HIGH";
    public static final String SEVERITY_CRITICAL = "CRITICAL";

    /** 由低到高，用于「至少达到某严重度」的比较。 */
    public static final List<String> SEVERITY_ORDER =
            List.of(SEVERITY_LOW, SEVERITY_MEDIUM, SEVERITY_HIGH, SEVERITY_CRITICAL);

    /** 严重度排序权重，未知值按最低处理，保证比较不会因为脏数据抛异常。 */
    public static int severityRank(String severity) {
        if (severity == null) {
            return -1;
        }
        int index = SEVERITY_ORDER.indexOf(severity.trim().toUpperCase());
        return index < 0 ? -1 : index;
    }

    public static boolean severityAtLeast(String severity, String minimum) {
        return severityRank(severity) >= severityRank(minimum);
    }

    // ============================== 通知渠道 ==============================

    public static final String CHANNEL_INBOX = "INBOX";
    public static final String CHANNEL_EMAIL = "EMAIL";
    public static final String CHANNEL_SMS = "SMS";
    public static final String CHANNEL_WEBHOOK = "WEBHOOK";
    public static final String CHANNEL_DINGTALK = "DINGTALK";
    public static final String CHANNEL_FEISHU = "FEISHU";
    public static final String CHANNEL_WECOM = "WECOM";

    public static final List<String> CHANNELS = List.of(
            CHANNEL_INBOX, CHANNEL_EMAIL, CHANNEL_SMS, CHANNEL_WEBHOOK,
            CHANNEL_DINGTALK, CHANNEL_FEISHU, CHANNEL_WECOM);

    // ============================== 告警状态 ==============================

    public static final String ALERT_OPEN = "OPEN";
    public static final String ALERT_ACKNOWLEDGED = "ACKNOWLEDGED";
    public static final String ALERT_INVESTIGATING = "INVESTIGATING";
    public static final String ALERT_RESOLVED = "RESOLVED";
    public static final String ALERT_FALSE_POSITIVE = "FALSE_POSITIVE";
    public static final String ALERT_CLOSED = "CLOSED";

    /** 终态：进入终态后不再接受状态流转，只允许归档删除。 */
    public static final List<String> ALERT_TERMINAL_STATUSES =
            List.of(ALERT_RESOLVED, ALERT_FALSE_POSITIVE, ALERT_CLOSED);

    public static final List<String> ALERT_STATUSES = List.of(
            ALERT_OPEN, ALERT_ACKNOWLEDGED, ALERT_INVESTIGATING,
            ALERT_RESOLVED, ALERT_FALSE_POSITIVE, ALERT_CLOSED);

    /**
     * 告警状态机。允许「向前推进」与「直接关单」，禁止从终态回退——
     * 一条已经判定为误报的告警被重新打开，会让 MTTR 等度量失真。
     */
    public static final Map<String, List<String>> ALERT_TRANSITIONS = Map.of(
            ALERT_OPEN, List.of(ALERT_ACKNOWLEDGED, ALERT_INVESTIGATING,
                    ALERT_RESOLVED, ALERT_FALSE_POSITIVE, ALERT_CLOSED),
            ALERT_ACKNOWLEDGED, List.of(ALERT_INVESTIGATING,
                    ALERT_RESOLVED, ALERT_FALSE_POSITIVE, ALERT_CLOSED),
            ALERT_INVESTIGATING, List.of(ALERT_RESOLVED, ALERT_FALSE_POSITIVE, ALERT_CLOSED),
            ALERT_RESOLVED, List.of(),
            ALERT_FALSE_POSITIVE, List.of(),
            ALERT_CLOSED, List.of());

    public static boolean canTransit(String from, String to) {
        if (from == null || to == null) {
            return false;
        }
        return ALERT_TRANSITIONS.getOrDefault(from.trim().toUpperCase(), List.of())
                .contains(to.trim().toUpperCase());
    }

    // ============================== 通知状态 ==============================

    public static final String NOTIFY_PENDING = "PENDING";
    public static final String NOTIFY_SENT = "SENT";
    public static final String NOTIFY_PARTIAL = "PARTIAL";
    public static final String NOTIFY_FAILED = "FAILED";
    /** 规则未配置任何可用渠道或收件人，属于「按配置无需通知」而非失败。 */
    public static final String NOTIFY_SKIPPED = "SKIPPED";

    // ============================== 自动处置 ==============================

    public static final String ACTION_NONE = "NONE";
    public static final String ACTION_TERMINATE_SESSION = "TERMINATE_SESSION";
    public static final String ACTION_REQUIRE_MFA = "REQUIRE_MFA";
    public static final String ACTION_DISABLE_USER = "DISABLE_USER";
    public static final String ACTION_BLOCK_IP = "BLOCK_IP";

    public static final List<String> AUTO_ACTIONS = List.of(
            ACTION_NONE, ACTION_TERMINATE_SESSION, ACTION_REQUIRE_MFA,
            ACTION_DISABLE_USER, ACTION_BLOCK_IP);

    // ============================== 规则状态 ==============================

    public static final String RULE_STATUS_ACTIVE = "ACTIVE";
    public static final String RULE_STATUS_DISABLED = "DISABLED";

    // ============================== 阈值 JSON 键 ==============================

    /** 同一账号在窗口内允许的连续登录失败次数上限。 */
    public static final String TH_USER_FAILURES = "userFailures";
    /** 同一来源 IP 在窗口内允许的登录失败次数上限。 */
    public static final String TH_IP_FAILURES = "ipFailures";
    /** 判定「非常规时间」所需的最少历史登录样本数。 */
    public static final String TH_MIN_SAMPLES = "minSamples";
    /** 偏离基线的标准差倍数。 */
    public static final String TH_SIGMA = "sigma";
    /** 判定休眠账号的静默天数。 */
    public static final String TH_DORMANT_DAYS = "dormantDays";
    /** 不可能旅行的最小地理距离（公里），低于此值不判定，避免同城通勤误报。 */
    public static final String TH_MIN_DISTANCE_KM = "minDistanceKm";
    /** 视为敏感（高权限）的角色编码列表。 */
    public static final String TH_SENSITIVE_ROLES = "sensitiveRoles";
    /** 窗口内授权变更事件条数上限。 */
    public static final String TH_GRANT_COUNT = "grantCount";
    /** 窗口内导出类操作条数上限。 */
    public static final String TH_EXPORT_COUNT = "exportCount";
    /** 单次导出记录数上限。 */
    public static final String TH_EXPORT_ROWS = "exportRows";
    /** Agent 工具调用偏离基线的标准差倍数。 */
    public static final String TH_AGENT_SIGMA = "agentSigma";

    // ============================== 列宽（超长必须截断） ==============================

    public static final int LEN_CODE = 64;
    public static final int LEN_NAME = 128;
    public static final int LEN_TITLE = 255;
    public static final int LEN_DESCRIPTION = 512;
    public static final int LEN_EXPLAIN = 1024;
    public static final int LEN_CHANNELS = 255;
    public static final int LEN_RELATED_AUDIT_IDS = 512;
    public static final int LEN_RESOLUTION_NOTE = 512;
    public static final int LEN_BUCKET_KEY = 128;

    // ============================== 告警编号 ==============================

    /** 告警编号前缀，后接日期与随机串，便于人工在工单里引用。 */
    public static final String ALERT_NO_PREFIX = "ALT";

    /**
     * 站内信与通知里跳转到告警详情的相对路径前缀，后接告警 ID。
     *
     * <p>用查询参数而不是 {@code /security/alerts/{id}} 这样的路径段：控制台路由表
     * （{@code console/src/routes/modules/*.tsx}）里全部是扁平的列表页，没有任何一条带 {@code :id}
     * 的详情路由，深链接多一段路径就会落到 SPA 的 not-found 上，收件人点开邮件只会看到空白页。
     * 告警详情页由 {@code /security/alerts} 上的抽屉/弹窗承载，读 {@code ?id=} 自动展开即可——
     * 这与登录页读 {@code ?redirect=} / {@code ?reset=} 的做法一致。</p>
     *
     * <p>不加 {@code /console} 前缀：站内信由前端按当前源解析相对路径；邮件、短信与 Webhook
     * 走 {@code TemplateService.absolutizeConsoleLinks}，它会把 {@code link} 变量拼上
     * {@code nexusiam.frontend.console-url} 变成绝对地址。</p>
     */
    public static final String ALERT_LINK_PREFIX = "/security/alerts?id=";

    /** {@code nxi_inbox_message.category} 取值，安全告警固定用 SECURITY。 */
    public static final String INBOX_CATEGORY_SECURITY = "SECURITY";

    /** 通知与站内信的业务类型标识，便于按业务维度检索发送日志。同时充当模板场景名（ALERT）。 */
    public static final String BIZ_TYPE_ALERT = "ALERT";

    /** 审计事件的 targetType，告警与规则共用。 */
    public static final String TARGET_TYPE_ALERT = "ALERT";
    public static final String TARGET_TYPE_ALERT_RULE = "ALERT_RULE";
    public static final String TARGET_TYPE_UEBA_BASELINE = "UEBA_BASELINE";
    /**
     * 手动触发的一轮异常扫描。
     *
     * <p>单独给一个 targetType 而不是复用 {@link #TARGET_TYPE_UEBA_BASELINE}：
     * {@code idx_audit_target} 上「查询某租户基线的最近重算时间」与
     * 「查询谁手动执行过一轮检测」是两个不同的运维问题，合并到一个取值后只能靠 eventType 二次过滤。</p>
     */
    public static final String TARGET_TYPE_UEBA_RUN = "UEBA_RUN";

    /** 审计事件里标识资源路径，与 REST 路径保持一致。 */
    public static final String RESOURCE_ALERTS = "alerts";
    public static final String RESOURCE_ALERT_RULES = "alert-rules";
    public static final String RESOURCE_UEBA = "ueba";
}
