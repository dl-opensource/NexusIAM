package com.nexusiam.sync;

import java.time.Duration;
import java.util.List;
import java.util.Set;

/**
 * 同步模块的枚举字面量与配置键常量。取值严格对齐 01_core_identity.sql 中的注释。
 */
public final class SyncConstants {

    private SyncConstants() {
    }

    // ===== 身份源类型 =====
    public static final String TYPE_LDAP = "LDAP";
    public static final String TYPE_AD = "AD";
    public static final String TYPE_DINGTALK = "DINGTALK";
    public static final String TYPE_FEISHU = "FEISHU";
    public static final String TYPE_WECOM = "WECOM";
    public static final String TYPE_SCIM = "SCIM";
    public static final String TYPE_CSV = "CSV";

    // ===== 同步方向 =====
    public static final String DIRECTION_INBOUND = "INBOUND";
    public static final String DIRECTION_OUTBOUND = "OUTBOUND";
    public static final String DIRECTION_BIDIRECTIONAL = "BIDIRECTIONAL";

    /**
     * 反向推送范围，取自 {@code reverse_push_config.scope}。
     *
     * <p>必须是显式配置项：没有范围定义的「推送」等于把全租户用户写进客户方的表。
     * 缺省按 {@link #PUSH_SCOPE_LINKED} 处理——只推本源有绑定的用户，是最不可能越界的一档。</p>
     */
    public static final String PUSH_SCOPE_LINKED = "LINKED";
    /** 推 {@code nxi_id_source.target_org_id} 子树下的全部用户。 */
    public static final String PUSH_SCOPE_ORG = "ORG";
    /** 推本租户全部用户。 */
    public static final String PUSH_SCOPE_TENANT = "TENANT";

    // ===== 同步模式 =====
    public static final String MODE_FULL = "FULL";
    public static final String MODE_INCREMENTAL = "INCREMENTAL";
    public static final String MODE_REALTIME = "REALTIME";

    // ===== 冲突策略（nxi_id_source.conflict_strategy）=====
    public static final String CONFLICT_SOURCE_WINS = "SOURCE_WINS";
    public static final String CONFLICT_IAM_WINS = "IAM_WINS";
    public static final String CONFLICT_FIELD_MERGE = "FIELD_MERGE";

    // ===== 任务状态（nxi_sync_job.status）=====
    public static final String JOB_RUNNING = "RUNNING";
    public static final String JOB_SUCCESS = "SUCCESS";
    public static final String JOB_PARTIAL = "PARTIAL";
    public static final String JOB_FAILED = "FAILED";
    public static final String JOB_CANCELLED = "CANCELLED";

    /**
     * RUNNING 行的失联容忍窗口，与 {@code SyncEngine} 的 Redis 锁 TTL（30 分钟）对齐。
     *
     * <p>锁存活期间不可能有超过这个窗口的 RUNNING 行（引擎每轮拉取都会续期），
     * 因此超过即代表执行进程已终止（{@code kill -9}、OOM Killer、容器被强制回收都不会执行
     * {@code finally}）。两个消费方共用这一个数字：</p>
     * <ul>
     *   <li>{@code SyncJobService} 触发新同步前据此把僵尸行改判为 FAILED；</li>
     *   <li>{@code IdentitySourceService} 据此决定「同步中」标记是否仍应显示 —— 否则一行失联的
     *       RUNNING 会让身份源永久显示同步中，并把删除操作一起永久拦住。</li>
     * </ul>
     */
    public static final Duration JOB_STALE_TOLERANCE = Duration.ofMinutes(30);

    // ===== 触发方式 =====
    public static final String TRIGGER_MANUAL = "MANUAL";
    public static final String TRIGGER_SCHEDULE = "SCHEDULE";
    public static final String TRIGGER_WEBHOOK = "WEBHOOK";

    // ===== 明细动作（nxi_sync_log.action）=====
    public static final String ACTION_CREATE = "CREATE";
    public static final String ACTION_UPDATE = "UPDATE";
    public static final String ACTION_DISABLE = "DISABLE";
    public static final String ACTION_DELETE = "DELETE";
    public static final String ACTION_SKIP = "SKIP";
    public static final String ACTION_FAIL = "FAIL";

    // ===== 对象类型 =====
    // 取值直接落进 nxi_sync_log.object_type VARCHAR(16)，最长的 ROLE_PERMISSION 是 15 个字符。
    public static final String OBJECT_USER = "USER";
    public static final String OBJECT_ORG = "ORG";
    /**
     * 用户与组织的<b>关系</b>，独立于 USER 与 ORG。
     *
     * <p>入站时这层关系是随用户行一起落的，出站却要能单独推一张关系表：外部库常见的是
     * 「用户表 + 组织表 + 用户组织关系表」三张，把关系折进用户表的某一列（既有的
     * {@code orgExternalIds} 逗号拼接）就只能表达其中一种表结构。</p>
     */
    public static final String OBJECT_USER_ORG = "USER_ORG";
    public static final String OBJECT_ROLE = "ROLE";
    public static final String OBJECT_PERMISSION = "PERMISSION";
    public static final String OBJECT_ROLE_PERMISSION = "ROLE_PERMISSION";

    /**
     * 角色权限关系的效果，与 {@code nxi_role_permission.effect} 同一词表。
     *
     * <p>刻意在 sync 模块自己声明一份，而不是引用 {@code RoleService.EFFECT_ALLOW}：
     * {@link com.nexusiam.sync.connector.SourceRolePermission} 是同步侧的载体，
     * 为一个常量去 import authz 的具体服务类，会把刚用 {@code AuthorizationWritePort} 隔开的
     * 那条边界又打穿。</p>
     */
    public static final String EFFECT_ALLOW = "ALLOW";
    public static final String EFFECT_DENY = "DENY";

    // ===== 身份源状态 =====
    public static final String SOURCE_ACTIVE = "ACTIVE";
    public static final String SOURCE_DISABLED = "DISABLED";

    // ===== Redis =====
    public static final String LOCK_KEY_PREFIX = "nxi:sync:lock:";
    public static final String TOKEN_KEY_PREFIX = "nxi:sync:token:";
    public static final String CANCEL_KEY_PREFIX = "nxi:sync:cancel:";

    /** config JSON 中承载增量水位的键（DDL 未提供独立列，故内嵌于 config）。 */
    public static final String CONFIG_WATERMARK = "watermark";
    public static final String CONFIG_WATERMARK_AT = "watermarkUpdatedAt";
    public static final String CONFIG_MATCH_KEYS = "matchKeys";

    /**
     * 允许用本域口令登录（LDAP / AD 专有，缺省关闭）。
     *
     * <p>同样内嵌于 config：本工程无运行时迁移器，schema 全是 CREATE TABLE IF NOT EXISTS，
     * 新列不会出现在存量库上，只有既有 JSON 列里的新键才能随升级自动可用。</p>
     *
     * <p><b>键名刻意不含 password / secret 一类片段。</b>{@code SourceConfigSecrets.isSensitiveKey}
     * 除了精确名单还按键名片段兜底，叫 {@code passwordLogin} 会被判成凭据：出参脱敏把 true 换成
     * {@code ******}，控制台的开关恒显示关闭且无法关闭（显示为关时点击反而置为开）。
     * 该项是布尔开关而非口令，键名应表达「允许向目录 bind」。</p>
     */
    public static final String CONFIG_ALLOW_DIRECTORY_BIND = "allowDirectoryBind";

    /** 需要加密存储的配置键，命中即视为凭据。 */
    public static final Set<String> SENSITIVE_CONFIG_KEYS = Set.of(
            "password", "bindPassword", "bindPasswd", "adminPassword",
            "appSecret", "corpSecret", "secret", "clientSecret",
            "bearerToken", "token", "accessTokenSecret", "webhookSecret", "privateKey");

    /** 默认匹配优先级：外部 ID → 用户名 → 邮箱 → 手机号。 */
    public static final List<String> DEFAULT_MATCH_KEYS = List.of("externalId", "username", "email", "mobile");

    public static String lockKey(Long sourceId) {
        return LOCK_KEY_PREFIX + sourceId;
    }

    public static String tokenKey(String type, Long sourceId) {
        return TOKEN_KEY_PREFIX + type.toLowerCase() + ":" + sourceId;
    }

    public static String cancelKey(Long jobId) {
        return CANCEL_KEY_PREFIX + jobId;
    }
}
