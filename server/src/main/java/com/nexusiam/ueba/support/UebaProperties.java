package com.nexusiam.ueba.support;

import lombok.Data;
import org.springframework.boot.context.properties.ConfigurationProperties;
import org.springframework.stereotype.Component;

import java.util.List;

/**
 * UEBA 运行参数，绑定 {@code application.yml} 中已存在的 {@code nexusiam.ueba.*}。
 *
 * <p>前五项（enabled / baseline-window-days / min-samples-for-baseline / sigma-threshold /
 * compute-cron）在配置文件里已经写好，字段名必须与之严格对应；其余字段是本模块新增的可调项，
 * 配置文件里没有对应键时取这里的默认值——因此新增它们不需要改动 {@code application.yml}。
 * 单条规则可以用 {@code nxi_alert_rule.threshold} 里的 JSON 覆盖同名阈值，
 * 规则级配置优先于这里的全局默认，这样租户能只调「暴力破解」而不动其它检测。</p>
 */
@Data
@Component
@ConfigurationProperties(prefix = "nexusiam.ueba")
public class UebaProperties {

    /** 总开关。关闭后定时基线重建与事件驱动检测都不再执行，但 REST 查询仍可用。 */
    private boolean enabled = true;

    /** 基线学习窗口（天）。窗口越长基线越稳，但对行为变化的适应越慢。 */
    private int baselineWindowDays = 30;

    /** 建立基线所需的最少样本数。低于此值时不做异常判定，避免用两三次登录就给人扣「异地登录」的帽子。 */
    private int minSamplesForBaseline = 10;

    /** 频率类偏离基线的标准差倍数（3σ 原则）。 */
    private double sigmaThreshold = 3.0;

    /** 基线重建的 cron 表达式，默认每天 02:15，避开业务高峰。 */
    private String computeCron = "0 15 2 * * ?";

    /** 是否执行事件驱动的实时检测。关掉只留批量扫描，用于排障时隔离影响。 */
    private boolean realtimeDetectionEnabled = true;

    /** 单租户单次基线重建最多回溯的审计条数。分页扫描的硬上限，防止大租户把夜间任务拖成全天任务。 */
    private int maxScanRecordsPerTenant = 50000;

    /** 审计分页扫描的页大小，受 {@code AuditService.search} 的 500 上限约束。 */
    private int scanPageSize = 500;

    /** 批量扫描默认回看的时间（分钟）。手动触发不传时间范围时使用。 */
    private int defaultScanWindowMinutes = 1440;

    /** 单次批量扫描最多产生的告警条数。风暴抑制：异常往往是成片的，刷满告警表反而淹没真正重要的那一条。 */
    private int maxAlertsPerScan = 200;

    /** 规则未配置 {@code threshold} 时的兜底：同一账号窗口内登录失败次数上限。 */
    private int bruteForceUserThreshold = 5;

    /** 规则未配置 {@code threshold} 时的兜底：同一来源 IP 窗口内登录失败次数上限。 */
    private int bruteForceIpThreshold = 20;

    /** 规则未配置 {@code threshold} 时的兜底：休眠账号判定的静默天数。 */
    private int dormantAccountDays = 90;

    /** 规则未配置 {@code threshold} 时的兜底：不可能旅行的最小地理距离（公里）。 */
    private double impossibleTravelMinDistanceKm = 500d;

    /** 规则未配置 {@code threshold} 时的兜底：窗口内导出类操作条数上限。 */
    private int bulkExportCountThreshold = 5;

    /** 规则未配置 {@code threshold} 时的兜底：单次导出记录数上限。 */
    private int bulkExportRowsThreshold = 1000;

    /** 规则未配置 {@code threshold} 时的兜底：窗口内授权变更事件条数上限。 */
    private int privilegeGrantCountThreshold = 10;

    /** 视为敏感（高权限）的角色编码，被授予即触发权限提升检测。 */
    private List<String> sensitiveRoleCodes = List.of(
            "PLATFORM_ADMIN", "TENANT_ADMIN", "SECURITY_ADMIN", "AUDITOR");

    /**
     * 规则未配置 {@code notify_user_ids} 与 {@code notify_role_codes} 时的兜底收件角色。
     * 安全告警必须有人看见，否则等于没检测。
     */
    private List<String> defaultNotifyRoleCodes = List.of("TENANT_ADMIN", "SECURITY_ADMIN");

    /**
     * 登录类异常（新地理位置 / 新设备 / 非常规时间 / 不可能旅行）命中时，是否额外提醒账号本人。
     *
     * <p>{@code notify_user_ids} 与 {@code notify_role_codes} 收到告警的都是安全运营人员，
     * 而账号被盗时唯一能立即修改密码、终止会话的是本人。ANOMALY_LOGIN 那套模板
     * （邮件 / 短信 / 站内信，中英文各一份）为此准备，正文是「如非本人操作请立即修改密码」，
     * 表述与收件人面向终端用户，不适合发给运营。</p>
     *
     * <p>关闭它只影响面向本人的提醒，运营侧的任何渠道都不受影响。规则的 {@code cooldown_minutes}
     * 同样约束这条提醒，因此同一账号不会被反复通知。</p>
     */
    private boolean notifySubjectOnLoginAnomaly = true;

    /**
     * {@code BLOCK_IP} 自动处置把 IP 加入 DENY 名单后的有效时长（小时）。
     *
     * <p>刻意不做永久封禁：被告警命中的 IP 往往是企业共享的 NAT 出口或运营商的动态地址，
     * 永久封禁会在数小时后开始误判正常用户，且缺少解除机制。
     * 到期自动失效，管理员要延长就在 IP 信誉里手动改成永久。</p>
     */
    private int blockIpHours = 24;

    /** 频率偏离计算时的相对离散度下限，避免零方差基线被一次波动就判成无穷偏离。 */
    private double dispersionFloorRatio = 0.25d;
}
