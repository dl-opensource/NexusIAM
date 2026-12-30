package com.nexusiam.ueba.service;

import com.baomidou.mybatisplus.core.conditions.query.LambdaQueryWrapper;
import com.nexusiam.audit.AuditCategory;
import com.nexusiam.audit.AuditEvent;
import com.nexusiam.audit.AuditRecord;
import com.nexusiam.audit.AuditResult;
import com.nexusiam.audit.AuditService;
import com.nexusiam.audit.AuditSeverity;
import com.nexusiam.common.event.IdentityEvents;
import com.nexusiam.common.tenant.TenantContext;
import com.nexusiam.identity.entity.UserEntity;
import com.nexusiam.identity.mapper.UserMapper;
import com.nexusiam.risk.impl.GeoCatalog;
import com.nexusiam.risk.impl.GeoLocationService;
import com.nexusiam.ueba.dto.DetectionRunRequest;
import com.nexusiam.ueba.entity.AlertEntity;
import com.nexusiam.ueba.entity.AlertRuleEntity;
import com.nexusiam.ueba.entity.UebaBaselineEntity;
import com.nexusiam.ueba.support.ActiveTenants;
import com.nexusiam.ueba.support.AgentToolCallReader;
import com.nexusiam.ueba.support.AnomalyFinding;
import com.nexusiam.ueba.support.AuditHistoryReader;
import com.nexusiam.ueba.support.LoginObservation;
import com.nexusiam.ueba.support.SessionHijackObservation;
import com.nexusiam.ueba.support.Statistics;
import com.nexusiam.ueba.support.Thresholds;
import com.nexusiam.ueba.support.UebaConstants;
import com.nexusiam.ueba.support.UebaProperties;
import com.nexusiam.ueba.support.UebaTime;
import com.nexusiam.ueba.vo.AlertVO;
import com.nexusiam.ueba.vo.BaselineVO;
import com.nexusiam.ueba.vo.DetectionRunVO;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.stereotype.Service;

import java.time.Duration;
import java.time.LocalDate;
import java.time.LocalDateTime;
import java.time.format.DateTimeFormatter;
import java.util.ArrayList;
import java.util.Collection;
import java.util.Comparator;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Set;
import java.util.function.Function;

/**
 * 异常检测引擎。
 *
 * <p>刻意不引入机器学习库，也不做模型打分：产品要求<b>能向安全管理员解释为什么告警</b>，
 * 而这里的全部判据都可直述 —— 阈值比较、集合成员判定（该地点/设备/时段是否出现过）与 3σ 偏离。
 * 黑盒模型无法满足异常解释这项要求。</p>
 *
 * <p>检测分两条路径，因为它们的输入本质不同：</p>
 * <ul>
 *   <li><b>实时</b>（{@link #detectLogin}）：由登录事件驱动，判定「刚刚这一次登录」是否异常。
 *       本次观测的字段来自事件载荷与会话记录，<b>不来自审计表</b>——审计写入是异步的，
 *       事件触发时那一行很可能还没落库，读它会把正常登录判成新设备。</li>
 *   <li><b>批量</b>（{@link #detect}）：回溯一段审计历史，判定需要跨多条记录才能成立的异常
 *       （暴力破解要数失败次数、批量导出要数导出次数、频率异常要按天聚合）。</li>
 * </ul>
 *
 * <p>另有由会话续期事件驱动的入口 {@link #detectSessionHijack}：判据由会话模块在续期时给出，
 * 本模块只把结论转成告警。单独开一个入口是因为它的输入不是登录观测。</p>
 *
 * <p>各条路径产出的都是 {@link AnomalyFinding}，最终一律经
 * {@link AlertService#raise} 落库，因此冷却期抑制、风险联动、自动处置与通知分发只有一份实现。</p>
 */
@Slf4j
@Service
@RequiredArgsConstructor
public class AnomalyDetectionService {

    /** 关联审计 ID 最多带多少条。告警表的 related_audit_ids 只有 512 字符，带太多会被截断成半截 ID。 */
    private static final int MAX_RELATED_AUDIT_IDS = 20;

    /** 证据里列举样本值（IP、账号、角色、工具）的上限，避免证据 JSON 无限膨胀。 */
    private static final int MAX_EVIDENCE_SAMPLES = 10;

    /** 设备指纹在文案里只显示前若干位：完整值是 64 位哈希，写入标题会挤占有效信息的展示空间。 */
    private static final int FINGERPRINT_PREVIEW = 12;

    /**
     * 会写审计记录的导出类事件。
     *
     * <p>只有这一个：{@code AuditController} 的审计日志 CSV 导出与 {@code I18nController} 的导出
     * 不落审计记录，因此本检测看不到它们。纳入监测需要那两个端点先补写审计事件。</p>
     */
    private static final List<String> EXPORT_EVENT_TYPES = List.of("user.export");

    /** 授权变更事件：角色授予与权限授予。 */
    private static final List<String> GRANT_EVENT_TYPES =
            List.of(IdentityEvents.ROLE_GRANTED, IdentityEvents.PERMISSION_GRANTED);

    /** 登录成功审计的过滤条件。 */
    private static final List<AuditCategory> AUTH_CATEGORY = List.of(AuditCategory.AUTHENTICATION);
    private static final List<String> LOGIN_SUCCESS_TYPES = List.of(IdentityEvents.LOGIN_SUCCESS);
    private static final List<String> LOGIN_FAILURE_TYPES = List.of(IdentityEvents.LOGIN_FAILURE);
    private static final List<AuditResult> SUCCESS_ONLY = List.of(AuditResult.SUCCESS);
    private static final List<AuditResult> FAILURE_ONLY = List.of(AuditResult.FAILURE);

    /** 实时检测项：判定对象是「刚刚发生的这一次登录」。 */
    private static final List<String> REALTIME_TYPES = List.of(
            UebaConstants.DT_NEW_GEO, UebaConstants.DT_NEW_DEVICE, UebaConstants.DT_ANOMALY_HOUR,
            UebaConstants.DT_IMPOSSIBLE_TRAVEL, UebaConstants.DT_DORMANT_ACCOUNT);

    /**
     * 批量检测项，顺序即执行顺序。
     *
     * <p>危害最大的排在前面：单次扫描有 {@code maxAlertsPerScan} 限额，受攻击时异常成片出现，
     * 限额触顶后只有先执行的检测项能写入告警。因此「暴力破解」「不可能旅行」优先于「新设备登录」。</p>
     */
    private static final List<String> BATCH_TYPES = List.of(
            UebaConstants.DT_BRUTE_FORCE, UebaConstants.DT_IMPOSSIBLE_TRAVEL,
            UebaConstants.DT_PRIVILEGE_ESCALATION, UebaConstants.DT_BULK_EXPORT,
            UebaConstants.DT_FREQ_DEVIATION, UebaConstants.DT_AGENT_ANOMALY,
            UebaConstants.DT_NEW_GEO, UebaConstants.DT_NEW_DEVICE, UebaConstants.DT_ANOMALY_HOUR);

    private static final DateTimeFormatter MINUTE_FMT = DateTimeFormatter.ofPattern("MM-dd HH:mm");
    private static final DateTimeFormatter DAY_FMT = DateTimeFormatter.ofPattern("yyyy-MM-dd");
    private static final DateTimeFormatter CLOCK_FMT = DateTimeFormatter.ofPattern("yyyy-MM-dd HH:mm:ss");

    private final AlertRuleService ruleService;
    private final AlertService alertService;
    private final BaselineService baselineService;
    private final AuditHistoryReader historyReader;
    private final AgentToolCallReader toolCallReader;
    private final ActiveTenants activeTenants;
    private final UserMapper userMapper;
    private final AuditService auditService;
    private final UebaProperties properties;

    // ============================== 实时检测 ==============================

    /**
     * 对一次登录做实时异常判定。
     *
     * <p>由 {@code UebaEventListener} 在登录成功事件上异步调用。单项检测失败只记日志、
     * 不影响其余项，避免一次基线读取超时让同一次登录的其他判定一起丢失。</p>
     *
     * @return 实际产生的告警；被冷却期抑制或规则未启用时为空列表
     */
    public List<AlertVO> detectLogin(LoginObservation observation) {
        List<AlertVO> raised = new ArrayList<>();
        if (observation == null || observation.getTenantId() == null || observation.getSubjectId() == null) {
            return raised;
        }
        if (!properties.isEnabled() || !properties.isRealtimeDetectionEnabled()) {
            return raised;
        }
        long tenantId = observation.getTenantId();
        Map<String, AlertRuleEntity> rules = rulesByType(tenantId);
        if (rules.isEmpty()) {
            return raised;
        }
        // 一次登录可能同时命中多项检测，共用一个去重集合，与批量扫描的语义保持一致
        Set<String> inRunKeys = new HashSet<>();
        for (String detectionType : REALTIME_TYPES) {
            AlertRuleEntity rule = rules.get(detectionType);
            if (rule == null) {
                continue;
            }
            try {
                raiseRealtime(raised, inRunKeys, realtimeFinding(observation, rule, detectionType));
            } catch (Exception e) {
                log.warn("实时检测 {} 执行失败 tenantId={} userId={}：{}",
                        detectionType, tenantId, observation.getSubjectId(), e.getMessage());
            }
        }
        return raised;
    }

    private AnomalyFinding realtimeFinding(LoginObservation observation, AlertRuleEntity rule,
                                           String detectionType) {
        return switch (detectionType) {
            case UebaConstants.DT_NEW_GEO -> detectNewGeo(observation, rule);
            case UebaConstants.DT_NEW_DEVICE -> detectNewDevice(observation, rule);
            case UebaConstants.DT_ANOMALY_HOUR -> detectAnomalyHour(observation, rule);
            case UebaConstants.DT_IMPOSSIBLE_TRAVEL -> detectImpossibleTravelRealtime(observation, rule);
            case UebaConstants.DT_DORMANT_ACCOUNT -> detectDormantAccount(observation, rule);
            default -> null;
        };
    }

    private void raiseRealtime(List<AlertVO> out, Set<String> inRunKeys, AnomalyFinding finding) {
        if (finding == null) {
            return;
        }
        AlertEntity alert = alertService.raise(finding, inRunKeys);
        if (alert != null) {
            out.add(AlertVO.from(alert));
        }
    }

    /**
     * 把一次已判定的会话劫持转成告警。
     *
     * <p>刻意与 {@link #detectLogin} 分成两个入口：会话劫持发生在<b>登录之后</b>的续期时刻，
     * 输入不是登录观测，并入 {@link LoginObservation} 会使「本次登录的设备/地点」指向错误的时间点。</p>
     *
     * <p>走实时路径而非批量扫描：平台种子规则 {@code RULE_SESSION_HIJACK} 的判定窗口只有 5 分钟，
     * 而批量扫描每晚 02:15 执行一次，窗口即 02:10–02:15，白天发生的劫持不会被扫到且无任何报错。
     * 事件驱动没有窗口问题，告警也能与 {@code SessionService} 的强制下线同时到达。</p>
     *
     * @return 落库的告警；规则未配置或已停用、以及处在冷却期内时返回 null
     */
    public AlertVO detectSessionHijack(SessionHijackObservation observation) {
        if (observation == null || observation.getTenantId() == null || observation.getSubjectId() == null) {
            return null;
        }
        if (!properties.isEnabled() || !properties.isRealtimeDetectionEnabled()) {
            return null;
        }
        AlertRuleEntity rule = rulesByType(observation.getTenantId()).get(UebaConstants.DT_SESSION_HIJACK);
        if (rule == null) {
            return null;
        }
        // 一次事件只产出一条判定，不需要本轮去重集合；跨事件的重复由规则冷却期负责
        AlertEntity alert = alertService.raise(sessionHijackFinding(observation, rule), null);
        return alert == null ? null : AlertVO.from(alert);
    }

    /**
     * 会话劫持的证据与解释。
     *
     * <p>不重新判定，因此没有阈值、基线或「返回 null 表示正常」的分支：事件到达即判据成立。
     * 这里只负责把依据写清楚，使管理员能区分真实的令牌外泄与换网络换设备的正常出差。</p>
     */
    private AnomalyFinding sessionHijackFinding(SessionHijackObservation observation, AlertRuleEntity rule) {
        long tenantId = observation.getTenantId();
        String subjectName = firstNonBlank(observation.getSubjectName(),
                userName(tenantId, observation.getSubjectId()));
        String display = subjectName == null
                ? UebaConstants.SUBJECT_USER + "#" + observation.getSubjectId() : subjectName;
        String originalWhere = where(observation.getOriginalIp(), observation.getOriginalCountry());
        String currentWhere = where(observation.getCurrentIp(), observation.getCurrentCountry());
        String originalFp = observation.getOriginalDeviceFingerprint();
        String currentFp = observation.getCurrentDeviceFingerprint();

        Map<String, Object> evidence = new LinkedHashMap<>();
        evidence.put("sessionId", observation.getSessionId());
        evidence.put("originalIp", observation.getOriginalIp());
        evidence.put("currentIp", observation.getCurrentIp());
        evidence.put("originalGeo", GeoCatalog.nameOf(observation.getOriginalCountry()));
        evidence.put("currentGeo", GeoCatalog.nameOf(observation.getCurrentCountry()));
        evidence.put("originalNetworkSegment", observation.getOriginalSegment());
        evidence.put("currentNetworkSegment", observation.getCurrentSegment());
        evidence.put("originalDeviceFingerprint", originalFp);
        evidence.put("currentDeviceFingerprint", currentFp);
        evidence.put("sessionLoginAt", observation.getSessionLoginAt());
        // 判据与原文一致：两个条件必须同时成立，只写「IP 变了」会被误解为一次切网即告警
        evidence.put("criteria", "来源 IP 跨网段（" + orUnknown(observation.getOriginalSegment())
                + " → " + orUnknown(observation.getCurrentSegment()) + "）且设备指纹同时变化");
        evidence.put("judgedBy", "SessionService.detectHijack");
        // 该键名是 AlertService.assessRisk 取风险上下文时约定的
        evidence.put("deviceFingerprint", currentFp);

        String explain = String.format(
                "会话 %s 建立于 %s，来源 %s、网段 %s、设备指纹 %s；本次续期时来源变为 %s、网段 %s、设备指纹 %s。"
                        + "「IP 跨网段」与「设备指纹变化」同时成立，符合会话令牌被复制到另一台设备上继续使用的特征："
                        + "同一个人换网络通常不会连设备指纹一起换。系统已按会话劫持策略强制终止该会话，"
                        + "持有原令牌的双方都需要重新认证。",
                firstNonBlank(observation.getSessionId(), "未知会话"),
                observation.getSessionLoginAt() == null ? "未知时间"
                        : observation.getSessionLoginAt().format(CLOCK_FMT),
                originalWhere, orUnknown(observation.getOriginalSegment()),
                shorten(originalFp, FINGERPRINT_PREVIEW),
                currentWhere, orUnknown(observation.getCurrentSegment()),
                shorten(currentFp, FINGERPRINT_PREVIEW));

        return base(tenantId, rule, UebaConstants.DT_SESSION_HIJACK)
                .subjectType(UebaConstants.SUBJECT_USER)
                .subjectId(observation.getSubjectId())
                .subjectName(display)
                .title(String.format("%s 的会话疑似被劫持：%s → %s", display, originalWhere, currentWhere))
                .observedAt(observation.getObservedAt())
                // ip 取本次续期的来源：BLOCK_IP 要封的是持有令牌的一方，而非受害者的常用地址
                .ip(observation.getCurrentIp())
                .geo(GeoCatalog.nameOf(observation.getCurrentCountry()))
                .evidence(evidence)
                .explainText(explain)
                .build();
    }

    /** 单个主体的可读名。查不到返回 null，由调用方回落到 {@code 类型#ID}，不构造名字。 */
    private String userName(long tenantId, Long userId) {
        UserEntity user = userMapper.selectOne(new LambdaQueryWrapper<UserEntity>()
                .select(UserEntity::getUsername, UserEntity::getDisplayName, UserEntity::getNickname)
                .eq(UserEntity::getTenantId, tenantId)
                .eq(UserEntity::getId, userId));
        return user == null ? null
                : firstNonBlank(user.getDisplayName(), user.getNickname(), user.getUsername());
    }

    /** 「IP（地点）」的展示形式。IP 缺失时只写地点，不写 null 或占位符。 */
    private String where(String ip, String country) {
        String geo = GeoCatalog.nameOf(country);
        if (ip == null || ip.isBlank()) {
            return geo;
        }
        return ip + "（" + geo + "）";
    }

    // ============================== 批量扫描 ==============================

    /**
     * 对单个租户跑一轮批量检测。
     *
     * <p>手动触发与定时任务共用这一个入口，区别只在 {@code dryRun}：试运行走完全部判定与解释生成，
     * 但不落库、不通知、不处置，并同样报告「这条在冷却期内」，使试运行条数与实际运行一致，
     * 可据此判断阈值是否合适。</p>
     */
    public DetectionRunVO detect(long tenantId, DetectionRunRequest request) {
        long startedAt = System.currentTimeMillis();
        DetectionRunRequest query = request == null ? new DetectionRunRequest() : request;
        Map<String, AlertRuleEntity> rules = filterTypes(rulesByType(tenantId), query.getDetectionTypes());
        Scan scan = new Scan(tenantId, query, rules);
        if (!properties.isEnabled()) {
            scan.result.setElapsedMs(System.currentTimeMillis() - startedAt);
            scan.skipAll("UEBA 已关闭（nexusiam.ueba.enabled=false）");
            return scan.result;
        }
        int evaluated = 0;
        for (String detectionType : BATCH_TYPES) {
            AlertRuleEntity rule = rules.get(detectionType);
            if (rule == null) {
                continue;
            }
            evaluated++;
            try {
                runBatchDetector(scan, detectionType, rule);
            } catch (Exception e) {
                // 单项检测失败只记跳过原因，避免某租户的脏数据导致其余检测一并中止
                log.warn("租户 {} 的批量检测 {} 执行失败：{}", tenantId, detectionType, e.getMessage());
                scan.skip(detectionType, "检测执行异常：" + e.getMessage());
            }
        }
        scan.result.setRulesEvaluated(evaluated);
        if (rules.containsKey(UebaConstants.DT_DORMANT_ACCOUNT)) {
            scan.skip(UebaConstants.DT_DORMANT_ACCOUNT,
                    "休眠账号激活是实时检测项：判定依据是「长期静默之后的那一次登录」，"
                            + "批量回溯无法确定哪一次才是激活点，本项由登录事件监听器负责");
        }
        if (rules.containsKey(UebaConstants.DT_SESSION_HIJACK)) {
            scan.skip(UebaConstants.DT_SESSION_HIJACK,
                    "会话劫持是实时检测项：判据由会话模块在续期时当场给出，命中即强制下线，"
                            + "本项由会话劫持事件监听器负责；它的种子规则窗口只有 5 分钟，"
                            + "而批量扫描每晚只跑一次，回溯窗口对不上");
        }
        scan.finish(startedAt);
        return scan.result;
    }

    /**
     * 对全部未归档租户跑一轮批量检测，供定时任务调用。
     *
     * <p>单个租户失败只记日志、不中断整轮，避免一个租户的异常数据让其他租户当晚都没有检测。</p>
     *
     * <p>逐租户 {@code runAs}：检测会写告警、发通知、执行自动处置，下游需要知道所属租户。
     * 调度线程没有请求上下文，必须显式切换。</p>
     */
    public List<DetectionRunVO> detectAllTenants(DetectionRunRequest request) {
        List<DetectionRunVO> results = new ArrayList<>();
        for (Long tenantId : activeTenants.ids()) {
            try {
                DetectionRunVO run = TenantContext.runAs(tenantId, true, true, () -> detect(tenantId, request));
                if (run.getFindings() > 0 || run.getAlertsRaised() > 0) {
                    log.info("租户 {} 批量检测：命中 {} 项，产生 {} 条告警，抑制 {} 条",
                            tenantId, run.getFindings(), run.getAlertsRaised(), run.getSuppressed());
                }
                results.add(run);
            } catch (Exception e) {
                log.error("租户 {} 的批量异常检测失败：{}", tenantId, e.getMessage(), e);
            }
        }
        return results;
    }

    /**
     * 管理员手动触发一轮检测，并留痕。
     *
     * <p>与 {@link #detect} 的唯一差别是多写一条审计：定时任务每晚对每个租户各跑一轮，
     * 逐租户落审计会让审计链充满噪声；手动触发是<b>人为动作</b>，{@code dryRun=false} 时会真的
     * 写告警、发通知、执行自动处置（可能封 IP、停用户），因此「谁在何时用什么窗口跑了真检测」
     * 必须可追溯，否则误触发造成的批量封禁查不到源头。</p>
     *
     * <p>操作人不在这里取：{@code AuditService.enrich} 从当前 {@code SecurityContext} 补齐
     * actorType / actorId / actorName / actorIp，控制器线程上这些均已就绪。</p>
     */
    public DetectionRunVO detectManually(long tenantId, DetectionRunRequest request) {
        DetectionRunRequest query = request == null ? new DetectionRunRequest() : request;
        DetectionRunVO result = detect(tenantId, query);
        auditManualRun(tenantId, query, result);
        return result;
    }

    private void auditManualRun(long tenantId, DetectionRunRequest request, DetectionRunVO result) {
        AuditEvent event = AuditEvent.builder()
                .tenantId(tenantId)
                .category(AuditCategory.SYSTEM)
                .eventType("ueba.detection_run")
                .action("detection_run")
                .result(AuditResult.SUCCESS)
                // 实际运行会写告警并触发自动处置，按 WARN 记，便于在审计检索里与只读动作区分
                .severity(request.isDryRun() ? AuditSeverity.INFO : AuditSeverity.WARN)
                .targetType(UebaConstants.TARGET_TYPE_UEBA_RUN)
                .targetId(String.valueOf(tenantId))
                .targetName("租户 " + tenantId + " 手动异常扫描")
                .resource(UebaConstants.RESOURCE_UEBA)
                .occurredAt(LocalDateTime.now())
                .build();
        event.addDetail("dryRun", request.isDryRun());
        event.addDetail("from", request.getFrom());
        event.addDetail("to", request.getTo());
        event.addDetail("detectionTypes", request.getDetectionTypes());
        event.addDetail("subjectId", request.getSubjectId());
        event.addDetail("rulesEvaluated", result.getRulesEvaluated());
        event.addDetail("findings", result.getFindings());
        event.addDetail("alertsRaised", result.getAlertsRaised());
        event.addDetail("suppressed", result.getSuppressed());
        event.addDetail("truncated", result.getTruncated());
        event.addDetail("auditRecordsScanned", result.getAuditRecordsScanned());
        event.addDetail("scanTruncated", result.isScanTruncated());
        event.addDetail("skipped", result.getSkipped());
        event.addDetail("elapsedMs", result.getElapsedMs());
        auditService.record(event);
    }

    private void runBatchDetector(Scan scan, String detectionType, AlertRuleEntity rule) {
        switch (detectionType) {
            case UebaConstants.DT_BRUTE_FORCE -> detectBruteForce(scan, rule);
            case UebaConstants.DT_IMPOSSIBLE_TRAVEL -> detectImpossibleTravelBatch(scan, rule);
            case UebaConstants.DT_PRIVILEGE_ESCALATION -> detectPrivilegeEscalation(scan, rule);
            case UebaConstants.DT_BULK_EXPORT -> detectBulkExport(scan, rule);
            case UebaConstants.DT_FREQ_DEVIATION -> detectFreqDeviation(scan, rule);
            case UebaConstants.DT_AGENT_ANOMALY -> detectAgentAnomaly(scan, rule);
            case UebaConstants.DT_NEW_GEO, UebaConstants.DT_NEW_DEVICE, UebaConstants.DT_ANOMALY_HOUR ->
                    detectLoginNoveltyBatch(scan, rule, detectionType);
            default -> scan.skip(detectionType, "该检测类型没有对应的批量检测实现");
        }
    }

    // ============================== 暴力破解 ==============================

    /**
     * 暴力破解。
     *
     * <p>同时按「被尝试的账号」与「来源 IP」两个方向聚合：这是两种攻击形态，处置方式不同 ——
     * 单账号密集失败要锁账号并要求 MFA，单 IP 打散到大量账号（凭证填充）要封 IP。
     * 只按账号聚合会漏掉后者：攻击者对每个账号只试两三次，任何单账号阈值都不触发，
     * 但一个 IP 一晚可尝试数万个账号。</p>
     *
     * <p>账号方向按 {@code actor_name}（被尝试的用户名）而非 {@code actor_id} 聚合：
     * 登录失败时账号往往不存在，{@code actor_id} 为 null，按它聚合会把所有「用户名不存在」的
     * 尝试合并成一条，丢掉最有价值的信息。</p>
     */
    private void detectBruteForce(Scan scan, AlertRuleEntity rule) {
        LocalDateTime from = scan.windowFrom(rule);
        Thresholds threshold = Thresholds.of(rule.getThreshold());
        int userThreshold = threshold.intOf(UebaConstants.TH_USER_FAILURES,
                properties.getBruteForceUserThreshold(), 1, 100_000);
        int ipThreshold = threshold.intOf(UebaConstants.TH_IP_FAILURES,
                properties.getBruteForceIpThreshold(), 1, 1_000_000);

        List<AuditRecord> failures = scan.inWindow(scan.loginFailures(), from);
        if (failures.isEmpty()) {
            scan.skip(UebaConstants.DT_BRUTE_FORCE, "窗口内没有登录失败记录");
            return;
        }

        Map<String, List<AuditRecord>> byAccount = new LinkedHashMap<>();
        Map<String, List<AuditRecord>> byIp = new LinkedHashMap<>();
        for (AuditRecord record : failures) {
            String account = firstNonBlank(record.getActorName(), record.getActorId());
            if (account != null) {
                byAccount.computeIfAbsent(account.trim(), key -> new ArrayList<>()).add(record);
            }
            if (record.getActorIp() != null && !record.getActorIp().isBlank()) {
                byIp.computeIfAbsent(record.getActorIp().trim(), key -> new ArrayList<>()).add(record);
            }
        }

        int emitted = 0;
        for (Map.Entry<String, List<AuditRecord>> entry : byAccount.entrySet()) {
            List<AuditRecord> records = entry.getValue();
            if (records.size() <= userThreshold) {
                continue;
            }
            Long subjectId = subjectIdOfRecords(records, UebaConstants.SUBJECT_USER, entry.getKey());
            if (!scan.matchesSubjectFilter(UebaConstants.SUBJECT_USER, subjectId)) {
                continue;
            }
            emit(scan, bruteForceAccountFinding(scan, rule, entry.getKey(), subjectId, records,
                    userThreshold, from));
            emitted++;
        }
        for (Map.Entry<String, List<AuditRecord>> entry : byIp.entrySet()) {
            List<AuditRecord> records = entry.getValue();
            if (records.size() <= ipThreshold) {
                continue;
            }
            // 指定主体过滤时不产出以 IP 为主体的告警：查询目标是该主体，无关 IP 会淹没结果
            if (scan.subjectFilter != null) {
                continue;
            }
            emit(scan, bruteForceIpFinding(scan, rule, entry.getKey(), records, ipThreshold, from));
            emitted++;
        }
        if (emitted == 0) {
            scan.skip(UebaConstants.DT_BRUTE_FORCE, "窗口内共 " + failures.size() + " 次登录失败，"
                    + "单账号最高 " + maxGroupSize(byAccount) + " 次（阈值 " + userThreshold
                    + "），单 IP 最高 " + maxGroupSize(byIp) + " 次（阈值 " + ipThreshold + "），均未超限");
        }
    }

    private AnomalyFinding bruteForceAccountFinding(Scan scan, AlertRuleEntity rule, String account,
                                                    Long subjectId, List<AuditRecord> records,
                                                    int threshold, LocalDateTime from) {
        Set<String> ips = distinctValues(records, AuditRecord::getActorIp);
        Map<String, Long> reasons = countBy(records, AuditRecord::getErrorCode);
        String baseSeverity = normalSeverity(rule.getSeverity());
        String severity = escalate(rule.getSeverity(), records.size(), threshold);
        Map<String, Object> evidence = new LinkedHashMap<>();
        putWindow(evidence, rule, from, scan.to);
        evidence.put("aggregatedBy", "ACCOUNT");
        evidence.put("attemptedAccount", account);
        evidence.put("failures", records.size());
        evidence.put("threshold", threshold);
        evidence.put("thresholdSource", sourceOf(rule, UebaConstants.TH_USER_FAILURES));
        evidence.put("distinctIpCount", ips.size());
        evidence.put("ips", sample(ips));
        evidence.put("failureReasons", reasons);
        evidence.put("ruleSeverity", baseSeverity);
        evidence.put("severityEscalated", !severity.equals(baseSeverity));

        String explain = String.format(
                "%s 至 %s 期间，账号 %s 共出现 %d 次登录失败，超过阈值 %d 次；来源 IP 共 %d 个（%s）；"
                        + "失败原因分布：%s。首次失败 %s，末次失败 %s。",
                from.format(MINUTE_FMT), scan.to.format(MINUTE_FMT), account, records.size(), threshold,
                ips.size(), String.join("、", sample(ips)), describeCounts(reasons),
                earliest(records).format(CLOCK_FMT), latest(records).format(CLOCK_FMT));
        return base(scan.tenantId, rule, UebaConstants.DT_BRUTE_FORCE)
                .severity(severity)
                .subjectType(UebaConstants.SUBJECT_USER)
                .subjectId(subjectId)
                .subjectName(account)
                .title(String.format("账号 %s 在 %d 分钟内登录失败 %d 次",
                        account, minutesBetween(from, scan.to), records.size()))
                .observedAt(latest(records))
                .ip(mostFrequent(records, AuditRecord::getActorIp))
                .relatedAuditIds(idsOf(records))
                .evidence(evidence)
                .explainText(explain)
                .build();
    }

    private AnomalyFinding bruteForceIpFinding(Scan scan, AlertRuleEntity rule, String ip,
                                               List<AuditRecord> records, int threshold,
                                               LocalDateTime from) {
        Set<String> accounts = distinctValues(records, AuditRecord::getActorName);
        Map<String, Long> reasons = countBy(records, AuditRecord::getErrorCode);
        String baseSeverity = normalSeverity(rule.getSeverity());
        String severity = escalate(rule.getSeverity(), records.size(), threshold);
        Map<String, Object> evidence = new LinkedHashMap<>();
        putWindow(evidence, rule, from, scan.to);
        evidence.put("aggregatedBy", "IP");
        evidence.put("sourceIp", ip);
        evidence.put("failures", records.size());
        evidence.put("threshold", threshold);
        evidence.put("thresholdSource", sourceOf(rule, UebaConstants.TH_IP_FAILURES));
        evidence.put("distinctAccountCount", accounts.size());
        evidence.put("attemptedAccounts", sample(accounts));
        evidence.put("failureReasons", reasons);
        evidence.put("ruleSeverity", baseSeverity);
        evidence.put("severityEscalated", !severity.equals(baseSeverity));
        evidence.put("credentialStuffing", accounts.size() >= 10);

        String explain = String.format(
                "%s 至 %s 期间，来源 IP %s 共触发 %d 次登录失败，超过阈值 %d 次，涉及 %d 个不同账号（%s）；"
                        + "失败原因分布：%s。%s",
                from.format(MINUTE_FMT), scan.to.format(MINUTE_FMT), ip, records.size(), threshold,
                accounts.size(), String.join("、", sample(accounts)), describeCounts(reasons),
                accounts.size() >= 10
                        ? "同一 IP 打散到大量账号，符合凭证 stuffing（撞库）特征，而非针对单个账号的口令猜测。"
                        : "失败集中在少量账号上，符合针对特定账号的口令猜测特征。");
        return base(scan.tenantId, rule, UebaConstants.DT_BRUTE_FORCE)
                .severity(severity)
                .subjectType(UebaConstants.SUBJECT_IP)
                .subjectId(UebaConstants.pseudoSubjectId(UebaConstants.SUBJECT_IP, ip))
                .subjectName(ip)
                .title(String.format("来源 IP %s 在 %d 分钟内触发 %d 次登录失败",
                        ip, minutesBetween(from, scan.to), records.size()))
                .observedAt(latest(records))
                .ip(ip)
                .relatedAuditIds(idsOf(records))
                .evidence(evidence)
                .explainText(explain)
                .build();
    }

    // ============================== 不可能旅行 ==============================

    /**
     * 不可能旅行（批量）：在同一主体的相邻两次成功登录之间做地理距离与时间间隔的比值判定。
     *
     * <p>判据复用风险模块的 {@link GeoCatalog#isImpossibleTravel}，以民航巡航速度 900km/h 为上限
     * 并留 1 小时机场缓冲。不另写一套速度常数，否则两个模块会对同一段行程给出矛盾结论，
     * 而管理员同时看到两者的输出。</p>
     */
    private void detectImpossibleTravelBatch(Scan scan, AlertRuleEntity rule) {
        LocalDateTime from = scan.windowFrom(rule);
        Thresholds threshold = Thresholds.of(rule.getThreshold());
        double minDistance = threshold.doubleOf(UebaConstants.TH_MIN_DISTANCE_KM,
                properties.getImpossibleTravelMinDistanceKm(), 0d, 20_000d);

        List<AuditRecord> logins = scan.inWindow(scan.loginSuccesses(), from);
        if (logins.size() < 2) {
            scan.skip(UebaConstants.DT_IMPOSSIBLE_TRAVEL,
                    "窗口内成功登录不足 2 条（实际 " + logins.size() + " 条），无法构成相邻两次登录的比较");
            return;
        }
        Map<String, List<AuditRecord>> bySubject = groupBySubject(logins);
        int emitted = 0;
        for (Map.Entry<String, List<AuditRecord>> entry : bySubject.entrySet()) {
            List<AuditRecord> records = entry.getValue();
            records.sort(Comparator.comparing(AuditRecord::getCreatedAt));
            AuditRecord previous = null;
            String previousCountry = null;
            for (AuditRecord current : records) {
                String country = scan.countryOf(current);
                if (previous != null && previousCountry != null && country != null) {
                    AnomalyFinding finding = travelFinding(scan, rule, previous, previousCountry,
                            current, country, minDistance);
                    if (finding != null && scan.matchesSubjectFilter(finding.getSubjectType(),
                            finding.getSubjectId())) {
                        emit(scan, finding);
                        emitted++;
                    }
                }
                previous = current;
                previousCountry = country;
            }
        }
        if (emitted == 0) {
            scan.skip(UebaConstants.DT_IMPOSSIBLE_TRAVEL, "窗口内 " + bySubject.size()
                    + " 个主体的相邻两次登录均未达到不可能旅行判据（最小距离阈值 "
                    + Statistics.format(minDistance) + " 公里）");
        }
    }

    /** 不可能旅行（实时）：拿本次登录与审计里上一次成功登录比较。 */
    private AnomalyFinding detectImpossibleTravelRealtime(LoginObservation observation, AlertRuleEntity rule) {
        Thresholds threshold = Thresholds.of(rule.getThreshold());
        double minDistance = threshold.doubleOf(UebaConstants.TH_MIN_DISTANCE_KM,
                properties.getImpossibleTravelMinDistanceKm(), 0d, 20_000d);
        AuditRecord previous = lastLoginBefore(observation);
        if (previous == null || previous.getCreatedAt() == null) {
            return null;
        }
        String previousCountry = historyReader.countryOf(previous, observation.getTenantId(), null);
        String country = observation.getGeoCountry();
        if (previousCountry == null || country == null || previousCountry.equals(country)) {
            return null;
        }
        double distance = GeoCatalog.distanceKm(previousCountry, country);
        if (distance < 0 || distance < minDistance) {
            return null;
        }
        long minutes = Math.max(0L, Duration.between(previous.getCreatedAt(), observation.getObservedAt()).toMinutes());
        if (!GeoCatalog.isImpossibleTravel(distance, minutes)) {
            return null;
        }
        Map<String, Object> evidence = new LinkedHashMap<>();
        evidence.put("mode", "REALTIME");
        evidence.put("previousLoginAt", previous.getCreatedAt());
        evidence.put("previousGeo", previousCountry);
        evidence.put("previousGeoName", GeoCatalog.nameOf(previousCountry));
        evidence.put("previousIp", previous.getActorIp());
        evidence.put("previousAuditId", previous.getId());
        evidence.put("currentLoginAt", observation.getObservedAt());
        evidence.put("currentGeo", country);
        evidence.put("currentGeoName", geoName(observation));
        evidence.put("currentIp", observation.getIp());
        evidence.put("sessionId", observation.getSessionId());
        evidence.put("distanceKm", Statistics.round2(distance));
        evidence.put("elapsedMinutes", minutes);
        evidence.put("requiredSpeedKmh", Statistics.round2(requiredSpeed(distance, minutes)));
        evidence.put("minDistanceKm", minDistance);
        evidence.put("minDistanceSource", sourceOf(rule, UebaConstants.TH_MIN_DISTANCE_KM));

        String explain = String.format(
                "上一次成功登录于 %s 来自 %s（IP %s），本次于 %s 来自 %s（IP %s），两地直线距离约 %s 公里，"
                        + "间隔 %d 分钟。要在这么短时间内完成位移需要约 %s 公里/小时，超过民航巡航速度 900 公里/小时，"
                        + "同一凭证不可能由同一个人在两地先后使用。",
                previous.getCreatedAt().format(CLOCK_FMT),
                geoLabel(previousCountry, GeoCatalog.nameOf(previousCountry)), previous.getActorIp(),
                observation.getObservedAt().format(CLOCK_FMT),
                geoLabel(country, geoName(observation)), observation.getIp(),
                Statistics.format(distance), minutes, Statistics.format(requiredSpeed(distance, minutes)));
        return base(observation.getTenantId(), rule, UebaConstants.DT_IMPOSSIBLE_TRAVEL)
                .subjectType(subjectTypeOf(observation))
                .subjectId(observation.getSubjectId())
                .subjectName(observation.getSubjectName())
                .title(String.format("%s 出现不可能旅行：%s → %s，间隔 %d 分钟",
                        observation.getSubjectName(), GeoCatalog.nameOf(previousCountry),
                        geoName(observation), minutes))
                .observedAt(observation.getObservedAt())
                .ip(observation.getIp())
                .geo(geoName(observation))
                .relatedAuditIds(previous.getId() == null ? List.of() : List.of(previous.getId()))
                .evidence(evidence)
                .explainText(explain)
                .build();
    }

    private AnomalyFinding travelFinding(Scan scan, AlertRuleEntity rule, AuditRecord previous,
                                         String previousCountry, AuditRecord current, String country,
                                         double minDistance) {
        if (previousCountry.equals(country)) {
            return null;
        }
        double distance = GeoCatalog.distanceKm(previousCountry, country);
        if (distance < 0 || distance < minDistance) {
            return null;
        }
        long minutes = Math.max(0L, Duration.between(previous.getCreatedAt(), current.getCreatedAt()).toMinutes());
        if (!GeoCatalog.isImpossibleTravel(distance, minutes)) {
            return null;
        }
        String subjectType = AuditHistoryReader.subjectTypeOf(current.getActorType());
        Long subjectId = AuditHistoryReader.subjectIdOf(current.getActorId());
        if (subjectType == null || subjectId == null) {
            return null;
        }
        Map<String, Object> evidence = new LinkedHashMap<>();
        evidence.put("mode", "BATCH");
        evidence.put("previousLoginAt", previous.getCreatedAt());
        evidence.put("previousGeo", previousCountry);
        evidence.put("previousGeoName", GeoCatalog.nameOf(previousCountry));
        evidence.put("previousIp", previous.getActorIp());
        evidence.put("currentLoginAt", current.getCreatedAt());
        evidence.put("currentGeo", country);
        evidence.put("currentGeoName", GeoCatalog.nameOf(country));
        evidence.put("currentIp", current.getActorIp());
        evidence.put("distanceKm", Statistics.round2(distance));
        evidence.put("elapsedMinutes", minutes);
        evidence.put("requiredSpeedKmh", Statistics.round2(requiredSpeed(distance, minutes)));
        evidence.put("minDistanceKm", minDistance);
        evidence.put("minDistanceSource", sourceOf(rule, UebaConstants.TH_MIN_DISTANCE_KM));

        String explain = String.format(
                "该账号上一次成功登录于 %s 来自 %s（IP %s），紧接着于 %s 从 %s（IP %s）登录成功，"
                        + "两地直线距离约 %s 公里，间隔 %d 分钟。要在这么短时间内完成位移需要约 %s 公里/小时，"
                        + "超过民航巡航速度 900 公里/小时，同一凭证不可能由同一个人在两地先后使用。",
                previous.getCreatedAt().format(CLOCK_FMT),
                geoLabel(previousCountry, GeoCatalog.nameOf(previousCountry)), previous.getActorIp(),
                current.getCreatedAt().format(CLOCK_FMT),
                geoLabel(country, GeoCatalog.nameOf(country)), current.getActorIp(),
                Statistics.format(distance), minutes, Statistics.format(requiredSpeed(distance, minutes)));
        List<Long> related = new ArrayList<>(2);
        if (previous.getId() != null) {
            related.add(previous.getId());
        }
        if (current.getId() != null) {
            related.add(current.getId());
        }
        return base(scan.tenantId, rule, UebaConstants.DT_IMPOSSIBLE_TRAVEL)
                .subjectType(subjectType)
                .subjectId(subjectId)
                .subjectName(current.getActorName())
                .title(String.format("%s 出现不可能旅行：%s → %s，间隔 %d 分钟",
                        current.getActorName(), GeoCatalog.nameOf(previousCountry),
                        GeoCatalog.nameOf(country), minutes))
                .observedAt(current.getCreatedAt())
                .ip(current.getActorIp())
                .geo(GeoCatalog.nameOf(country))
                .relatedAuditIds(related)
                .evidence(evidence)
                .explainText(explain)
                .build();
    }

    // ============================== 新地点 / 新设备 / 非常规时间 ==============================

    /** 实时：登录地点从未在该主体的基线里出现过。 */
    private AnomalyFinding detectNewGeo(LoginObservation observation, AlertRuleEntity rule) {
        Map<String, UebaBaselineEntity> known = baselineService.buckets(observation.getTenantId(),
                subjectTypeOf(observation), observation.getSubjectId(), UebaConstants.DIM_LOGIN_GEO);
        String insufficient = insufficientBaseline(known, rule, "登录地点");
        if (insufficient != null) {
            log.debug("跳过新地点判定：{}", insufficient);
            return null;
        }
        String country = observation.getGeoCountry();
        if (country == null || country.isBlank()
                || GeoLocationService.UNKNOWN.equals(country) || GeoLocationService.LAN.equals(country)) {
            // 定位不到来源地则无判定依据。内网登录同理：所有内网出口归为 LAN，
            // 当成一个「地点」会让首次从办公网登录的人全部命中
            log.debug("跳过新地点判定：来源地无法定位或为内网（{}）", country);
            return null;
        }
        if (known.containsKey(country)) {
            return null;
        }
        int samples = totalSamples(known);
        Map<String, Object> evidence = new LinkedHashMap<>();
        evidence.put("observedGeo", country);
        evidence.put("observedGeoName", geoName(observation));
        evidence.put("knownGeos", describeBuckets(known, 8));
        evidence.put("knownGeoCount", known.size());
        evidence.put("baselineSamples", samples);
        evidence.put("baselineWindowDays", properties.getBaselineWindowDays());
        evidence.put("minSamples", minSamplesOf(rule));
        evidence.put("minSamplesSource", sourceOf(rule, UebaConstants.TH_MIN_SAMPLES));
        evidence.put("ip", observation.getIp());
        evidence.put("sessionId", observation.getSessionId());

        String explain = String.format(
                "本次登录地点为 %s，而该账号最近 %d 天的登录基线里只出现过 %d 个地点（共 %d 次登录）：%s。"
                        + "本次地点不在其中，判定为新地理位置登录。",
                geoLabel(country, geoName(observation)), properties.getBaselineWindowDays(),
                known.size(), samples, String.join("、", describeBuckets(known, 8)));
        return base(observation.getTenantId(), rule, UebaConstants.DT_NEW_GEO)
                .subjectType(subjectTypeOf(observation))
                .subjectId(observation.getSubjectId())
                .subjectName(observation.getSubjectName())
                .title(String.format("%s 从新的地理位置登录：%s", observation.getSubjectName(),
                        geoName(observation)))
                .observedAt(observation.getObservedAt())
                .ip(observation.getIp())
                .geo(geoName(observation))
                .evidence(evidence)
                .explainText(explain)
                .build();
    }

    /** 实时：登录设备指纹从未在该主体的基线里出现过。 */
    private AnomalyFinding detectNewDevice(LoginObservation observation, AlertRuleEntity rule) {
        String fingerprint = observation.getDeviceFingerprint();
        if (fingerprint == null || fingerprint.isBlank()) {
            log.debug("跳过新设备判定：本次登录没有设备指纹");
            return null;
        }
        Map<String, UebaBaselineEntity> known = baselineService.buckets(observation.getTenantId(),
                subjectTypeOf(observation), observation.getSubjectId(), UebaConstants.DIM_LOGIN_DEVICE);
        String insufficient = insufficientBaseline(known, rule, "使用设备");
        if (insufficient != null) {
            log.debug("跳过新设备判定：{}", insufficient);
            return null;
        }
        if (known.containsKey(fingerprint)) {
            return null;
        }
        int samples = totalSamples(known);
        LocalDateTime lastSeen = known.values().stream()
                .map(UebaBaselineEntity::getLastSeenAt)
                .filter(Objects::nonNull)
                .max(Comparator.naturalOrder())
                .orElse(null);
        Map<String, Object> evidence = new LinkedHashMap<>();
        evidence.put("observedDeviceFingerprint", fingerprint);
        evidence.put("knownDeviceCount", known.size());
        evidence.put("knownDeviceLastUsedAt", lastSeen);
        evidence.put("baselineSamples", samples);
        evidence.put("baselineWindowDays", properties.getBaselineWindowDays());
        evidence.put("minSamples", minSamplesOf(rule));
        evidence.put("minSamplesSource", sourceOf(rule, UebaConstants.TH_MIN_SAMPLES));
        evidence.put("ip", observation.getIp());
        evidence.put("geo", geoName(observation));
        evidence.put("sessionId", observation.getSessionId());

        String explain = String.format(
                "本次登录使用的设备指纹 %s… 在该账号最近 %d 天的 %d 台常用设备中从未出现（历史设备样本共 %d 次登录，"
                        + "最近一次使用常用设备是 %s）。本次来源 IP %s，地点 %s。",
                shorten(fingerprint, FINGERPRINT_PREVIEW), properties.getBaselineWindowDays(),
                known.size(), samples, lastSeen == null ? "未知" : lastSeen.format(CLOCK_FMT),
                observation.getIp(), geoName(observation));
        return base(observation.getTenantId(), rule, UebaConstants.DT_NEW_DEVICE)
                .subjectType(subjectTypeOf(observation))
                .subjectId(observation.getSubjectId())
                .subjectName(observation.getSubjectName())
                .title(String.format("%s 使用新设备登录（指纹 %s…）", observation.getSubjectName(),
                        shorten(fingerprint, FINGERPRINT_PREVIEW)))
                .observedAt(observation.getObservedAt())
                .ip(observation.getIp())
                .geo(geoName(observation))
                .evidence(evidence)
                .explainText(explain)
                .build();
    }

    /** 实时：登录时刻落在该主体历史登录时段基线之外。 */
    private AnomalyFinding detectAnomalyHour(LoginObservation observation, AlertRuleEntity rule) {
        Map<String, UebaBaselineEntity> known = baselineService.buckets(observation.getTenantId(),
                subjectTypeOf(observation), observation.getSubjectId(), UebaConstants.DIM_LOGIN_HOUR);
        String insufficient = insufficientBaseline(known, rule, "登录时段");
        if (insufficient != null) {
            log.debug("跳过非常规时间判定：{}", insufficient);
            return null;
        }
        String bucket = observation.hourBucket();
        if (known.containsKey(bucket)) {
            return null;
        }
        int samples = totalSamples(known);
        Map<String, Object> evidence = new LinkedHashMap<>();
        evidence.put("observedHour", observation.hour());
        evidence.put("observedHourBucket", bucket);
        evidence.put("knownHours", describeBuckets(known, 8));
        evidence.put("knownHourCount", known.size());
        evidence.put("baselineSamples", samples);
        evidence.put("baselineWindowDays", properties.getBaselineWindowDays());
        evidence.put("minSamples", minSamplesOf(rule));
        evidence.put("minSamplesSource", sourceOf(rule, UebaConstants.TH_MIN_SAMPLES));
        evidence.put("ip", observation.getIp());
        evidence.put("geo", geoName(observation));

        String explain = String.format(
                "本次登录发生在 %02d:00-%02d:59，而该账号最近 %d 天的登录时段基线只覆盖 %d 个小时（共 %d 次登录）：%s，"
                        + "其中不包含 %02d 时。",
                observation.hour(), observation.hour(), properties.getBaselineWindowDays(),
                known.size(), samples, String.join("、", describeBuckets(known, 8)), observation.hour());
        return base(observation.getTenantId(), rule, UebaConstants.DT_ANOMALY_HOUR)
                .subjectType(subjectTypeOf(observation))
                .subjectId(observation.getSubjectId())
                .subjectName(observation.getSubjectName())
                .title(String.format("%s 在非常规时间登录：%02d 时", observation.getSubjectName(),
                        observation.hour()))
                .observedAt(observation.getObservedAt())
                .ip(observation.getIp())
                .geo(geoName(observation))
                .evidence(evidence)
                .explainText(explain)
                .build();
    }

    /**
     * 批量：把上面三项「新奇性」判定回放到窗口内的每一条成功登录上。
     *
     * <p>必须只评估<b>晚于基线计算时刻</b>的记录：基线按窗口全量重算，已被吸收进基线的登录
     * 再与基线比较恒为「不新奇」；若基线在该记录之后重建，还会把它自己算进「已知地点」，
     * 让本该告警的登录静默通过。</p>
     */
    private void detectLoginNoveltyBatch(Scan scan, AlertRuleEntity rule, String detectionType) {
        LocalDateTime from = scan.windowFrom(rule);
        List<AuditRecord> logins = scan.inWindow(scan.loginSuccesses(), from);
        if (logins.isEmpty()) {
            scan.skip(detectionType, "窗口内没有成功登录记录");
            return;
        }
        Map<String, List<AuditRecord>> bySubject = groupBySubject(logins);
        int emitted = 0;
        int stale = 0;
        int noBaseline = 0;
        for (Map.Entry<String, List<AuditRecord>> entry : bySubject.entrySet()) {
            List<AuditRecord> records = entry.getValue();
            records.sort(Comparator.comparing(AuditRecord::getCreatedAt).reversed());
            String subjectType = AuditHistoryReader.subjectTypeOf(records.get(0).getActorType());
            Long subjectId = AuditHistoryReader.subjectIdOf(records.get(0).getActorId());
            if (subjectType == null || subjectId == null) {
                continue;
            }
            if (!scan.matchesSubjectFilter(subjectType, subjectId)) {
                continue;
            }
            for (AuditRecord record : records) {
                String dimension = switch (detectionType) {
                    case UebaConstants.DT_NEW_GEO -> UebaConstants.DIM_LOGIN_GEO;
                    case UebaConstants.DT_NEW_DEVICE -> UebaConstants.DIM_LOGIN_DEVICE;
                    default -> UebaConstants.DIM_LOGIN_HOUR;
                };
                String bucketKey = switch (detectionType) {
                    case UebaConstants.DT_NEW_GEO -> scan.countryOf(record);
                    case UebaConstants.DT_NEW_DEVICE -> record.getActorDevice();
                    default -> record.getCreatedAt() == null ? null
                            : String.format("H%02d", record.getCreatedAt().getHour());
                };
                AnomalyFinding finding = noveltyFromRecord(scan, rule, record, subjectType, subjectId,
                        dimension, bucketKey, detectionType);
                if (finding == null) {
                    continue;
                }
                if (Boolean.TRUE.equals(finding.getEvidence().get("skippedStaleBaseline"))) {
                    stale++;
                    continue;
                }
                if (Boolean.TRUE.equals(finding.getEvidence().get("skippedNoBaseline"))) {
                    noBaseline++;
                    continue;
                }
                emit(scan, finding);
                emitted++;
                // 同一主体同一检测项一轮只出一条：去重键是「规则 + 主体」，
                // 后续记录会被 inRunKeys 抑制，在此提前停止
                break;
            }
        }
        if (emitted == 0) {
            scan.skip(detectionType, String.format(
                    "窗口内 %d 个主体的成功登录均未命中该项；其中 %d 条记录早于基线计算时刻（已被基线吸收，不重复评估），"
                            + "%d 个主体基线样本不足", bySubject.size(), stale, noBaseline));
        }
    }

    /**
     * 用一条审计记录复现「新奇性」判定。
     *
     * <p>返回的 finding 可能带 {@code skippedStaleBaseline} / {@code skippedNoBaseline} 标记，
     * 由调用方计入跳过统计。这两个数字必须出现在扫描结果里，否则无法区分「确实没有异常」
     * 与「基线根本没建起来」，后者是本模块最危险的静默失效。</p>
     */
    private AnomalyFinding noveltyFromRecord(Scan scan, AlertRuleEntity rule, AuditRecord record,
                                             String subjectType, Long subjectId, String dimension,
                                             String bucketKey, String detectionType) {
        if (bucketKey == null || bucketKey.isBlank()) {
            return null;
        }
        if (UebaConstants.DT_NEW_GEO.equals(detectionType)
                && (GeoLocationService.UNKNOWN.equals(bucketKey) || GeoLocationService.LAN.equals(bucketKey))) {
            return null;
        }
        Map<String, UebaBaselineEntity> known =
                baselineService.buckets(scan.tenantId, subjectType, subjectId, dimension);
        String insufficient = insufficientBaseline(known, rule, dimensionLabel(dimension));
        if (insufficient != null) {
            Map<String, Object> marker = new LinkedHashMap<>();
            marker.put("skippedNoBaseline", true);
            marker.put("reason", insufficient);
            return AnomalyFinding.builder().detectionType(detectionType).evidence(marker).build();
        }
        LocalDateTime computedAt = known.values().stream()
                .map(UebaBaselineEntity::getComputedAt)
                .filter(Objects::nonNull)
                .max(Comparator.naturalOrder())
                .orElse(null);
        if (computedAt != null && record.getCreatedAt() != null && !record.getCreatedAt().isAfter(computedAt)) {
            Map<String, Object> marker = new LinkedHashMap<>();
            marker.put("skippedStaleBaseline", true);
            marker.put("baselineComputedAt", computedAt);
            return AnomalyFinding.builder().detectionType(detectionType).evidence(marker).build();
        }
        if (known.containsKey(bucketKey)) {
            return null;
        }
        int samples = totalSamples(known);
        String subjectName = record.getActorName();
        Map<String, Object> evidence = new LinkedHashMap<>();
        evidence.put("mode", "BATCH");
        evidence.put("observedBucket", bucketKey);
        evidence.put("knownBuckets", describeBuckets(known, 8));
        evidence.put("knownBucketCount", known.size());
        evidence.put("baselineSamples", samples);
        evidence.put("baselineComputedAt", computedAt);
        evidence.put("baselineWindowDays", properties.getBaselineWindowDays());
        evidence.put("minSamples", minSamplesOf(rule));
        evidence.put("minSamplesSource", sourceOf(rule, UebaConstants.TH_MIN_SAMPLES));
        evidence.put("auditId", record.getId());
        evidence.put("ip", record.getActorIp());

        String observedLabel = switch (dimension) {
            case UebaConstants.DIM_LOGIN_GEO -> geoLabel(bucketKey, GeoCatalog.nameOf(bucketKey));
            case UebaConstants.DIM_LOGIN_HOUR -> bucketKey.substring(1) + " 时";
            default -> shorten(bucketKey, FINGERPRINT_PREVIEW) + "…";
        };
        String explain = String.format(
                "%s 于 %s 登录，%s为 %s，而该主体最近 %d 天的%s基线只包含 %d 项（共 %d 次登录）：%s，其中没有这一项。",
                subjectName, record.getCreatedAt() == null ? "未知时间" : record.getCreatedAt().format(CLOCK_FMT),
                dimensionLabel(dimension), observedLabel, properties.getBaselineWindowDays(),
                dimensionLabel(dimension), known.size(), samples, String.join("、", describeBuckets(known, 8)));
        String title = switch (detectionType) {
            case UebaConstants.DT_NEW_GEO -> String.format("%s 从新的地理位置登录：%s", subjectName,
                    GeoCatalog.nameOf(bucketKey));
            case UebaConstants.DT_NEW_DEVICE -> String.format("%s 使用新设备登录（指纹 %s…）", subjectName,
                    shorten(bucketKey, FINGERPRINT_PREVIEW));
            default -> String.format("%s 在非常规时间登录：%s", subjectName, observedLabel);
        };
        return base(scan.tenantId, rule, detectionType)
                .subjectType(subjectType)
                .subjectId(subjectId)
                .subjectName(subjectName)
                .title(title)
                .observedAt(record.getCreatedAt())
                .ip(record.getActorIp())
                .geo(UebaConstants.DIM_LOGIN_GEO.equals(dimension) ? GeoCatalog.nameOf(bucketKey) : null)
                .relatedAuditIds(record.getId() == null ? List.of() : List.of(record.getId()))
                .evidence(evidence)
                .explainText(explain)
                .build();
    }

    // ============================== 休眠账号激活 ==============================

    /**
     * 休眠账号激活。
     *
     * <p>只做实时判定：语义是「长期静默之后的<b>那一次</b>登录」。批量回溯看到的是一串登录记录，
     * 无法确定激活点，会把静默期之后的每次登录都报一遍。</p>
     *
     * <p>上一次登录时间从审计表取，上界是本次登录前一分钟：审计写入是异步的，
     * 本次登录那行可能已入库，不排除会算出「静默 0 天」而漏报。</p>
     */
    private AnomalyFinding detectDormantAccount(LoginObservation observation, AlertRuleEntity rule) {
        Thresholds threshold = Thresholds.of(rule.getThreshold());
        int dormantDays = threshold.intOf(UebaConstants.TH_DORMANT_DAYS,
                properties.getDormantAccountDays(), 1, 3650);
        AuditRecord previous = lastLoginBefore(observation);
        if (previous == null || previous.getCreatedAt() == null) {
            // 无历史成功登录即首次登录，属新账号入网，不是休眠账号激活
            return null;
        }
        long silentDays = Duration.between(previous.getCreatedAt(), observation.getObservedAt()).toDays();
        if (silentDays < dormantDays) {
            return null;
        }
        Map<String, Object> evidence = new LinkedHashMap<>();
        evidence.put("previousLoginAt", previous.getCreatedAt());
        evidence.put("previousIp", previous.getActorIp());
        evidence.put("previousAuditId", previous.getId());
        evidence.put("silentDays", silentDays);
        evidence.put("dormantDays", dormantDays);
        evidence.put("dormantDaysSource", sourceOf(rule, UebaConstants.TH_DORMANT_DAYS));
        evidence.put("currentLoginAt", observation.getObservedAt());
        evidence.put("ip", observation.getIp());
        evidence.put("geo", geoName(observation));
        evidence.put("sessionId", observation.getSessionId());

        String explain = String.format(
                "该账号上一次成功登录是 %s（%d 天前，来源 IP %s），本次于 %s 从 %s（IP %s）登录成功，"
                        + "静默时长 %d 天，超过阈值 %d 天。长期未使用的账号突然可用，通常意味着凭证在离线破解后被启用，"
                        + "或账号被重新交接而没有走审批流程。",
                previous.getCreatedAt().format(CLOCK_FMT), silentDays, previous.getActorIp(),
                observation.getObservedAt().format(CLOCK_FMT), geoName(observation), observation.getIp(),
                silentDays, dormantDays);
        return base(observation.getTenantId(), rule, UebaConstants.DT_DORMANT_ACCOUNT)
                .subjectType(subjectTypeOf(observation))
                .subjectId(observation.getSubjectId())
                .subjectName(observation.getSubjectName())
                .title(String.format("静默 %d 天的账号 %s 突然登录成功", silentDays, observation.getSubjectName()))
                .observedAt(observation.getObservedAt())
                .ip(observation.getIp())
                .geo(geoName(observation))
                .relatedAuditIds(previous.getId() == null ? List.of() : List.of(previous.getId()))
                .evidence(evidence)
                .explainText(explain)
                .build();
    }

    // ============================== 访问频率异常 ==============================

    /**
     * 访问频率异常：按天聚合成功登录次数，与 {@code LOGIN_FREQ} 基线做 3σ 比较。
     *
     * <p>只判「高于基线」，不判低于基线：登录比平时少不是安全事件，两个方向都报会让告警量翻倍
     * 且无处置价值。</p>
     *
     * <p>每个主体一轮只出一条告警，取偏离最大的一天，并在证据里记下共有几天超限，
     * 避免一次持续三天的凭证滥用被当成三件事处理。</p>
     */
    private void detectFreqDeviation(Scan scan, AlertRuleEntity rule) {
        LocalDateTime from = scan.windowFrom(rule);
        Thresholds threshold = Thresholds.of(rule.getThreshold());
        double sigma = threshold.doubleOf(UebaConstants.TH_SIGMA, properties.getSigmaThreshold(), 1d, 20d);
        int minSamples = threshold.intOf(UebaConstants.TH_MIN_SAMPLES,
                properties.getMinSamplesForBaseline(), 1, 1_000_000);

        List<AuditRecord> logins = scan.inWindow(scan.loginSuccesses(), from);
        if (logins.isEmpty()) {
            scan.skip(UebaConstants.DT_FREQ_DEVIATION, "窗口内没有成功登录记录");
            return;
        }
        Map<String, Map<LocalDate, Integer>> perSubject = new LinkedHashMap<>();
        Map<String, String[]> subjectMeta = new LinkedHashMap<>();
        for (AuditRecord record : logins) {
            if (record.getCreatedAt() == null) {
                continue;
            }
            String subjectType = AuditHistoryReader.subjectTypeOf(record.getActorType());
            Long subjectId = AuditHistoryReader.subjectIdOf(record.getActorId());
            if (subjectType == null || subjectId == null || !scan.matchesSubjectFilter(subjectType, subjectId)) {
                continue;
            }
            String key = subjectType + ":" + subjectId;
            perSubject.computeIfAbsent(key, k -> new LinkedHashMap<>())
                    .merge(record.getCreatedAt().toLocalDate(), 1, Integer::sum);
            subjectMeta.putIfAbsent(key, new String[]{subjectType, String.valueOf(subjectId), record.getActorName()});
        }
        int emitted = 0;
        int noBaseline = 0;
        for (Map.Entry<String, Map<LocalDate, Integer>> entry : perSubject.entrySet()) {
            String[] meta = subjectMeta.get(entry.getKey());
            String subjectType = meta[0];
            Long subjectId = Long.valueOf(meta[1]);
            UebaBaselineEntity baseline = baselineService
                    .buckets(scan.tenantId, subjectType, subjectId, UebaConstants.DIM_LOGIN_FREQ)
                    .get(UebaConstants.BUCKET_DAILY_LOGIN_COUNT);
            if (baseline == null || !baselineService.isUsable(baseline)
                    || baseline.getSampleCount() == null || baseline.getSampleCount() < minSamples) {
                noBaseline++;
                continue;
            }
            AnomalyFinding finding = freqFinding(scan, rule, subjectType, subjectId, meta[2],
                    entry.getValue(), baseline, sigma, minSamples, from);
            if (finding != null) {
                emit(scan, finding);
                emitted++;
            }
        }
        if (emitted == 0) {
            scan.skip(UebaConstants.DT_FREQ_DEVIATION, String.format(
                    "窗口内 %d 个主体的每日登录次数均未偏离基线超过 %sσ；其中 %d 个主体的频率基线不可用"
                            + "（样本不足 %d 或置信度低于 %s）",
                    perSubject.size(), Statistics.format(sigma), noBaseline, minSamples,
                    Statistics.format(UebaConstants.USABLE_CONFIDENCE)));
        }
    }

    private AnomalyFinding freqFinding(Scan scan, AlertRuleEntity rule, String subjectType, Long subjectId,
                                       String subjectName, Map<LocalDate, Integer> perDay,
                                       UebaBaselineEntity baseline, double sigma, int minSamples,
                                       LocalDateTime from) {
        double mean = baseline.getMean() == null ? 0d : baseline.getMean();
        double stddev = baseline.getStddev() == null ? 0d : baseline.getStddev();
        LocalDate worstDay = null;
        double worstDeviation = 0d;
        int worstCount = 0;
        int exceededDays = 0;
        for (Map.Entry<LocalDate, Integer> day : perDay.entrySet()) {
            double deviation = Statistics.deviation(day.getValue(), mean, stddev,
                    properties.getDispersionFloorRatio());
            if (deviation >= sigma) {
                exceededDays++;
            }
            if (deviation > worstDeviation) {
                worstDeviation = deviation;
                worstDay = day.getKey();
                worstCount = day.getValue();
            }
        }
        if (worstDay == null || worstDeviation < sigma) {
            return null;
        }
        boolean partial = worstDay.equals(scan.to.toLocalDate());
        Map<String, Object> evidence = new LinkedHashMap<>();
        putWindow(evidence, rule, from, scan.to);
        evidence.put("observedDate", worstDay.format(DAY_FMT));
        evidence.put("observedCount", worstCount);
        evidence.put("baselineMean", mean);
        evidence.put("baselineStddev", stddev);
        evidence.put("baselineP95", baseline.getP95());
        evidence.put("baselineSamples", baseline.getSampleCount());
        evidence.put("baselineConfidence", baseline.getConfidence());
        evidence.put("baselineComputedAt", baseline.getComputedAt());
        evidence.put("deviationSigma", Statistics.round2(worstDeviation));
        evidence.put("sigmaThreshold", sigma);
        evidence.put("sigmaSource", sourceOf(rule, UebaConstants.TH_SIGMA));
        evidence.put("minSamples", minSamples);
        evidence.put("exceededDays", exceededDays);
        evidence.put("dailyCounts", perDay.entrySet().stream()
                .collect(LinkedHashMap::new,
                        (map, item) -> map.put(item.getKey().format(DAY_FMT), item.getValue()),
                        LinkedHashMap::putAll));
        if (partial) {
            evidence.put("partialDay", true);
        }

        String explain = String.format(
                "%s 该主体成功登录 %d 次；最近 %d 天的基线为日均 %s 次、标准差 %s、P95 %s"
                        + "（样本 %d 次，置信度 %s，计算于 %s）。本次偏离 %s 个标准差，超过阈值 %sσ。%s%s",
                worstDay.format(DAY_FMT), worstCount, properties.getBaselineWindowDays(),
                Statistics.format(mean), Statistics.format(stddev), Statistics.format(nz(baseline.getP95())),
                baseline.getSampleCount(), Statistics.format(nz(baseline.getConfidence())),
                baseline.getComputedAt() == null ? "未知" : baseline.getComputedAt().format(CLOCK_FMT),
                Statistics.format(worstDeviation), Statistics.format(sigma),
                exceededDays > 1 ? "窗口内共有 " + exceededDays + " 天超限，这里取偏离最大的一天。" : "",
                partial ? "注意：这一天尚未结束，实际次数只会更多。" : "");
        return base(scan.tenantId, rule, UebaConstants.DT_FREQ_DEVIATION)
                .subjectType(subjectType)
                .subjectId(subjectId)
                .subjectName(subjectName)
                .title(String.format("%s 于 %s 登录 %d 次，偏离基线 %sσ",
                        subjectName, worstDay.format(DAY_FMT), worstCount, Statistics.format(worstDeviation)))
                .observedAt(worstDay.atTime(23, 59, 59).isAfter(scan.to) ? scan.to
                        : worstDay.atTime(23, 59, 59))
                .evidence(evidence)
                .explainText(explain)
                .build();
    }

    // ============================== 权限滥用 / 提权 ==============================

    /**
     * 权限滥用：窗口内的授权变更。
     *
     * <p>两个互补的判据：</p>
     * <ul>
     *   <li><b>批量授权</b>——按授权人聚合，条数超过阈值。正常授权零散且跟随入转调离，
     *       一小时内改几十条授权意味着未走审批的批量提权，或账号被盗后铺设后门。</li>
     *   <li><b>敏感角色授予</b>——不论条数，只要敏感角色（默认平台/租户/安全管理员与审计员）
     *       被授予即告警：一次授权就足以改变整个租户的控制权，不适用条数阈值。</li>
     * </ul>
     */
    private void detectPrivilegeEscalation(Scan scan, AlertRuleEntity rule) {
        LocalDateTime from = scan.windowFrom(rule);
        Thresholds threshold = Thresholds.of(rule.getThreshold());
        List<String> sensitiveRoles = threshold.listOf(UebaConstants.TH_SENSITIVE_ROLES,
                properties.getSensitiveRoleCodes());
        int grantThreshold = threshold.intOf(UebaConstants.TH_GRANT_COUNT,
                properties.getPrivilegeGrantCountThreshold(), 1, 1_000_000);

        List<AuditRecord> grants = scan.inWindow(scan.grants(), from);
        if (grants.isEmpty()) {
            scan.skip(UebaConstants.DT_PRIVILEGE_ESCALATION, "窗口内没有授权变更记录");
            return;
        }
        Set<String> sensitive = new LinkedHashSet<>();
        sensitiveRoles.forEach(code -> sensitive.add(code.trim().toUpperCase()));

        Map<String, List<AuditRecord>> byGrantor = new LinkedHashMap<>();
        Map<String, List<AuditRecord>> byGrantee = new LinkedHashMap<>();
        for (AuditRecord record : grants) {
            Long grantorId = AuditHistoryReader.subjectIdOf(record.getActorId());
            if (grantorId != null) {
                byGrantor.computeIfAbsent(String.valueOf(grantorId), key -> new ArrayList<>()).add(record);
            }
            String roleCode = roleCodeOf(record);
            if (roleCode != null && sensitive.contains(roleCode.toUpperCase())) {
                String granteeType = detailText(record, "subjectType");
                Long granteeId = detailLong(record, "subjectId");
                if (granteeId != null && granteeType != null) {
                    byGrantee.computeIfAbsent(granteeType + ":" + granteeId, key -> new ArrayList<>()).add(record);
                }
            }
        }

        int emitted = 0;
        for (Map.Entry<String, List<AuditRecord>> entry : byGrantor.entrySet()) {
            List<AuditRecord> records = entry.getValue();
            if (records.size() <= grantThreshold) {
                continue;
            }
            Long grantorId = Long.valueOf(entry.getKey());
            if (!scan.matchesSubjectFilter(UebaConstants.SUBJECT_USER, grantorId)) {
                continue;
            }
            emit(scan, grantVolumeFinding(scan, rule, grantorId, records, grantThreshold, sensitive, from));
            emitted++;
        }
        Map<Long, String> granteeNames = granteeNames(scan.tenantId, byGrantee.keySet());
        for (Map.Entry<String, List<AuditRecord>> entry : byGrantee.entrySet()) {
            List<AuditRecord> records = entry.getValue();
            String[] parts = entry.getKey().split(":", 2);
            String subjectType = AuditHistoryReader.subjectTypeOf(parts[0]);
            Long subjectId = Long.valueOf(parts[1]);
            if (subjectType == null || !scan.matchesSubjectFilter(subjectType, subjectId)) {
                continue;
            }
            emit(scan, sensitiveRoleFinding(scan, rule, subjectType, subjectId,
                    granteeNames.getOrDefault(subjectId, subjectType + "#" + subjectId),
                    records, sensitive, from));
            emitted++;
        }
        if (emitted == 0) {
            int sensitiveGrants = byGrantee.values().stream().mapToInt(List::size).sum();
            scan.skip(UebaConstants.DT_PRIVILEGE_ESCALATION, String.format(
                    "窗口内共 %d 条授权变更，单个授权人最高 %d 条（阈值 %d 条）；敏感角色（%s）授予 %d 次",
                    grants.size(), maxGroupSize(byGrantor), grantThreshold,
                    sensitive.isEmpty() ? "未配置" : String.join("、", sensitive), sensitiveGrants));
        }
    }

    private AnomalyFinding grantVolumeFinding(Scan scan, AlertRuleEntity rule, Long grantorId,
                                              List<AuditRecord> records, int threshold,
                                              Set<String> sensitive, LocalDateTime from) {
        Set<String> subjects = distinctValues(records, AuditRecord::getResource);
        Set<String> roles = new LinkedHashSet<>();
        int sensitiveCount = 0;
        for (AuditRecord record : records) {
            String roleCode = roleCodeOf(record);
            if (roleCode == null) {
                continue;
            }
            roles.add(roleCode);
            if (sensitive.contains(roleCode.toUpperCase())) {
                sensitiveCount++;
            }
        }
        String grantorName = firstNonBlank(records.get(0).getActorName(), String.valueOf(grantorId));
        Map<String, Object> evidence = new LinkedHashMap<>();
        putWindow(evidence, rule, from, scan.to);
        evidence.put("grantCount", records.size());
        evidence.put("threshold", threshold);
        evidence.put("thresholdSource", sourceOf(rule, UebaConstants.TH_GRANT_COUNT));
        evidence.put("distinctSubjectCount", subjects.size());
        evidence.put("subjects", sample(subjects));
        evidence.put("distinctRoleCount", roles.size());
        evidence.put("roles", sample(roles));
        evidence.put("sensitiveGrantCount", sensitiveCount);
        evidence.put("sensitiveRoles", new ArrayList<>(sensitive));

        String explain = String.format(
                "%s 至 %s 期间，%s 共执行 %d 次授权变更，超过阈值 %d 次，涉及 %d 个主体（%s）、%d 个角色（%s）%s。"
                        + "正常的授权是零散的、跟着入转调离流程走的，短时间内密集改授权通常意味着批量提权或账号被盗后铺后门。",
                from.format(MINUTE_FMT), scan.to.format(MINUTE_FMT), grantorName, records.size(), threshold,
                subjects.size(), String.join("、", sample(subjects)),
                roles.size(), String.join("、", sample(roles)),
                sensitiveCount > 0 ? "，其中敏感角色授予 " + sensitiveCount + " 次" : "");
        return base(scan.tenantId, rule, UebaConstants.DT_PRIVILEGE_ESCALATION)
                .subjectType(UebaConstants.SUBJECT_USER)
                .subjectId(grantorId)
                .subjectName(grantorName)
                .title(String.format("%s 在 %d 分钟内执行 %d 次授权变更",
                        grantorName, minutesBetween(from, scan.to), records.size()))
                .observedAt(latest(records))
                .ip(mostFrequent(records, AuditRecord::getActorIp))
                .relatedAuditIds(idsOf(records))
                .evidence(evidence)
                .explainText(explain)
                .build();
    }

    /**
     * 批量解析被授予敏感角色的主体显示名。
     *
     * <p>{@code role.granted} 的审计记录只有被授权主体的类型与 ID，没有名字
     * （{@code target_name} 存的是角色编码）。主体名字是这条告警可解释性的一部分，
     * 因此值得多查一次库；整批被授权人只查一次，而非每条 finding 查一次。</p>
     *
     * <p>只解析 USER 主体：服务账号与 Agent 不在 {@code nxi_user} 里，查不到结果，
     * 它们的名字由调用方回落到 {@code 类型#ID}。</p>
     */
    private Map<Long, String> granteeNames(long tenantId, Collection<String> granteeKeys) {
        Set<Long> userIds = new LinkedHashSet<>();
        for (String key : granteeKeys) {
            String[] parts = key.split(":", 2);
            if (parts.length < 2
                    || !UebaConstants.SUBJECT_USER.equals(AuditHistoryReader.subjectTypeOf(parts[0]))) {
                continue;
            }
            Long id = AuditHistoryReader.subjectIdOf(parts[1]);
            if (id != null) {
                userIds.add(id);
            }
        }
        if (userIds.isEmpty()) {
            return Map.of();
        }
        // 租户拦截器没有启用，这里必须显式带 tenant_id，否则会读到别的租户同名 ID 的用户
        List<UserEntity> users = userMapper.selectList(new LambdaQueryWrapper<UserEntity>()
                .select(UserEntity::getId, UserEntity::getUsername,
                        UserEntity::getDisplayName, UserEntity::getNickname)
                .eq(UserEntity::getTenantId, tenantId)
                .in(UserEntity::getId, userIds));
        Map<Long, String> names = new LinkedHashMap<>();
        for (UserEntity user : users) {
            String name = firstNonBlank(user.getDisplayName(), user.getNickname(), user.getUsername());
            if (user.getId() != null && name != null) {
                names.put(user.getId(), name);
            }
        }
        return names;
    }

    private AnomalyFinding sensitiveRoleFinding(Scan scan, AlertRuleEntity rule, String subjectType,
                                                Long subjectId, String subjectName,
                                                List<AuditRecord> records, Set<String> sensitive,
                                                LocalDateTime from) {
        Set<String> roles = new LinkedHashSet<>();
        Set<String> grantors = new LinkedHashSet<>();
        for (AuditRecord record : records) {
            String roleCode = roleCodeOf(record);
            if (roleCode != null) {
                roles.add(roleCode);
            }
            if (record.getActorName() != null && !record.getActorName().isBlank()) {
                grantors.add(record.getActorName().trim());
            }
        }
        Map<String, Object> evidence = new LinkedHashMap<>();
        putWindow(evidence, rule, from, scan.to);
        evidence.put("grantedSensitiveRoles", new ArrayList<>(roles));
        evidence.put("sensitiveRoleCatalog", new ArrayList<>(sensitive));
        evidence.put("grantCount", records.size());
        evidence.put("grantors", new ArrayList<>(grantors));
        evidence.put("expireAt", detailText(records.get(0), "expireAt"));
        evidence.put("reason", detailText(records.get(0), "reason"));
        evidence.put("source", detailText(records.get(0), "source"));

        String explain = String.format(
                "%s 至 %s 期间，%s 向 %s（%s#%d）授予了 %d 个敏感角色：%s。敏感角色清单为 %s。"
                        + "这类授权一次就足以改变整个租户的控制权，因此不设条数阈值——只要出现就告警。"
                        + "授权原因为「%s」，有效期至「%s」。",
                from.format(MINUTE_FMT), scan.to.format(MINUTE_FMT),
                grantors.isEmpty() ? "未知授权人" : String.join("、", grantors),
                subjectName, subjectType, subjectId, roles.size(), String.join("、", roles),
                String.join("、", sensitive),
                orUnknown(detailText(records.get(0), "reason")),
                orUnknown(detailText(records.get(0), "expireAt")));
        return base(scan.tenantId, rule, UebaConstants.DT_PRIVILEGE_ESCALATION)
                .subjectType(subjectType)
                .subjectId(subjectId)
                .subjectName(subjectName)
                .title(String.format("%s 被授予敏感角色：%s", subjectName, String.join("、", roles)))
                .observedAt(latest(records))
                .relatedAuditIds(idsOf(records))
                .evidence(evidence)
                .explainText(explain)
                .build();
    }

    // ============================== 异常批量导出 ==============================

    /**
     * 异常批量导出。
     *
     * <p>两个判据：窗口内导出操作的<b>次数</b>与单次导出的<b>行数</b>。次数衡量节奏
     * （正常业务不会一小时内导五次全量用户表），行数衡量体量
     * （一次导出十万行个人信息即数据外带事件，哪怕只导一次）。</p>
     *
     * <p>行数只有在导出端点把行数写进审计明细时才取得到。当前 {@code user.export} 不记录行数，
     * 该分支实际不生效；证据里会写 {@code rowsReported=false}，
     * 使管理员知道这条告警的依据只有次数。</p>
     */
    private void detectBulkExport(Scan scan, AlertRuleEntity rule) {
        LocalDateTime from = scan.windowFrom(rule);
        Thresholds threshold = Thresholds.of(rule.getThreshold());
        int countThreshold = threshold.intOf(UebaConstants.TH_EXPORT_COUNT,
                properties.getBulkExportCountThreshold(), 1, 1_000_000);
        int rowsThreshold = threshold.intOf(UebaConstants.TH_EXPORT_ROWS,
                properties.getBulkExportRowsThreshold(), 1, 100_000_000);

        List<AuditRecord> exports = scan.inWindow(scan.exports(), from);
        if (exports.isEmpty()) {
            scan.skip(UebaConstants.DT_BULK_EXPORT,
                    "窗口内没有导出类审计记录（当前仅 " + String.join("、", EXPORT_EVENT_TYPES) + " 会写审计）");
            return;
        }
        Map<String, List<AuditRecord>> byActor = new LinkedHashMap<>();
        for (AuditRecord record : exports) {
            Long actorId = AuditHistoryReader.subjectIdOf(record.getActorId());
            if (actorId == null || !scan.matchesSubjectFilter(UebaConstants.SUBJECT_USER, actorId)) {
                continue;
            }
            byActor.computeIfAbsent(String.valueOf(actorId), key -> new ArrayList<>()).add(record);
        }
        int emitted = 0;
        int rowsReported = 0;
        for (Map.Entry<String, List<AuditRecord>> entry : byActor.entrySet()) {
            List<AuditRecord> records = entry.getValue();
            long maxRows = maxReportedRows(records);
            if (maxRows > 0) {
                rowsReported++;
            }
            boolean tooMany = records.size() > countThreshold;
            boolean tooLarge = maxRows > rowsThreshold;
            if (!tooMany && !tooLarge) {
                continue;
            }
            Long actorId = Long.valueOf(entry.getKey());
            emit(scan, bulkExportFinding(scan, rule, actorId, records, countThreshold, rowsThreshold,
                    maxRows, tooMany, tooLarge, from));
            emitted++;
        }
        if (emitted == 0) {
            scan.skip(UebaConstants.DT_BULK_EXPORT, String.format(
                    "窗口内共 %d 次导出操作，单人最高 %d 次（阈值 %d 次）；%d 个主体的导出记录了行数（阈值 %d 行）",
                    exports.size(), maxGroupSize(byActor), countThreshold, rowsReported, rowsThreshold));
        }
    }

    private AnomalyFinding bulkExportFinding(Scan scan, AlertRuleEntity rule, Long actorId,
                                             List<AuditRecord> records, int countThreshold,
                                             int rowsThreshold, long maxRows, boolean tooMany,
                                             boolean tooLarge, LocalDateTime from) {
        String actorName = firstNonBlank(records.get(0).getActorName(), String.valueOf(actorId));
        Set<String> eventTypes = distinctValues(records, AuditRecord::getEventType);
        Set<String> ips = distinctValues(records, AuditRecord::getActorIp);
        Map<String, Object> evidence = new LinkedHashMap<>();
        putWindow(evidence, rule, from, scan.to);
        evidence.put("exportCount", records.size());
        evidence.put("countThreshold", countThreshold);
        evidence.put("countThresholdSource", sourceOf(rule, UebaConstants.TH_EXPORT_COUNT));
        evidence.put("countExceeded", tooMany);
        evidence.put("maxReportedRows", maxRows);
        evidence.put("rowsThreshold", rowsThreshold);
        evidence.put("rowsThresholdSource", sourceOf(rule, UebaConstants.TH_EXPORT_ROWS));
        evidence.put("rowsExceeded", tooLarge);
        // 明确告知本次判定有无行数依据：无行数时告警只基于次数
        evidence.put("rowsReported", maxRows > 0);
        evidence.put("exportEventTypes", new ArrayList<>(eventTypes));
        evidence.put("sourceIps", sample(ips));

        String rowsPart = maxRows > 0
                ? String.format("，其中单次导出行数最大为 %d 行（阈值 %d 行）%s", maxRows, rowsThreshold,
                        tooLarge ? "，已超限" : "，未超限")
                : "。导出端点未在审计明细里记录行数，因此本次判定只依据导出次数，不包含导出体量";
        String explain = String.format(
                "%s 至 %s 期间，%s 共执行 %d 次导出类操作（%s），阈值 %d 次，%s；来源 IP %d 个（%s）%s。"
                        + "导出是数据外带的主要途径，短时间内反复导出通常不是正常业务节奏。",
                from.format(MINUTE_FMT), scan.to.format(MINUTE_FMT), actorName, records.size(),
                String.join("、", eventTypes), countThreshold, tooMany ? "已超限" : "未超限",
                ips.size(), String.join("、", sample(ips)), rowsPart);
        String title = tooMany
                ? String.format("%s 在 %d 分钟内执行 %d 次批量导出", actorName,
                        minutesBetween(from, scan.to), records.size())
                : String.format("%s 单次导出 %d 行，超过阈值 %d 行", actorName, maxRows, rowsThreshold);
        return base(scan.tenantId, rule, UebaConstants.DT_BULK_EXPORT)
                .subjectType(UebaConstants.SUBJECT_USER)
                .subjectId(actorId)
                .subjectName(actorName)
                .title(title)
                .observedAt(latest(records))
                .ip(mostFrequent(records, AuditRecord::getActorIp))
                .relatedAuditIds(idsOf(records))
                .evidence(evidence)
                .explainText(explain)
                .build();
    }

    // ============================== Agent 行为异常 ==============================

    /**
     * Agent 行为异常：工具调用量偏离该 Agent 的工具使用基线。
     *
     * <p>两个判据，都直接建立在 {@code TOOL_USAGE} 基线的桶上：</p>
     * <ul>
     *   <li><b>调用量偏离</b>——某工具当日调用次数与该工具基线的均值/标准差比较，超过 N σ。</li>
     *   <li><b>陌生工具</b>——调用了基线里从未出现过的工具。这一项常比调用量更有指示性：
     *       只查日历的 Agent 突然调用凭据签发工具，可能仅一次，基于量级的判据测不出来。</li>
     * </ul>
     *
     * <p>一个 Agent 一轮只出一条告警，把两类异常合并写进证据与解释里。</p>
     */
    private void detectAgentAnomaly(Scan scan, AlertRuleEntity rule) {
        LocalDateTime from = scan.windowFrom(rule);
        Thresholds threshold = Thresholds.of(rule.getThreshold());
        double sigma = threshold.doubleOf(UebaConstants.TH_AGENT_SIGMA, properties.getSigmaThreshold(), 1d, 20d);
        int minSamples = threshold.intOf(UebaConstants.TH_MIN_SAMPLES,
                properties.getMinSamplesForBaseline(), 1, 1_000_000);

        List<AgentToolCallReader.ToolCall> calls = scan.inWindow(scan.toolCalls(), from);
        if (calls.isEmpty()) {
            scan.skip(UebaConstants.DT_AGENT_ANOMALY, "窗口内没有 Agent 工具调用记录");
            return;
        }
        Map<Long, List<AgentToolCallReader.ToolCall>> byAgent = new LinkedHashMap<>();
        for (AgentToolCallReader.ToolCall call : calls) {
            Long agentId = call.agentId();
            if (agentId == null || !scan.matchesSubjectFilter(UebaConstants.SUBJECT_AGENT, agentId)) {
                continue;
            }
            byAgent.computeIfAbsent(agentId, key -> new ArrayList<>()).add(call);
        }
        int emitted = 0;
        int noBaseline = 0;
        for (Map.Entry<Long, List<AgentToolCallReader.ToolCall>> entry : byAgent.entrySet()) {
            Map<String, UebaBaselineEntity> baseline = baselineService.buckets(scan.tenantId,
                    UebaConstants.SUBJECT_AGENT, entry.getKey(), UebaConstants.DIM_TOOL_USAGE);
            String insufficient = insufficientBaseline(baseline, rule, "工具使用");
            if (insufficient != null) {
                noBaseline++;
                continue;
            }
            AnomalyFinding finding = agentFinding(scan, rule, entry.getKey(), entry.getValue(),
                    baseline, sigma, minSamples, from);
            if (finding != null) {
                emit(scan, finding);
                emitted++;
            }
        }
        if (emitted == 0) {
            scan.skip(UebaConstants.DT_AGENT_ANOMALY, String.format(
                    "窗口内 %d 个 Agent 的工具调用均未偏离基线超过 %sσ，也没有出现陌生工具；"
                            + "其中 %d 个 Agent 的工具使用基线不可用（样本不足 %d 或置信度低于 %s）",
                    byAgent.size(), Statistics.format(sigma), noBaseline, minSamples,
                    Statistics.format(UebaConstants.USABLE_CONFIDENCE)));
        }
    }

    private AnomalyFinding agentFinding(Scan scan, AlertRuleEntity rule, Long agentId,
                                        List<AgentToolCallReader.ToolCall> calls,
                                        Map<String, UebaBaselineEntity> baseline,
                                        double sigma, int minSamples, LocalDateTime from) {
        LocalDateTime computedAt = baseline.values().stream()
                .map(UebaBaselineEntity::getComputedAt)
                .filter(Objects::nonNull)
                .max(Comparator.naturalOrder())
                .orElse(null);
        Map<String, Map<LocalDate, Integer>> perTool = new LinkedHashMap<>();
        Set<String> unknownTools = new LinkedHashSet<>();
        String agentName = calls.get(0).agentName();
        for (AgentToolCallReader.ToolCall call : calls) {
            LocalDateTime at = call.calledAt();
            if (at == null) {
                continue;
            }
            String tool = call.toolName();
            if (tool == null || tool.isBlank()) {
                continue;
            }
            perTool.computeIfAbsent(tool, key -> new LinkedHashMap<>())
                    .merge(at.toLocalDate(), 1, Integer::sum);
            // 陌生工具只看基线计算之后的调用：更早的调用已被算进基线
            if (!baseline.containsKey(tool)
                    && (computedAt == null || at.isAfter(computedAt))) {
                unknownTools.add(tool);
            }
        }
        String worstTool = null;
        LocalDate worstDay = null;
        int worstCount = 0;
        double worstDeviation = 0d;
        UebaBaselineEntity worstBaseline = null;
        for (Map.Entry<String, Map<LocalDate, Integer>> tool : perTool.entrySet()) {
            UebaBaselineEntity bucket = baseline.get(tool.getKey());
            if (bucket == null) {
                continue;
            }
            double mean = bucket.getMean() == null ? 0d : bucket.getMean();
            double stddev = bucket.getStddev() == null ? 0d : bucket.getStddev();
            for (Map.Entry<LocalDate, Integer> day : tool.getValue().entrySet()) {
                double deviation = Statistics.deviation(day.getValue(), mean, stddev,
                        properties.getDispersionFloorRatio());
                if (deviation > worstDeviation) {
                    worstDeviation = deviation;
                    worstTool = tool.getKey();
                    worstDay = day.getKey();
                    worstCount = day.getValue();
                    worstBaseline = bucket;
                }
            }
        }
        boolean deviating = worstTool != null && worstDeviation >= sigma;
        if (!deviating && unknownTools.isEmpty()) {
            return null;
        }
        int samples = totalSamples(baseline);
        Map<String, Object> evidence = new LinkedHashMap<>();
        putWindow(evidence, rule, from, scan.to);
        evidence.put("toolCallCount", calls.size());
        evidence.put("baselineSamples", samples);
        evidence.put("baselineComputedAt", computedAt);
        evidence.put("baselineWindowDays", properties.getBaselineWindowDays());
        evidence.put("knownTools", describeBuckets(baseline, MAX_EVIDENCE_SAMPLES));
        evidence.put("unknownTools", new ArrayList<>(unknownTools));
        evidence.put("sigmaThreshold", sigma);
        evidence.put("sigmaSource", sourceOf(rule, UebaConstants.TH_AGENT_SIGMA));
        evidence.put("minSamples", minSamples);
        // 调用明细不在审计表里，无可挂的审计记录 ID，改挂 traceId：
        // 它与调用流水、协议层日志同属一条链路，便于排查对齐
        evidence.put("traceIds", traceIdsOf(calls));
        if (deviating) {
            evidence.put("deviatingTool", worstTool);
            evidence.put("deviatingDate", worstDay.format(DAY_FMT));
            evidence.put("deviatingCount", worstCount);
            evidence.put("toolBaselineMean", worstBaseline.getMean());
            evidence.put("toolBaselineStddev", worstBaseline.getStddev());
            evidence.put("toolBaselineSamples", worstBaseline.getSampleCount());
            evidence.put("deviationSigma", Statistics.round2(worstDeviation));
        }

        StringBuilder explain = new StringBuilder(512);
        String name = firstNonBlank(agentName, String.valueOf(agentId));
        explain.append(String.format("%s 至 %s 期间，Agent %s 共调用工具 %d 次。",
                from.format(MINUTE_FMT), scan.to.format(MINUTE_FMT), name, calls.size()));
        if (!unknownTools.isEmpty()) {
            explain.append(String.format("其中调用了历史基线里从未出现过的工具：%s；该 Agent 最近 %d 天的常用工具为 %s。"
                            + "一个只做固定几件事的 Agent 突然调用陌生工具，往往意味着提示注入或凭据被越权使用，"
                            + "而且次数可能只有一次，任何基于量级的判据都测不出来。",
                    String.join("、", unknownTools), properties.getBaselineWindowDays(),
                    String.join("、", describeBuckets(baseline, MAX_EVIDENCE_SAMPLES))));
        }
        if (deviating) {
            explain.append(String.format("%s 调用工具 %s 共 %d 次，该工具的历史基线为日均 %s 次、标准差 %s"
                            + "（样本 %d 次），偏离 %s 个标准差，超过阈值 %sσ。",
                    worstDay.format(DAY_FMT), worstTool, worstCount,
                    Statistics.format(nz(worstBaseline.getMean())), Statistics.format(nz(worstBaseline.getStddev())),
                    worstBaseline.getSampleCount(), Statistics.format(worstDeviation), Statistics.format(sigma)));
        }
        String title = !unknownTools.isEmpty()
                ? String.format("Agent %s 调用了 %d 个陌生工具：%s", name, unknownTools.size(),
                        shorten(String.join("、", unknownTools), 60))
                : String.format("Agent %s 工具调用异常：%s 于 %s 调用 %d 次，偏离基线 %sσ",
                        name, worstTool, worstDay.format(DAY_FMT), worstCount, Statistics.format(worstDeviation));
        return base(scan.tenantId, rule, UebaConstants.DT_AGENT_ANOMALY)
                .subjectType(UebaConstants.SUBJECT_AGENT)
                .subjectId(agentId)
                .subjectName(name)
                .title(title)
                .observedAt(latestToolCall(calls))
                .ip(mostFrequentToolIp(calls))
                .relatedAuditIds(List.of())
                .evidence(evidence)
                .explainText(explain.toString())
                .build();
    }

    // ============================== 扫描上下文 ==============================

    /**
     * 一轮扫描的上下文。
     *
     * <p>审计切片<b>惰性加载</b>：只加载本轮启用规则实际需要的那几片。
     * 只启用暴力破解的租户无需读取三十天的登录成功记录，那是几十万行的无效 IO。</p>
     */
    private final class Scan {

        private final long tenantId;
        private final LocalDateTime from;
        private final LocalDateTime to;
        private final boolean dryRun;
        private final Long subjectFilter;
        private final boolean explicitWindow;
        private final Map<String, AlertRuleEntity> rules;
        private final Set<String> inRunKeys = new HashSet<>();
        private final Map<String, String> geoCache = historyReader.newGeoCache();
        private final DetectionRunVO result = new DetectionRunVO();
        private final int maxAlerts;

        private AuditHistoryReader.ScanResult loginSuccesses;
        private AuditHistoryReader.ScanResult loginFailures;
        private AuditHistoryReader.ScanResult grants;
        private AuditHistoryReader.ScanResult exports;
        private AgentToolCallReader.ScanResult toolCalls;
        private int scanned;
        private boolean truncated;

        private Scan(long tenantId, DetectionRunRequest request, Map<String, AlertRuleEntity> rules) {
            this.tenantId = tenantId;
            this.rules = rules;
            this.dryRun = request.isDryRun();
            this.subjectFilter = request.getSubjectId();
            this.maxAlerts = Math.max(1, properties.getMaxAlertsPerScan());

            LocalDateTime end = UebaTime.parseEnd(request.getTo());
            this.to = end == null ? LocalDateTime.now() : end;
            LocalDateTime requested = UebaTime.parse(request.getFrom());
            this.explicitWindow = requested != null;
            int widestWindow = rules.values().stream()
                    .mapToInt(rule -> rule.getWindowMinutes() == null || rule.getWindowMinutes() <= 0
                            ? properties.getDefaultScanWindowMinutes() : rule.getWindowMinutes())
                    .max()
                    .orElse(properties.getDefaultScanWindowMinutes());
            // 显式给了起点就以它为准（指定「查最近 7 天」不应被规则的 60 分钟窗口截掉）；
            // 未给则取所有启用规则里最宽的窗口，一次读全，各检测项在内存里按自己的窗口过滤
            LocalDateTime start = requested != null ? requested : this.to.minusMinutes(Math.max(1, widestWindow));
            UebaTime.assertOrdered(start, this.to);
            this.from = start;

            result.setTenantId(tenantId);
            result.setFrom(this.from);
            result.setTo(this.to);
            result.setDryRun(this.dryRun);
        }

        /** 某条规则实际生效的窗口起点。 */
        private LocalDateTime windowFrom(AlertRuleEntity rule) {
            if (explicitWindow) {
                return from;
            }
            int minutes = rule.getWindowMinutes() == null || rule.getWindowMinutes() <= 0
                    ? properties.getDefaultScanWindowMinutes() : rule.getWindowMinutes();
            LocalDateTime candidate = to.minusMinutes(minutes);
            return candidate.isBefore(from) ? from : candidate;
        }

        private AuditHistoryReader.ScanResult loginSuccesses() {
            if (loginSuccesses == null) {
                loginSuccesses = load(AUTH_CATEGORY, LOGIN_SUCCESS_TYPES, SUCCESS_ONLY);
            }
            return loginSuccesses;
        }

        private AuditHistoryReader.ScanResult loginFailures() {
            if (loginFailures == null) {
                loginFailures = load(AUTH_CATEGORY, LOGIN_FAILURE_TYPES, FAILURE_ONLY);
            }
            return loginFailures;
        }

        private AuditHistoryReader.ScanResult grants() {
            if (grants == null) {
                grants = load(List.of(AuditCategory.AUTHORIZATION), GRANT_EVENT_TYPES, null);
            }
            return grants;
        }

        private AuditHistoryReader.ScanResult exports() {
            if (exports == null) {
                exports = load(null, EXPORT_EVENT_TYPES, null);
            }
            return exports;
        }

        private AgentToolCallReader.ScanResult toolCalls() {
            if (toolCalls == null) {
                toolCalls = toolCallReader.scan(tenantId, from, to, properties.getMaxScanRecordsPerTenant());
                scanned += toolCalls.size();
                truncated = truncated || toolCalls.truncated();
            }
            return toolCalls;
        }

        private AuditHistoryReader.ScanResult load(List<AuditCategory> categories, List<String> eventTypes,
                                                   List<AuditResult> results) {
            AuditHistoryReader.ScanResult slice = historyReader.scan(tenantId, categories, eventTypes,
                    results, from, to, properties.getMaxScanRecordsPerTenant());
            scanned += slice.size();
            truncated = truncated || slice.truncated();
            return slice;
        }

        /** 按规则窗口过滤一个审计切片。 */
        private List<AuditRecord> inWindow(AuditHistoryReader.ScanResult slice, LocalDateTime windowFrom) {
            List<AuditRecord> filtered = new ArrayList<>();
            for (AuditRecord record : slice.records()) {
                if (record.getCreatedAt() != null && !record.getCreatedAt().isBefore(windowFrom)) {
                    filtered.add(record);
                }
            }
            return filtered;
        }

        /** 工具调用按规则窗口过滤。 */
        private List<AgentToolCallReader.ToolCall> inWindow(AgentToolCallReader.ScanResult slice,
                                                            LocalDateTime windowFrom) {
            List<AgentToolCallReader.ToolCall> filtered = new ArrayList<>();
            for (AgentToolCallReader.ToolCall call : slice.calls()) {
                if (call.calledAt() != null && !call.calledAt().isBefore(windowFrom)) {
                    filtered.add(call);
                }
            }
            return filtered;
        }

        private String countryOf(AuditRecord record) {
            return historyReader.countryOf(record, tenantId, geoCache);
        }

        /**
         * 主体过滤。
         *
         * <p>指定 {@code subjectId} 时只放行该主体；以 IP 为主体的告警一律不放行，
         * 查询目标是该主体，无关 IP 的告警会淹没结果。</p>
         */
        private boolean matchesSubjectFilter(String subjectType, Long subjectId) {
            if (subjectFilter == null) {
                return true;
            }
            return subjectId != null && subjectFilter.equals(subjectId)
                    && !UebaConstants.SUBJECT_IP.equals(subjectType);
        }

        private void skip(String detectionType, String reason) {
            result.getSkipped().putIfAbsent(detectionType, reason);
        }

        private void skipAll(String reason) {
            UebaConstants.DETECTION_TYPES.forEach(type -> skip(type, reason));
        }

        private void finish(long startedAt) {
            result.setAuditRecordsScanned(scanned);
            result.setScanTruncated(truncated);
            result.setElapsedMs(System.currentTimeMillis() - startedAt);
            if (truncated) {
                skip("SCAN", "审计回溯被 max-scan-records-per-tenant（"
                        + properties.getMaxScanRecordsPerTenant() + " 条）截断，本轮结论不完整");
            }
            if (result.getTruncated() > 0) {
                skip("ALERT_CAP", "本轮产生的告警已达 max-alerts-per-scan（" + maxAlerts
                        + " 条）上限，另有 " + result.getTruncated() + " 项命中被丢弃，应收窄窗口分批扫描");
            }
        }
    }

    // ============================== 产出与公共辅助 ==============================

    private void emit(Scan scan, AnomalyFinding finding) {
        if (finding == null) {
            return;
        }
        scan.result.setFindings(scan.result.getFindings() + 1);
        scan.result.getByDetectionType().merge(finding.getDetectionType(), 1, Integer::sum);
        if (scan.dryRun) {
            // 试运行也要过冷却期，否则预览条数与实际运行不一致，无法据此判断阈值是否合适
            if (alertService.isSuppressed(finding)) {
                scan.result.setSuppressed(scan.result.getSuppressed() + 1);
                return;
            }
            if (scan.result.getAlertsRaised() >= scan.maxAlerts) {
                scan.result.setTruncated(scan.result.getTruncated() + 1);
                return;
            }
            scan.result.setAlertsRaised(scan.result.getAlertsRaised() + 1);
            scan.result.getAlerts().add(alertService.preview(finding));
            return;
        }
        if (scan.result.getAlertsRaised() >= scan.maxAlerts) {
            scan.result.setTruncated(scan.result.getTruncated() + 1);
            return;
        }
        AlertEntity alert = alertService.raise(finding, scan.inRunKeys);
        if (alert == null) {
            scan.result.setSuppressed(scan.result.getSuppressed() + 1);
            return;
        }
        scan.result.setAlertsRaised(scan.result.getAlertsRaised() + 1);
        scan.result.getAlerts().add(AlertVO.from(alert));
    }

    /**
     * 当前生效的规则，按检测类型索引。
     *
     * <p>一次查全再在内存里索引：{@link AlertRuleService#effectiveRules} 已按编码做了
     * 「租户覆盖平台」的合并，这里再按检测类型收敛一次。同一检测类型下若有多条不同编码的规则，
     * 租户自定义优先于平台内置；<b>同为平台（或同为租户）时保留先出现的那一条</b>，
     * 后出现的被静默丢弃。</p>
     *
     * <p>一个检测类型只可能有一条规则生效，因此平台种子里不得出现两条同 {@code detection_type}
     * 的规则：第二条不报错、不告警，只是永远不执行，但在控制台里可见可改。
     * 种子的 {@code ON DUPLICATE KEY UPDATE id = id} 不回写既有行，交付口径是空库首启，
     * 因此这类修正的生效方式是重建数据库，而不是在运行中的库上打补丁。</p>
     */
    private Map<String, AlertRuleEntity> rulesByType(long tenantId) {
        Map<String, AlertRuleEntity> map = new LinkedHashMap<>();
        for (AlertRuleEntity rule : ruleService.effectiveRules(tenantId)) {
            String type = upper(rule.getDetectionType());
            if (type == null) {
                continue;
            }
            AlertRuleEntity existing = map.get(type);
            if (existing == null
                    || (isPlatform(existing.getTenantId()) && !isPlatform(rule.getTenantId()))) {
                map.put(type, rule);
            }
        }
        return map;
    }

    private Map<String, AlertRuleEntity> filterTypes(Map<String, AlertRuleEntity> rules, List<String> wanted) {
        if (wanted == null || wanted.isEmpty()) {
            return rules;
        }
        Set<String> types = new LinkedHashSet<>();
        wanted.forEach(type -> {
            String value = upper(type);
            if (value != null) {
                types.add(value);
            }
        });
        Map<String, AlertRuleEntity> filtered = new LinkedHashMap<>();
        rules.forEach((type, rule) -> {
            if (types.contains(type)) {
                filtered.put(type, rule);
            }
        });
        return filtered;
    }

    private AnomalyFinding.AnomalyFindingBuilder base(long tenantId, AlertRuleEntity rule, String detectionType) {
        return AnomalyFinding.builder()
                .tenantId(tenantId)
                .rule(rule)
                .detectionType(detectionType)
                .observedAt(LocalDateTime.now());
    }

    /** 上一次成功登录，严格早于本次观测；查不到返回 null。 */
    private AuditRecord lastLoginBefore(LoginObservation observation) {
        LocalDateTime until = observation.getObservedAt() == null
                ? LocalDateTime.now() : observation.getObservedAt().minusMinutes(1);
        List<AuditRecord> records = historyReader.recent(observation.getTenantId(), AUTH_CATEGORY,
                LOGIN_SUCCESS_TYPES, SUCCESS_ONLY, subjectTypeOf(observation),
                String.valueOf(observation.getSubjectId()), null, until, 1);
        return records.isEmpty() ? null : records.get(0);
    }

    /**
     * 基线是否够格支撑判定。
     *
     * @return null 表示够用，否则返回不够用的原因（会写进扫描结果的 skipped 里）
     */
    private String insufficientBaseline(Map<String, UebaBaselineEntity> buckets, AlertRuleEntity rule,
                                        String dimensionLabel) {
        if (buckets == null || buckets.isEmpty()) {
            return dimensionLabel + "基线尚未建立（该主体在 nxi_ueba_baseline 里没有 "
                    + dimensionLabel + " 维度的任何桶）";
        }
        int minSamples = minSamplesOf(rule);
        int samples = totalSamples(buckets);
        if (samples < minSamples) {
            return dimensionLabel + "基线样本不足：" + samples + " 条，少于阈值 " + minSamples + " 条";
        }
        boolean usable = buckets.values().stream().anyMatch(baselineService::isUsable);
        if (!usable) {
            return dimensionLabel + "基线置信度全部低于 " + Statistics.format(UebaConstants.USABLE_CONFIDENCE)
                    + "（样本量或窗口覆盖度不够），不足以支撑判定";
        }
        return null;
    }

    private int minSamplesOf(AlertRuleEntity rule) {
        return Thresholds.of(rule.getThreshold()).intOf(UebaConstants.TH_MIN_SAMPLES,
                properties.getMinSamplesForBaseline(), 1, 1_000_000);
    }

    private int totalSamples(Map<String, UebaBaselineEntity> buckets) {
        return buckets.values().stream()
                .mapToInt(row -> row.getSampleCount() == null ? 0 : row.getSampleCount())
                .sum();
    }

    /** 把基线桶按样本数降序渲染成「中国(58 次)、美国(3 次)」形式的可读文本。 */
    private List<String> describeBuckets(Map<String, UebaBaselineEntity> buckets, int limit) {
        return buckets.values().stream()
                .sorted(Comparator.comparingInt((UebaBaselineEntity row) ->
                        row.getSampleCount() == null ? 0 : row.getSampleCount()).reversed())
                .limit(Math.max(1, limit))
                .map(row -> BaselineVO.bucketLabel(row.getDimension(), row.getBucketKey())
                        + "(" + (row.getSampleCount() == null ? 0 : row.getSampleCount()) + " 次)")
                .toList();
    }

    private String dimensionLabel(String dimension) {
        return BaselineVO.dimensionLabel(dimension);
    }

    private Map<String, List<AuditRecord>> groupBySubject(List<AuditRecord> records) {
        Map<String, List<AuditRecord>> grouped = new LinkedHashMap<>();
        for (AuditRecord record : records) {
            String subjectType = AuditHistoryReader.subjectTypeOf(record.getActorType());
            Long subjectId = AuditHistoryReader.subjectIdOf(record.getActorId());
            if (subjectType == null || subjectId == null || record.getCreatedAt() == null) {
                continue;
            }
            grouped.computeIfAbsent(subjectType + ":" + subjectId, key -> new ArrayList<>()).add(record);
        }
        return grouped;
    }

    /** 一批记录代表的主体 ID：优先取审计里真实的 actor_id，取不到时用自然键派生稳定代理 ID。 */
    private Long subjectIdOfRecords(List<AuditRecord> records, String subjectType, String naturalKey) {
        for (AuditRecord record : records) {
            Long id = AuditHistoryReader.subjectIdOf(record.getActorId());
            if (id != null) {
                return id;
            }
        }
        return UebaConstants.pseudoSubjectId(subjectType, naturalKey);
    }

    private void putWindow(Map<String, Object> evidence, AlertRuleEntity rule,
                           LocalDateTime from, LocalDateTime to) {
        evidence.put("windowFrom", from.format(CLOCK_FMT));
        evidence.put("windowTo", to.format(CLOCK_FMT));
        evidence.put("windowMinutes", minutesBetween(from, to));
        evidence.put("ruleCode", rule.getCode());
        evidence.put("ruleName", rule.getName());
        evidence.put("configuredWindowMinutes", rule.getWindowMinutes());
        evidence.put("ruleThreshold", Thresholds.of(rule.getThreshold()).raw());
    }

    /** 阈值来源，写进证据是为了让管理员知道该改规则还是改全局配置。 */
    private String sourceOf(AlertRuleEntity rule, String key) {
        return Thresholds.of(rule.getThreshold()).has(key)
                ? "规则 " + rule.getCode() + " 的 threshold 配置"
                : "全局默认 nexusiam.ueba.*";
    }

    /** 规则严重度归一：没配或配了脏值时按 MEDIUM 处理，与告警表的列默认值一致。 */
    private String normalSeverity(String ruleSeverity) {
        String value = upper(ruleSeverity);
        if (value == null || UebaConstants.severityRank(value) < 0) {
            return UebaConstants.SEVERITY_MEDIUM;
        }
        return value;
    }

    /**
     * 严重度升级：命中量达到阈值的三倍时上调一级。
     *
     * <p>阈值是「需要关注」的界线，不是「严重事件」的界线。一晚失败 6 次与 600 次都超过同一阈值，
     * 但两者不应在告警列表里同级呈现，否则正在被破解的账号会按同一优先级排队处理。</p>
     */
    private String escalate(String ruleSeverity, int observed, int threshold) {
        String current = normalSeverity(ruleSeverity);
        if (threshold <= 0 || observed < threshold * 3L) {
            return current;
        }
        int rank = UebaConstants.severityRank(current);
        if (rank < 0 || rank >= UebaConstants.SEVERITY_ORDER.size() - 1) {
            return current;
        }
        return UebaConstants.SEVERITY_ORDER.get(rank + 1);
    }

    private double requiredSpeed(double distanceKm, long elapsedMinutes) {
        double hours = Math.max(elapsedMinutes, 1) / 60.0;
        return distanceKm / hours;
    }

    private String roleCodeOf(AuditRecord record) {
        String roleCode = firstNonBlank(detailText(record, "roleCode"), record.getTargetName());
        return roleCode == null || roleCode.isBlank() ? null : roleCode.trim();
    }

    /** 从审计明细里取单次导出的行数；端点未记录则为 0，不做推测。 */
    private long maxReportedRows(List<AuditRecord> records) {
        long max = 0L;
        for (AuditRecord record : records) {
            for (String key : List.of("rowCount", "rows", "total", "count", "exportedRows")) {
                Long value = detailLong(record, key);
                if (value != null && value > max) {
                    max = value;
                }
            }
        }
        return max;
    }

    private String detailText(AuditRecord record, String key) {
        Map<String, Object> detail = record.getDetail();
        if (detail == null) {
            return null;
        }
        Object value = detail.get(key);
        return value == null ? null : String.valueOf(value);
    }

    private Long detailLong(AuditRecord record, String key) {
        Map<String, Object> detail = record.getDetail();
        if (detail == null) {
            return null;
        }
        Object value = detail.get(key);
        if (value instanceof Number number) {
            return number.longValue();
        }
        if (value == null) {
            return null;
        }
        try {
            return Long.parseLong(String.valueOf(value).trim());
        } catch (NumberFormatException e) {
            return null;
        }
    }

    private List<Long> idsOf(List<AuditRecord> records) {
        List<Long> ids = new ArrayList<>();
        for (AuditRecord record : records) {
            if (record.getId() != null && ids.size() < MAX_RELATED_AUDIT_IDS) {
                ids.add(record.getId());
            }
        }
        return ids;
    }

    private Set<String> distinctValues(List<AuditRecord> records,
                                       Function<AuditRecord, String> extractor) {
        Set<String> values = new LinkedHashSet<>();
        for (AuditRecord record : records) {
            String value = extractor.apply(record);
            if (value != null && !value.isBlank()) {
                values.add(value.trim());
            }
        }
        return values;
    }

    private Map<String, Long> countBy(List<AuditRecord> records,
                                      Function<AuditRecord, String> extractor) {
        Map<String, Long> counts = new LinkedHashMap<>();
        for (AuditRecord record : records) {
            String value = extractor.apply(record);
            counts.merge(value == null || value.isBlank() ? "UNKNOWN" : value.trim(), 1L, Long::sum);
        }
        return counts;
    }

    private String mostFrequent(List<AuditRecord> records,
                                Function<AuditRecord, String> extractor) {
        return countBy(records, extractor).entrySet().stream()
                .filter(entry -> !"UNKNOWN".equals(entry.getKey()))
                .max(Map.Entry.comparingByValue())
                .map(Map.Entry::getKey)
                .orElse(null);
    }

    private int maxGroupSize(Map<String, List<AuditRecord>> grouped) {
        return grouped.values().stream().mapToInt(List::size).max().orElse(0);
    }

    private List<String> sample(Set<String> values) {
        return values.stream().limit(MAX_EVIDENCE_SAMPLES).toList();
    }

    private String describeCounts(Map<String, Long> counts) {
        if (counts.isEmpty()) {
            return "无";
        }
        return counts.entrySet().stream()
                .sorted(Map.Entry.<String, Long>comparingByValue().reversed())
                .limit(MAX_EVIDENCE_SAMPLES)
                .map(entry -> entry.getKey() + " × " + entry.getValue())
                .reduce((left, right) -> left + "；" + right)
                .orElse("无");
    }

    private LocalDateTime earliest(List<AuditRecord> records) {
        return records.stream().map(AuditRecord::getCreatedAt)
                .filter(Objects::nonNull)
                .min(Comparator.naturalOrder())
                .orElse(LocalDateTime.now());
    }

    private LocalDateTime latest(List<AuditRecord> records) {
        return records.stream().map(AuditRecord::getCreatedAt)
                .filter(Objects::nonNull)
                .max(Comparator.naturalOrder())
                .orElse(LocalDateTime.now());
    }

    /** 工具调用里最近一次发生的时间。 */
    private LocalDateTime latestToolCall(List<AgentToolCallReader.ToolCall> calls) {
        return calls.stream().map(AgentToolCallReader.ToolCall::calledAt)
                .filter(Objects::nonNull)
                .max(Comparator.naturalOrder())
                .orElse(LocalDateTime.now());
    }

    /** 工具调用里最常见的来源 IP；取不到则留空，不做推测。 */
    private String mostFrequentToolIp(List<AgentToolCallReader.ToolCall> calls) {
        Map<String, Integer> counts = new LinkedHashMap<>();
        for (AgentToolCallReader.ToolCall call : calls) {
            String ip = call.ip();
            if (ip == null || ip.isBlank() || "UNKNOWN".equals(ip)) {
                continue;
            }
            counts.merge(ip.trim(), 1, Integer::sum);
        }
        return counts.entrySet().stream()
                .max(Map.Entry.comparingByValue())
                .map(Map.Entry::getKey)
                .orElse(null);
    }

    /** 调用流水带的 traceId，供排查时与协议层日志对齐。 */
    private List<String> traceIdsOf(List<AgentToolCallReader.ToolCall> calls) {
        List<String> traceIds = new ArrayList<>();
        for (AgentToolCallReader.ToolCall call : calls) {
            String traceId = call.traceId();
            if (traceId == null || traceId.isBlank() || traceIds.contains(traceId)) {
                continue;
            }
            traceIds.add(traceId.trim());
            if (traceIds.size() >= MAX_EVIDENCE_SAMPLES) {
                break;
            }
        }
        return traceIds;
    }

    private long minutesBetween(LocalDateTime from, LocalDateTime to) {
        return Math.max(0L, Duration.between(from, to).toMinutes());
    }

    private String geoName(LoginObservation observation) {
        if (observation.getGeoDisplay() != null && !observation.getGeoDisplay().isBlank()) {
            return observation.getGeoDisplay();
        }
        return GeoCatalog.nameOf(observation.getGeoCountry());
    }

    private String geoLabel(String code, String name) {
        if (name == null || name.isBlank() || name.equals(code)) {
            return code == null ? "未知地区" : code;
        }
        return name + "(" + code + ")";
    }

    private String subjectTypeOf(LoginObservation observation) {
        return observation.getSubjectType() == null || observation.getSubjectType().isBlank()
                ? UebaConstants.SUBJECT_USER : observation.getSubjectType().trim().toUpperCase();
    }

    private boolean isPlatform(Long tenantId) {
        return tenantId != null && tenantId == TenantContext.PLATFORM_TENANT_ID;
    }

    private double nz(Double value) {
        return value == null ? 0d : value;
    }

    private String orUnknown(String value) {
        return value == null || value.isBlank() || "null".equals(value) ? "未填写" : value;
    }

    private String shorten(String value, int max) {
        if (value == null) {
            return "";
        }
        return value.length() <= max ? value : value.substring(0, max);
    }

    private String upper(String value) {
        return value == null || value.isBlank() ? null : value.trim().toUpperCase();
    }

    private String firstNonBlank(String... values) {
        for (String value : values) {
            if (value != null && !value.isBlank()) {
                return value.trim();
            }
        }
        return null;
    }
}
