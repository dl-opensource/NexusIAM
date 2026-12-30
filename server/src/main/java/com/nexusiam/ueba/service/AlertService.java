package com.nexusiam.ueba.service;

import com.baomidou.mybatisplus.core.conditions.query.LambdaQueryWrapper;
import com.baomidou.mybatisplus.extension.plugins.pagination.Page;
import com.nexusiam.audit.AuditCategory;
import com.nexusiam.audit.AuditEvent;
import com.nexusiam.audit.AuditResult;
import com.nexusiam.audit.AuditService;
import com.nexusiam.audit.AuditSeverity;
import com.nexusiam.common.api.BizException;
import com.nexusiam.common.api.ErrorCode;
import com.nexusiam.common.api.PageResult;
import com.nexusiam.common.event.IdentityEvent;
import com.nexusiam.common.event.IdentityEventPublisher;
import com.nexusiam.common.event.IdentityEvents;
import com.nexusiam.common.tenant.TenantContext;
import com.nexusiam.common.util.CodecUtils;
import com.nexusiam.common.util.JsonUtils;
import com.nexusiam.risk.spi.RiskEnginePort;
import com.nexusiam.ueba.dto.AlertActionRequest;
import com.nexusiam.ueba.dto.AlertQuery;
import com.nexusiam.ueba.entity.AlertEntity;
import com.nexusiam.ueba.entity.AlertRuleEntity;
import com.nexusiam.ueba.mapper.AlertMapper;
import com.nexusiam.ueba.mapper.AlertRuleMapper;
import com.nexusiam.ueba.support.AnomalyFinding;
import com.nexusiam.ueba.support.UebaConstants;
import com.nexusiam.ueba.support.UebaTime;
import com.nexusiam.ueba.vo.AlertStatsVO;
import com.nexusiam.ueba.vo.AlertVO;
import com.nexusiam.ueba.vo.DetectionTypeVO;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.stereotype.Service;
import org.springframework.transaction.PlatformTransactionManager;
import org.springframework.transaction.TransactionDefinition;
import org.springframework.transaction.annotation.Transactional;
import org.springframework.transaction.support.DefaultTransactionDefinition;
import org.springframework.transaction.support.TransactionSynchronization;
import org.springframework.transaction.support.TransactionSynchronizationManager;
import org.springframework.transaction.support.TransactionTemplate;

import java.time.Duration;
import java.time.LocalDateTime;
import java.time.format.DateTimeFormatter;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;

/**
 * 告警生命周期：产生 → 确认 → 调查 → 归档。
 *
 * <p>{@link #raise} 是唯一写入告警的入口，检测器一律通过它落库，使「冷却期抑制、风险评分联动、
 * 自动处置、通知分发、审计留痕、事件发布」六件事在一处按固定顺序执行。
 * 各检测器自行写库会漏掉冷却期，而一次凭证填充攻击可在几分钟内产生上万条重复告警。</p>
 *
 * <p>与风险引擎是<b>联动而非重算</b>：落库前调用 {@link RiskEnginePort#assess} 取当次综合风险分
 * 与因子明细，写进 {@code nxi_alert.risk_score} 与证据 JSON。严重度另外提供一个下限，
 * 使 CRITICAL 级告警在引擎只给 30 分时仍不被显示成低风险。</p>
 */
@Slf4j
@Service
@RequiredArgsConstructor
public class AlertService {

    private static final DateTimeFormatter ALERT_NO_DAY = DateTimeFormatter.ofPattern("yyyyMMdd");

    /** 态势统计的采样上限。超过这个量级时分布类指标按最近若干条近似，总数与未归档数仍然精确。 */
    private static final int STATS_SAMPLE_CAP = 5000;

    private final AlertMapper alertMapper;
    private final AlertRuleMapper alertRuleMapper;
    private final AlertDispatcher alertDispatcher;
    private final AlertAutoActionService autoActionService;
    private final RiskEnginePort riskEnginePort;
    private final AuditService auditService;
    private final IdentityEventPublisher eventPublisher;
    private final PlatformTransactionManager transactionManager;

    // ============================== 产生 ==============================

    /**
     * 把一次异常判定落成告警。事务只包「判定 + 插行」，处置/通知/留痕在提交之后由 {@code settle} 执行。
     *
     * @param finding 检测结果
     * @param inRunKeys 本轮扫描内已经产生过告警的去重键，用于同批次抑制；可为 null
     * @return 落库的告警；被冷却期或批次内去重抑制时返回 null
     */
    @Transactional(rollbackFor = Exception.class)
    public AlertEntity raise(AnomalyFinding finding, Set<String> inRunKeys) {
        AlertRuleEntity rule = finding.getRule();
        String dedupeKey = finding.effectiveDedupeKey();
        if (inRunKeys != null && !inRunKeys.add(dedupeKey)) {
            log.debug("告警在本轮扫描内已被抑制：{}", dedupeKey);
            return null;
        }
        if (suppressed(finding, rule)) {
            log.debug("告警被冷却期抑制：{}", dedupeKey);
            return null;
        }

        LocalDateTime now = LocalDateTime.now();
        AlertEntity alert = new AlertEntity();
        Long tenantId = finding.getTenantId();
        if (tenantId == null) {
            // 丢弃一条告警优于写出无主或跨租户的告警：后者会出现在所有租户的视野里
            throw new BizException(ErrorCode.BAD_REQUEST,
                    "检测结果缺少租户标识，无法落库告警（detectionType=" + finding.getDetectionType() + "）");
        }
        alert.setTenantId(tenantId);
        alert.setAlertNo(nextAlertNo(now));
        alert.setRuleId(rule == null ? null : rule.getId());
        alert.setRuleCode(rule == null ? null : rule.getCode());
        alert.setTitle(truncate(finding.getTitle(), UebaConstants.LEN_TITLE));
        alert.setDetectionType(finding.getDetectionType());
        alert.setSeverity(finding.effectiveSeverity());
        alert.setSubjectType(finding.getSubjectType() == null
                ? UebaConstants.SUBJECT_USER : finding.getSubjectType());
        alert.setSubjectId(finding.getSubjectId());
        alert.setSubjectName(truncate(finding.getSubjectName(), UebaConstants.LEN_NAME));
        alert.setRelatedAuditIds(truncate(joinIds(finding.getRelatedAuditIds()),
                UebaConstants.LEN_RELATED_AUDIT_IDS));
        alert.setStatus(UebaConstants.ALERT_OPEN);
        alert.setNotifyStatus(UebaConstants.NOTIFY_PENDING);
        alert.setCreatedAt(now);
        alert.setUpdatedAt(now);

        // 证据里补上判定时刻与规则快照，供事后复盘确定当时的阈值
        Map<String, Object> evidence = finding.getEvidence() == null
                ? new LinkedHashMap<>() : new LinkedHashMap<>(finding.getEvidence());
        evidence.put("observedAt", finding.getObservedAt() == null ? now : finding.getObservedAt());
        evidence.put("detectionType", finding.getDetectionType());
        if (finding.getIp() != null) {
            evidence.put("ip", finding.getIp());
        }
        if (finding.getGeo() != null) {
            evidence.put("geo", finding.getGeo());
        }
        if (rule != null) {
            Map<String, Object> ruleSnapshot = new LinkedHashMap<>();
            ruleSnapshot.put("ruleId", rule.getId());
            ruleSnapshot.put("ruleCode", rule.getCode());
            ruleSnapshot.put("ruleTenantId", rule.getTenantId());
            ruleSnapshot.put("windowMinutes", rule.getWindowMinutes());
            ruleSnapshot.put("cooldownMinutes", rule.getCooldownMinutes());
            ruleSnapshot.put("autoAction", rule.getAutoAction());
            ruleSnapshot.put("threshold", JsonUtils.toMap(rule.getThreshold()));
            evidence.put("rule", ruleSnapshot);
        }

        RiskEnginePort.RiskAssessment risk = assessRisk(alert, finding, evidence);
        int severityFloor = severityFloor(alert.getSeverity());
        int engineScore = risk == null ? 0 : risk.getScore();
        // 告警自身的严重度是风险分的下限：一条 CRITICAL 告警不该在态势大屏上显示成低风险
        alert.setRiskScore(Math.max(severityFloor, engineScore));
        evidence.put("riskScoreFromEngine", engineScore);
        evidence.put("riskSeverityFloor", severityFloor);
        alert.setEvidence(JsonUtils.toJson(evidence));
        alert.setExplainText(truncate(buildExplain(finding, risk, alert), UebaConstants.LEN_EXPLAIN));
        alert.setAiExplanation(aiExplanation(rule, finding, risk, alert));

        alertMapper.insert(alert);
        afterCommit(() -> settle(alert, rule, finding));
        return alert;
    }

    /**
     * 告警行提交之后的收尾：自动处置 → 通知分发 → 结果回写（独立事务）→ 事件发布 → 审计留痕。
     *
     * <p>处置与分发不可回滚（会话已断、邮件已发出）。若圈在插行事务里，后续任一步抛异常会连告警行
     * 一起回滚，出现「账号已停用但管理员看不到告警」。移到提交之后也把 SMTP/Webhook 的网络等待
     * 移出事务边界；注意 Spring 的 afterCommit 跑在连接归还之前，这段等待仍占用调用线程，
     * 只是不再计入事务时长、不再让插行一起回滚。</p>
     *
     * <p>异常在此收口：afterCommit 抛出的异常会传给调用方，而告警行已提交成功。</p>
     */
    private void settle(AlertEntity alert, AlertRuleEntity rule, AnomalyFinding finding) {
        try {
            String actionTaken = autoActionService.apply(alert, rule, finding.getIp());
            AlertDispatcher.DispatchOutcome outcome = alertDispatcher.dispatch(alert, rule);
            try {
                writeBackOutcome(alert, actionTaken, outcome);
            } catch (Exception e) {
                log.error("告警 {} 的处置/通知结果回写失败：{}", alert.getAlertNo(), e.getMessage(), e);
            }
            // 规范事件在告警落库后发布一次，Webhook 订阅方由此拿到完整告警内容；
            // 分发器不再重复发布，避免同一订阅收到两份
            alertDispatcher.publishRaised(alert, rule);
            auditRaised(alert, finding, outcome, actionTaken);
            if (!outcome.failedChannels().isEmpty()) {
                log.warn("告警 {} 的部分渠道通知失败：{}", alert.getAlertNo(), outcome.failureReasons());
            }
        } catch (Exception e) {
            log.error("告警 {} 提交后的处置/通知/留痕失败：{}", alert.getAlertNo(), e.getMessage(), e);
        }
    }

    private void writeBackOutcome(AlertEntity alert, String actionTaken, AlertDispatcher.DispatchOutcome outcome) {
        AlertEntity update = new AlertEntity();
        update.setId(alert.getId());
        update.setAutoActionTaken(truncate(actionTaken, 32));
        update.setNotifiedChannels(truncate(String.join(",", outcome.succeededChannels()),
                UebaConstants.LEN_CHANNELS));
        update.setNotifyStatus(outcome.status());
        update.setUpdatedAt(LocalDateTime.now());
        // 必须 REQUIRES_NEW：afterCommit 里原事务已提交，REQUIRED 会挂到那个已完成的事务上，
        // 这次 update 会在事务清理时被丢掉，告警详情里永远停在「待通知」
        TransactionTemplate tx = new TransactionTemplate(transactionManager,
                new DefaultTransactionDefinition(TransactionDefinition.PROPAGATION_REQUIRES_NEW));
        tx.executeWithoutResult(status -> alertMapper.updateById(update));
        alert.setAutoActionTaken(update.getAutoActionTaken());
        alert.setNotifiedChannels(update.getNotifiedChannels());
        alert.setNotifyStatus(update.getNotifyStatus());
    }

    /**
     * 有事务就等提交后再跑，没有事务就立刻跑。
     *
     * <p>afterCommit 与提交在同一线程上，TenantContext / MDC(traceId) / SecurityContext 仍在，
     * 无需再 runAs；{@code auditService.record} 的 @Async 由 AsyncConfig 的装饰器传递上下文。</p>
     */
    private void afterCommit(Runnable task) {
        if (!TransactionSynchronizationManager.isSynchronizationActive()) {
            task.run();
            return;
        }
        TransactionSynchronizationManager.registerSynchronization(new TransactionSynchronization() {
            @Override
            public void afterCommit() {
                task.run();
            }
        });
    }

    /** 试运行模式下的告警构造：走完全部判定与解释生成，但不落库、不通知、不处置。 */
    public AlertVO preview(AnomalyFinding finding) {
        AlertRuleEntity rule = finding.getRule();
        AlertEntity draft = new AlertEntity();
        draft.setId(null);
        draft.setTenantId(finding.getTenantId());
        draft.setAlertNo(nextAlertNo(LocalDateTime.now()) + "(试运行)");
        draft.setRuleId(rule == null ? null : rule.getId());
        draft.setRuleCode(rule == null ? null : rule.getCode());
        draft.setTitle(truncate(finding.getTitle(), UebaConstants.LEN_TITLE));
        draft.setDetectionType(finding.getDetectionType());
        draft.setSeverity(finding.effectiveSeverity());
        draft.setSubjectType(finding.getSubjectType() == null
                ? UebaConstants.SUBJECT_USER : finding.getSubjectType());
        draft.setSubjectId(finding.getSubjectId());
        draft.setSubjectName(finding.getSubjectName());
        draft.setRelatedAuditIds(truncate(joinIds(finding.getRelatedAuditIds()),
                UebaConstants.LEN_RELATED_AUDIT_IDS));
        draft.setRiskScore(severityFloor(draft.getSeverity()));
        draft.setStatus(UebaConstants.ALERT_OPEN);
        draft.setNotifyStatus(UebaConstants.NOTIFY_SKIPPED);
        draft.setCreatedAt(LocalDateTime.now());
        Map<String, Object> evidence = finding.getEvidence() == null
                ? new LinkedHashMap<>() : new LinkedHashMap<>(finding.getEvidence());
        evidence.put("observedAt", finding.getObservedAt());
        evidence.put("dryRun", true);
        draft.setEvidence(JsonUtils.toJson(evidence));
        draft.setExplainText(truncate(buildExplain(finding, null, draft), UebaConstants.LEN_EXPLAIN));
        return AlertVO.from(draft);
    }

    // ============================== 查询 ==============================

    public PageResult<AlertVO> page(long tenantId, AlertQuery query) {
        Page<AlertEntity> page = alertMapper.selectPage(
                new Page<>(query.getPageNum(), query.getPageSize()), wrapper(tenantId, query));
        return PageResult.of(page.getRecords().stream().map(AlertVO::from).toList(),
                page.getTotal(), page.getCurrent(), page.getSize());
    }

    public List<AlertVO> list(long tenantId, AlertQuery query, int limit) {
        LambdaQueryWrapper<AlertEntity> wrapper = wrapper(tenantId, query)
                .orderByDesc(AlertEntity::getId)
                .last("LIMIT " + Math.max(1, Math.min(limit, 1000)));
        return alertMapper.selectList(wrapper).stream().map(AlertVO::from).toList();
    }

    public AlertVO get(long tenantId, Long id) {
        return AlertVO.from(require(tenantId, id));
    }

    /** 未归档告警数，供态势大屏与合规指标使用。 */
    public long countOpen(long tenantId) {
        Long count = alertMapper.selectCount(new LambdaQueryWrapper<AlertEntity>()
                .eq(AlertEntity::getTenantId, tenantId)
                .notIn(AlertEntity::getStatus, UebaConstants.ALERT_TERMINAL_STATUSES));
        return count == null ? 0L : count;
    }

    /**
     * 告警态势统计。
     *
     * <p>总数与未归档数走精确 COUNT；分布、Top 榜单与 MTTR 基于最近 {@value #STATS_SAMPLE_CAP} 条
     * 计算，超出时 {@code sampled = true}。这是有意的取舍：态势首屏需在几百毫秒内返回，
     * 对数万条告警的窗口执行二十余次分组 COUNT 会显著延迟首屏；近似值足以判断「哪类告警最多」，
     * 并以 {@code sampled} 明确告知调用方结果非精确。</p>
     */
    public AlertStatsVO stats(long tenantId, LocalDateTime from, LocalDateTime to) {
        LocalDateTime end = to == null ? LocalDateTime.now() : to;
        LocalDateTime start = from == null ? UebaTime.daysAgo(30) : from;
        UebaTime.assertOrdered(start, end);

        AlertStatsVO vo = new AlertStatsVO();
        vo.setTenantId(tenantId);
        vo.setFrom(start);
        vo.setTo(end);

        Long total = alertMapper.selectCount(new LambdaQueryWrapper<AlertEntity>()
                .eq(AlertEntity::getTenantId, tenantId)
                .ge(AlertEntity::getCreatedAt, start)
                .le(AlertEntity::getCreatedAt, end));
        vo.setTotal(total == null ? 0L : total);

        Long open = alertMapper.selectCount(new LambdaQueryWrapper<AlertEntity>()
                .eq(AlertEntity::getTenantId, tenantId)
                .ge(AlertEntity::getCreatedAt, start)
                .le(AlertEntity::getCreatedAt, end)
                .notIn(AlertEntity::getStatus, UebaConstants.ALERT_TERMINAL_STATUSES));
        vo.setOpenCount(open == null ? 0L : open);

        Long unassigned = alertMapper.selectCount(new LambdaQueryWrapper<AlertEntity>()
                .eq(AlertEntity::getTenantId, tenantId)
                .ge(AlertEntity::getCreatedAt, start)
                .le(AlertEntity::getCreatedAt, end)
                .isNull(AlertEntity::getAssigneeId)
                .notIn(AlertEntity::getStatus, UebaConstants.ALERT_TERMINAL_STATUSES));
        vo.setUnassignedCount(unassigned == null ? 0L : unassigned);

        List<AlertEntity> sample = alertMapper.selectList(new LambdaQueryWrapper<AlertEntity>()
                .eq(AlertEntity::getTenantId, tenantId)
                .ge(AlertEntity::getCreatedAt, start)
                .le(AlertEntity::getCreatedAt, end)
                .orderByDesc(AlertEntity::getId)
                .last("LIMIT " + STATS_SAMPLE_CAP));
        vo.setSampleSize(sample.size());
        vo.setSampled(vo.getTotal() > sample.size());

        Map<String, Long> byStatus = new LinkedHashMap<>();
        UebaConstants.ALERT_STATUSES.forEach(status -> byStatus.put(status, 0L));
        Map<String, Long> bySeverity = new LinkedHashMap<>();
        UebaConstants.SEVERITY_ORDER.forEach(severity -> bySeverity.put(severity, 0L));
        Map<String, Long> byDetectionType = new LinkedHashMap<>();
        Map<String, AlertStatsVO.SubjectCount> subjects = new LinkedHashMap<>();
        Map<String, AlertStatsVO.RuleCount> rules = new LinkedHashMap<>();
        long resolvedMinutes = 0L;
        int resolvedCount = 0;
        int archived = 0;
        int falsePositive = 0;

        for (AlertEntity alert : sample) {
            String status = alert.getStatus() == null ? UebaConstants.ALERT_OPEN : alert.getStatus();
            byStatus.merge(status, 1L, Long::sum);
            String severity = alert.getSeverity() == null ? UebaConstants.SEVERITY_MEDIUM : alert.getSeverity();
            bySeverity.merge(severity, 1L, Long::sum);
            if (UebaConstants.SEVERITY_CRITICAL.equals(severity)) {
                vo.setCriticalCount(vo.getCriticalCount() + 1);
            } else if (UebaConstants.SEVERITY_HIGH.equals(severity)) {
                vo.setHighCount(vo.getHighCount() + 1);
            }
            if (UebaConstants.NOTIFY_FAILED.equals(alert.getNotifyStatus())) {
                vo.setNotifyFailedCount(vo.getNotifyFailedCount() + 1);
            }
            String detectionType = alert.getDetectionType() == null ? "UNKNOWN" : alert.getDetectionType();
            byDetectionType.merge(detectionType, 1L, Long::sum);

            if (alert.getSubjectId() != null) {
                String subjectKey = alert.getSubjectType() + ":" + alert.getSubjectId();
                AlertStatsVO.SubjectCount count = subjects.computeIfAbsent(subjectKey, key -> {
                    AlertStatsVO.SubjectCount item = new AlertStatsVO.SubjectCount();
                    item.setSubjectType(alert.getSubjectType());
                    item.setSubjectId(alert.getSubjectId());
                    item.setSubjectName(alert.getSubjectName());
                    return item;
                });
                count.setCount(count.getCount() + 1);
            }
            if (alert.getRuleCode() != null) {
                AlertStatsVO.RuleCount count = rules.computeIfAbsent(alert.getRuleCode(), key -> {
                    AlertStatsVO.RuleCount item = new AlertStatsVO.RuleCount();
                    item.setRuleCode(alert.getRuleCode());
                    item.setDetectionTypeLabel(DetectionTypeVO.labelOf(alert.getDetectionType()));
                    return item;
                });
                count.setCount(count.getCount() + 1);
            }
            if (UebaConstants.ALERT_TERMINAL_STATUSES.contains(status)) {
                archived++;
                if (UebaConstants.ALERT_FALSE_POSITIVE.equals(status)) {
                    falsePositive++;
                }
                // MTTR 从「确认」而非「产生」算起：产生到有人看见的时长取决于值班安排，
                // 计入处置时长会让指标随排班波动
                if (alert.getAcknowledgedAt() != null && alert.getResolvedAt() != null) {
                    resolvedMinutes += Math.max(0L,
                            Duration.between(alert.getAcknowledgedAt(), alert.getResolvedAt()).toMinutes());
                    resolvedCount++;
                }
            }
        }
        vo.setByStatus(byStatus);
        vo.setBySeverity(bySeverity);
        vo.setByDetectionType(sortDesc(byDetectionType));
        vo.setTopSubjects(top(subjects.values(), Comparator.comparingLong(AlertStatsVO.SubjectCount::getCount)));
        vo.setTopRules(top(rules.values(), Comparator.comparingLong(AlertStatsVO.RuleCount::getCount)));
        vo.setMeanMinutesToResolve(resolvedCount == 0 ? null
                : (double) Math.round((double) resolvedMinutes / resolvedCount * 100d) / 100d);
        vo.setFalsePositiveRate(archived == 0 ? null
                : (double) Math.round((double) falsePositive / archived * 10000d) / 10000d);
        return vo;
    }

    // ============================== 处置 ==============================

    /** 确认告警：表示「有人看见了并接管」，同时把处置人记为当前操作者。 */
    @Transactional(rollbackFor = Exception.class)
    public AlertVO acknowledge(long tenantId, Long id, String note, Long operatorId, String operatorName) {
        AlertEntity alert = require(tenantId, id);
        AlertActionRequest request = new AlertActionRequest();
        request.setStatus(UebaConstants.ALERT_ACKNOWLEDGED);
        request.setResolutionNote(note);
        request.setAssigneeId(operatorId);
        return act(tenantId, alert, request, operatorId, operatorName, "alert.acknowledged");
    }

    /** 推进告警状态（转调查 / 关单 / 判定误报）。 */
    @Transactional(rollbackFor = Exception.class)
    public AlertVO resolve(long tenantId, Long id, AlertActionRequest request, Long operatorId,
                           String operatorName) {
        AlertEntity alert = require(tenantId, id);
        String target = request.getStatus() == null ? null : request.getStatus().trim().toUpperCase();
        String eventType = UebaConstants.ALERT_FALSE_POSITIVE.equals(target)
                ? "alert.false_positive"
                : (UebaConstants.ALERT_TERMINAL_STATUSES.contains(target)
                        ? "alert.resolved" : "alert.updated");
        return act(tenantId, alert, request, operatorId, operatorName, eventType);
    }

    /** 只更新处置备注与指派人，不推进状态。 */
    @Transactional(rollbackFor = Exception.class)
    public AlertVO annotate(long tenantId, Long id, AlertActionRequest request, Long operatorId,
                            String operatorName) {
        AlertEntity alert = require(tenantId, id);
        return act(tenantId, alert, request, operatorId, operatorName, "alert.annotated");
    }

    /** 重新分发通知。首次通知失败后运维改好了模板/收件人，需要能补发而不必重跑检测。 */
    @Transactional(rollbackFor = Exception.class)
    public AlertVO renotify(long tenantId, Long id) {
        AlertEntity alert = require(tenantId, id);
        AlertRuleEntity rule = null;
        if (alert.getRuleId() != null) {
            rule = ruleOf(tenantId, alert.getRuleId());
        }
        AlertDispatcher.DispatchOutcome outcome = alertDispatcher.dispatch(alert, rule);
        AlertEntity update = new AlertEntity();
        update.setId(alert.getId());
        update.setNotifiedChannels(truncate(String.join(",", outcome.succeededChannels()),
                UebaConstants.LEN_CHANNELS));
        update.setNotifyStatus(outcome.status());
        update.setUpdatedAt(LocalDateTime.now());
        alertMapper.updateById(update);
        alert.setNotifiedChannels(update.getNotifiedChannels());
        alert.setNotifyStatus(update.getNotifyStatus());
        audit(tenantId, "alert.renotified", alert, AuditResult.SUCCESS, Map.of(
                "channels", outcome.succeededChannels(),
                "failures", outcome.failureReasons()));
        return AlertVO.from(alert);
    }

    @Transactional(rollbackFor = Exception.class)
    public void delete(long tenantId, Long id) {
        AlertEntity alert = require(tenantId, id);
        if (!UebaConstants.ALERT_TERMINAL_STATUSES.contains(
                alert.getStatus() == null ? "" : alert.getStatus().toUpperCase())) {
            throw new BizException(ErrorCode.OPERATION_NOT_ALLOWED,
                    "未归档的告警不允许删除，请先关单；否则一次误删就会丢掉一个正在处置的安全事件");
        }
        alertMapper.deleteById(id);
        audit(tenantId, "alert.deleted", alert, AuditResult.SUCCESS, Map.of("alertNo", alert.getAlertNo()));
    }

    // ============================== 内部实现 ==============================

    private AlertVO act(long tenantId, AlertEntity alert, AlertActionRequest request, Long operatorId,
                        String operatorName, String eventType) {
        String target = request.getStatus() == null ? null : request.getStatus().trim().toUpperCase();
        String current = alert.getStatus() == null ? UebaConstants.ALERT_OPEN : alert.getStatus();
        boolean statusChange = target != null && !target.equals(current);
        if (statusChange && !UebaConstants.canTransit(current, target)) {
            throw new BizException(ErrorCode.OPERATION_NOT_ALLOWED,
                    "告警状态不允许从 " + current + " 变更为 " + target
                            + "；已归档的告警不能重新打开，否则 MTTR 等处置指标会失真");
        }
        boolean archiving = target != null && UebaConstants.ALERT_TERMINAL_STATUSES.contains(target);
        String note = request.getResolutionNote() == null ? null : request.getResolutionNote().trim();
        if (archiving && (note == null || note.isBlank())) {
            throw new BizException(ErrorCode.BAD_REQUEST,
                    "关单必须填写处置结论；缺少结论的关单会使安全事件失去可追溯记录");
        }
        LocalDateTime now = LocalDateTime.now();
        AlertEntity update = new AlertEntity();
        update.setId(alert.getId());
        if (statusChange) {
            update.setStatus(target);
        }
        if (note != null && !note.isBlank()) {
            update.setResolutionNote(truncate(note, UebaConstants.LEN_RESOLUTION_NOTE));
        }
        Long assignee = request.getAssigneeId() != null ? request.getAssigneeId() : operatorId;
        if (assignee != null && !assignee.equals(alert.getAssigneeId())) {
            update.setAssigneeId(assignee);
        }
        if (UebaConstants.ALERT_ACKNOWLEDGED.equals(target) && alert.getAcknowledgedAt() == null) {
            update.setAcknowledgedAt(now);
        }
        // 从 OPEN 直接跳到 INVESTIGATING 时也要记确认时间：否则 MTTR 算不出起点
        if (UebaConstants.ALERT_INVESTIGATING.equals(target) && alert.getAcknowledgedAt() == null) {
            update.setAcknowledgedAt(now);
        }
        if (archiving) {
            update.setResolvedAt(now);
        }
        update.setUpdatedAt(now);
        alertMapper.updateById(update);

        AlertEntity refreshed = alertMapper.selectById(alert.getId());
        Map<String, Object> detail = new LinkedHashMap<>();
        detail.put("alertNo", alert.getAlertNo());
        detail.put("from", current);
        if (statusChange) {
            detail.put("to", target);
        }
        if (note != null && !note.isBlank()) {
            detail.put("note", note);
        }
        detail.put("operator", operatorName);
        audit(tenantId, eventType, refreshed == null ? alert : refreshed, AuditResult.SUCCESS, detail);

        if (archiving) {
            eventPublisher.publish(IdentityEvent.of(IdentityEvents.ALERT_RESOLVED, tenantId)
                    .with("alertId", alert.getId())
                    .with("alertNo", alert.getAlertNo())
                    .with("detectionType", alert.getDetectionType())
                    .with("severity", alert.getSeverity())
                    .with("status", target)
                    .with("resolutionNote", note)
                    .with("operator", operatorName));
        }
        return AlertVO.from(refreshed == null ? alert : refreshed);
    }

    /**
     * 该检测结果在当前时刻是否会被冷却期抑制。
     *
     * <p>供试运行使用：预览若不走这一道，试运行与实际运行产生的告警数会不一致，
     * 无法据此判断阈值是否合适。</p>
     */
    public boolean isSuppressed(AnomalyFinding finding) {
        return suppressed(finding, finding == null ? null : finding.getRule());
    }

    /** 冷却期抑制：同一去重键在规则的 cooldown_minutes 内只产生一条告警。 */
    private boolean suppressed(AnomalyFinding finding, AlertRuleEntity rule) {
        int cooldown = rule == null || rule.getCooldownMinutes() == null ? 0 : rule.getCooldownMinutes();
        if (cooldown <= 0) {
            return false;
        }
        Long tenantId = finding.getTenantId();
        if (tenantId == null) {
            return false;
        }
        Long exists = alertMapper.selectCount(new LambdaQueryWrapper<AlertEntity>()
                .eq(AlertEntity::getTenantId, tenantId)
                .eq(rule != null && rule.getCode() != null, AlertEntity::getRuleCode,
                        rule == null ? null : rule.getCode())
                .eq(AlertEntity::getDetectionType, finding.getDetectionType())
                .eq(AlertEntity::getSubjectType, finding.getSubjectType() == null
                        ? UebaConstants.SUBJECT_USER : finding.getSubjectType())
                .eq(finding.getSubjectId() != null, AlertEntity::getSubjectId, finding.getSubjectId())
                .isNull(finding.getSubjectId() == null, AlertEntity::getSubjectId)
                .ge(AlertEntity::getCreatedAt, LocalDateTime.now().minusMinutes(cooldown)));
        return exists != null && exists > 0;
    }

    /**
     * 调用风险引擎取当次综合风险分，并把因子明细并入证据。
     *
     * <p>风险引擎不可用或抛异常时降级为只按严重度给分，不让告警因风险联动失败而丢失：
     * 联动是增益而非前置条件。</p>
     */
    private RiskEnginePort.RiskAssessment assessRisk(AlertEntity alert, AnomalyFinding finding,
                                                     Map<String, Object> evidence) {
        try {
            String deviceFp = finding.getEvidence() == null ? null
                    : asText(finding.getEvidence().get("deviceFingerprint"));
            RiskEnginePort.RiskAssessment assessment = riskEnginePort.assess(
                    RiskEnginePort.RiskContext.builder()
                            .tenantId(alert.getTenantId())
                            .userId(UebaConstants.SUBJECT_USER.equals(alert.getSubjectType())
                                    ? alert.getSubjectId() : null)
                            .username(UebaConstants.SUBJECT_USER.equals(alert.getSubjectType())
                                    ? alert.getSubjectName() : null)
                            .ip(finding.getIp())
                            .deviceFingerprint(deviceFp)
                            // authType 标明这次评估来自 UEBA 而非登录流程，便于事后区分快照来源
                            .authType("UEBA")
                            .build());
            if (assessment == null) {
                return null;
            }
            evidence.put("riskLevel", assessment.getLevel());
            evidence.put("riskExplain", assessment.getExplainText());
            List<Map<String, Object>> factors = new ArrayList<>();
            if (assessment.getFactors() != null) {
                assessment.getFactors().forEach(factor -> {
                    Map<String, Object> item = new LinkedHashMap<>();
                    item.put("code", factor.getCode());
                    item.put("label", factor.getLabel());
                    item.put("weight", factor.getWeight());
                    item.put("detail", factor.getDetail());
                    factors.add(item);
                });
            }
            evidence.put("riskFactors", factors);
            return assessment;
        } catch (Exception e) {
            log.warn("告警 {} 的风险联动失败，降级为按严重度计分：{}", alert.getAlertNo(), e.getMessage());
            evidence.put("riskLinkageError", e.getMessage() == null ? e.getClass().getSimpleName() : e.getMessage());
            return null;
        }
    }

    /**
     * 生成异常解释。
     *
     * <p>结构固定为「发生了什么 → 依据是什么 → 与基线/阈值差多少 → 综合风险多少」。
     * 检测器给出的 {@code explainText} 已含前三段，这里补上风险引擎的结论，
     * 使行为异常与风险判定在同一处呈现。</p>
     */
    private String buildExplain(AnomalyFinding finding, RiskEnginePort.RiskAssessment risk, AlertEntity alert) {
        StringBuilder sb = new StringBuilder(512);
        sb.append(finding.getExplainText() == null || finding.getExplainText().isBlank()
                ? finding.getTitle() : finding.getExplainText());
        sb.append("；综合风险 ").append(alert.getRiskScore() == null ? 0 : alert.getRiskScore())
                .append("，告警严重度 ").append(alert.getSeverity());
        if (risk != null && risk.getExplainText() != null && !risk.getExplainText().isBlank()) {
            sb.append("。风险引擎判定：").append(risk.getExplainText());
        }
        return sb.toString();
    }

    /**
     * 补充解释。
     *
     * <p>规则关闭 {@code ai_explain_enabled} 时返回 null。开启时给出的是<b>处置建议</b>而非复述：
     * 「发生了什么」已由 {@code explain_text} 说明，此处补「下一步该做什么」。
     * 刻意不调用任何外部大模型：未接 LLM 网关时生成的解释无法追溯。</p>
     */
    private String aiExplanation(AlertRuleEntity rule, AnomalyFinding finding,
                                 RiskEnginePort.RiskAssessment risk, AlertEntity alert) {
        if (rule != null && rule.getAiExplainEnabled() != null && rule.getAiExplainEnabled() == 0) {
            return null;
        }
        StringBuilder sb = new StringBuilder(256);
        sb.append("判定依据：").append(detectionNarrative(finding.getDetectionType())).append('\n');
        sb.append("建议处置：").append(recommendation(finding.getDetectionType(), alert, risk));
        if (alert.getAutoActionTaken() != null && !alert.getAutoActionTaken().isBlank()) {
            sb.append("\n系统已自动执行：").append(alert.getAutoActionTaken());
        }
        return sb.toString();
    }

    private String detectionNarrative(String detectionType) {
        if (detectionType == null) {
            return "未知检测类型";
        }
        return switch (detectionType) {
            case UebaConstants.DT_IMPOSSIBLE_TRAVEL -> "相邻两次成功登录的地理距离与时间间隔之比超过民航巡航速度，"
                    + "同一凭证不可能由同一个人在两地先后使用";
            case UebaConstants.DT_NEW_GEO -> "本次登录的国家/地区在该账号的历史登录基线中从未出现过";
            case UebaConstants.DT_NEW_DEVICE -> "本次登录的设备指纹在该账号的历史登录基线中从未出现过";
            case UebaConstants.DT_BRUTE_FORCE -> "窗口内登录失败次数超过阈值，符合口令猜测的特征";
            case UebaConstants.DT_ANOMALY_HOUR -> "本次登录时刻落在该账号历史登录时段基线之外";
            case UebaConstants.DT_FREQ_DEVIATION -> "当日访问次数偏离历史基线均值超过配置的标准差倍数";
            case UebaConstants.DT_PRIVILEGE_ESCALATION -> "窗口内出现敏感角色授予或授权变更条数超过阈值";
            case UebaConstants.DT_DORMANT_ACCOUNT -> "长期静默的账号突然成功登录，凭证可能已被离线破解后启用";
            case UebaConstants.DT_AGENT_ANOMALY -> "Agent 的工具调用量偏离其历史使用基线";
            case UebaConstants.DT_BULK_EXPORT -> "窗口内导出类操作条数或单次导出行数超过阈值，符合数据外带特征";
            case UebaConstants.DT_SESSION_HIJACK -> "已建立的会话在续期时来源 IP 跨网段且设备指纹同时变化，"
                    + "符合会话令牌被复制到另一台设备上继续使用的特征";
            default -> detectionType;
        };
    }

    private String recommendation(String detectionType, AlertEntity alert, RiskEnginePort.RiskAssessment risk) {
        boolean highRisk = risk != null && risk.isAtLeast(70);
        if (detectionType == null) {
            return "人工研判后关单";
        }
        String base = switch (detectionType) {
            case UebaConstants.DT_IMPOSSIBLE_TRAVEL, UebaConstants.DT_DORMANT_ACCOUNT ->
                    "立即与本人核实是否为本人操作；无法确认时重置口令并撤销全部会话与长效凭据";
            case UebaConstants.DT_SESSION_HIJACK ->
                    "涉事会话已被强制终止，但令牌外泄通常意味着设备已失陷：与本人核实后重置口令，"
                            + "撤销该账号的其余全部会话与长效凭据（个人访问令牌、委托授权、通行密钥），"
                            + "并核查该会话在建立到终止之间访问过哪些应用";
            case UebaConstants.DT_BRUTE_FORCE ->
                    "确认账号是否已被锁定；核查来源 IP 是否需要在 IP 信誉中延长封禁；提示用户开启 MFA";
            case UebaConstants.DT_NEW_GEO, UebaConstants.DT_NEW_DEVICE, UebaConstants.DT_ANOMALY_HOUR ->
                    "与本人核实出差/换机/加班情况；确认为正常行为后关单，该次观测会在下一轮基线重建中被吸收";
            case UebaConstants.DT_FREQ_DEVIATION ->
                    "核查是否为脚本或凭据被共享；必要时收敛该账号的访问范围";
            case UebaConstants.DT_PRIVILEGE_ESCALATION ->
                    "核对授权工单与审批链；无工单支撑的授予应立即回收并追溯授予人";
            case UebaConstants.DT_BULK_EXPORT ->
                    "核查导出内容与去向，确认是否在授权范围内；涉及个人信息导出需同步合规负责人";
            case UebaConstants.DT_AGENT_ANOMALY ->
                    "暂停该 Agent 的凭据并核查其工具调用日志，确认是否被注入或越权";
            default -> "人工研判后关单";
        };
        return highRisk ? base + "；本次综合风险已达 " + (risk == null ? 0 : risk.getScore())
                + " 分，建议按高危事件流程处置" : base;
    }

    /**
     * 回查告警关联的规则。
     *
     * <p>必须带「本租户 + 平台租户」的范围过滤：规则表既有租户自定义规则，也有 {@code tenant_id = 0}
     * 的平台内置规则，而全局租户拦截器未开启，直接 {@code selectById} 会读到其他租户的规则。
     * 用 {@code selectOne} 而非 {@code selectList}：{@code uk_alert_rule(tenant_id, code, deleted)}
     * 保证同一范围内编码唯一，ID 又是主键，两个条件叠加后至多一条。</p>
     */
    private AlertRuleEntity ruleOf(long tenantId, Long ruleId) {
        if (ruleId == null) {
            return null;
        }
        return alertRuleMapper.selectOne(new LambdaQueryWrapper<AlertRuleEntity>()
                .eq(AlertRuleEntity::getId, ruleId)
                .in(AlertRuleEntity::getTenantId,
                        List.of(TenantContext.PLATFORM_TENANT_ID, tenantId)));
    }

    private int severityFloor(String severity) {
        if (severity == null) {
            return 0;
        }
        return switch (severity.toUpperCase()) {
            case UebaConstants.SEVERITY_CRITICAL -> 90;
            case UebaConstants.SEVERITY_HIGH -> 70;
            case UebaConstants.SEVERITY_MEDIUM -> 40;
            default -> 20;
        };
    }

    private LambdaQueryWrapper<AlertEntity> wrapper(long tenantId, AlertQuery query) {
        String keyword = query.getKeyword();
        LocalDateTime from = UebaTime.parse(query.getFrom());
        LocalDateTime to = UebaTime.parseEnd(query.getTo());
        UebaTime.assertOrdered(from, to);
        List<String> openStatuses = List.of(UebaConstants.ALERT_OPEN, UebaConstants.ALERT_ACKNOWLEDGED,
                UebaConstants.ALERT_INVESTIGATING);
        String status = query.getStatus() == null || query.getStatus().isBlank()
                ? null : query.getStatus().trim().toUpperCase();
        List<String> severities = minSeverities(query.getMinSeverity());
        return new LambdaQueryWrapper<AlertEntity>()
                .eq(AlertEntity::getTenantId, tenantId)
                .eq(status != null, AlertEntity::getStatus, status)
                .in(status == null && Boolean.TRUE.equals(query.getOpenOnly()),
                        AlertEntity::getStatus, openStatuses)
                .eq(trimmed(query.getSeverity()) != null, AlertEntity::getSeverity, trimmed(query.getSeverity()))
                .in(severities != null, AlertEntity::getSeverity, severities)
                .eq(trimmed(query.getDetectionType()) != null, AlertEntity::getDetectionType,
                        upper(query.getDetectionType()))
                .eq(trimmed(query.getRuleCode()) != null, AlertEntity::getRuleCode, trimmed(query.getRuleCode()))
                .eq(trimmed(query.getSubjectType()) != null, AlertEntity::getSubjectType,
                        upper(query.getSubjectType()))
                .eq(query.getSubjectId() != null, AlertEntity::getSubjectId, query.getSubjectId())
                .eq(query.getAssigneeId() != null, AlertEntity::getAssigneeId, query.getAssigneeId())
                .isNull(Boolean.TRUE.equals(query.getUnassigned()), AlertEntity::getAssigneeId)
                .eq(trimmed(query.getNotifyStatus()) != null, AlertEntity::getNotifyStatus,
                        upper(query.getNotifyStatus()))
                .ge(from != null, AlertEntity::getCreatedAt, from)
                .le(to != null, AlertEntity::getCreatedAt, to)
                .and(keyword != null, w -> w
                        .like(AlertEntity::getAlertNo, keyword).or()
                        .like(AlertEntity::getTitle, keyword).or()
                        .like(AlertEntity::getSubjectName, keyword).or()
                        .like(AlertEntity::getExplainText, keyword))
                .orderByDesc(AlertEntity::getId);
    }

    private List<String> minSeverities(String minSeverity) {
        String value = upper(minSeverity);
        if (value == null) {
            return null;
        }
        int rank = UebaConstants.severityRank(value);
        if (rank < 0) {
            throw new BizException(ErrorCode.BAD_REQUEST, "严重度非法：" + minSeverity);
        }
        return UebaConstants.SEVERITY_ORDER.subList(rank, UebaConstants.SEVERITY_ORDER.size());
    }

    private AlertEntity require(long tenantId, Long id) {
        if (id == null) {
            throw new BizException(ErrorCode.BAD_REQUEST, "告警 ID 不能为空");
        }
        AlertEntity alert = alertMapper.selectOne(new LambdaQueryWrapper<AlertEntity>()
                .eq(AlertEntity::getId, id)
                .eq(AlertEntity::getTenantId, tenantId));
        if (alert == null) {
            throw new BizException(ErrorCode.NOT_FOUND, "告警不存在或不属于当前租户：" + id);
        }
        return alert;
    }

    private String nextAlertNo(LocalDateTime now) {
        return UebaConstants.ALERT_NO_PREFIX + "-" + now.format(ALERT_NO_DAY) + "-"
                + CodecUtils.randomAlphanumeric(8).toUpperCase();
    }

    private void auditRaised(AlertEntity alert, AnomalyFinding finding,
                             AlertDispatcher.DispatchOutcome outcome, String actionTaken) {
        Map<String, Object> detail = new LinkedHashMap<>();
        detail.put("alertNo", alert.getAlertNo());
        detail.put("detectionType", alert.getDetectionType());
        detail.put("severity", alert.getSeverity());
        detail.put("riskScore", alert.getRiskScore());
        detail.put("ruleCode", alert.getRuleCode());
        detail.put("channels", outcome.succeededChannels());
        detail.put("notifyStatus", outcome.status());
        detail.put("autoActionTaken", actionTaken);
        detail.put("explainText", alert.getExplainText());
        detail.put("evidence", JsonUtils.toMap(alert.getEvidence()));
        // 严重度决定审计级别：CRITICAL/HIGH 记 ERROR，便于在审计检索里按级别筛选
        AuditSeverity severity = UebaConstants.severityAtLeast(alert.getSeverity(), UebaConstants.SEVERITY_HIGH)
                ? AuditSeverity.ERROR
                : (UebaConstants.severityAtLeast(alert.getSeverity(), UebaConstants.SEVERITY_MEDIUM)
                        ? AuditSeverity.WARN : AuditSeverity.INFO);
        AuditEvent event = AuditEvent.builder()
                .tenantId(alert.getTenantId())
                .category(AuditCategory.SYSTEM)
                .eventType("alert.raised")
                .action("raised")
                .result(AuditResult.SUCCESS)
                .severity(severity)
                .actorType("SYSTEM")
                .actorName("UEBA 检测引擎")
                .targetType(UebaConstants.TARGET_TYPE_ALERT)
                .targetId(String.valueOf(alert.getId()))
                .targetName(alert.getTitle())
                .resource(UebaConstants.RESOURCE_ALERTS)
                .occurredAt(LocalDateTime.now())
                .build();
        detail.forEach(event::addDetail);
        if (finding.getRelatedAuditIds() != null && !finding.getRelatedAuditIds().isEmpty()) {
            event.addDetail("relatedAuditIds", finding.getRelatedAuditIds());
        }
        auditService.record(event);
    }

    private void audit(long tenantId, String eventType, AlertEntity alert, AuditResult result,
                       Map<String, Object> detail) {
        AuditEvent event = AuditEvent.builder()
                .tenantId(tenantId)
                .category(AuditCategory.SYSTEM)
                .eventType(eventType)
                .action(eventType.substring(eventType.indexOf('.') + 1))
                .result(result)
                .severity(result == AuditResult.SUCCESS ? AuditSeverity.INFO : AuditSeverity.WARN)
                .targetType(UebaConstants.TARGET_TYPE_ALERT)
                .targetId(alert.getId() == null ? null : String.valueOf(alert.getId()))
                .targetName(alert.getTitle())
                .resource(UebaConstants.RESOURCE_ALERTS)
                .occurredAt(LocalDateTime.now())
                .build();
        event.addDetail("alertNo", alert.getAlertNo());
        if (detail != null) {
            detail.forEach(event::addDetail);
        }
        auditService.record(event);
    }

    private Map<String, Long> sortDesc(Map<String, Long> source) {
        Map<String, Long> sorted = new LinkedHashMap<>();
        source.entrySet().stream()
                .sorted(Map.Entry.<String, Long>comparingByValue().reversed())
                .forEach(entry -> sorted.put(entry.getKey(), entry.getValue()));
        return sorted;
    }

    private <T> List<T> top(Iterable<T> values, Comparator<T> byCount) {
        List<T> list = new ArrayList<>();
        values.forEach(list::add);
        list.sort(byCount.reversed());
        return list.size() > 10 ? new ArrayList<>(list.subList(0, 10)) : list;
    }

    private String joinIds(List<Long> ids) {
        if (ids == null || ids.isEmpty()) {
            return null;
        }
        Set<Long> distinct = new LinkedHashSet<>(ids);
        return String.join(",", distinct.stream().map(String::valueOf).toList());
    }

    private String asText(Object value) {
        return value == null ? null : String.valueOf(value);
    }

    private String truncate(String value, int max) {
        if (value == null || value.length() <= max) {
            return value;
        }
        return value.substring(0, max);
    }

    private String upper(String value) {
        return value == null || value.isBlank() ? null : value.trim().toUpperCase();
    }

    private String trimmed(String value) {
        return value == null || value.isBlank() ? null : value.trim();
    }
}
