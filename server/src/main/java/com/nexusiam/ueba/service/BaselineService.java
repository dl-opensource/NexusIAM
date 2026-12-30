package com.nexusiam.ueba.service;

import com.baomidou.mybatisplus.core.conditions.query.LambdaQueryWrapper;
import com.baomidou.mybatisplus.extension.plugins.pagination.Page;
import com.nexusiam.audit.AuditCategory;
import com.nexusiam.audit.AuditEvent;
import com.nexusiam.audit.AuditRecord;
import com.nexusiam.audit.AuditResult;
import com.nexusiam.audit.AuditService;
import com.nexusiam.audit.AuditSeverity;
import com.nexusiam.common.api.BizException;
import com.nexusiam.common.api.ErrorCode;
import com.nexusiam.common.api.PageResult;
import com.nexusiam.common.event.IdentityEvent;
import com.nexusiam.common.event.IdentityEventPublisher;
import com.nexusiam.common.event.IdentityEvents;
import com.nexusiam.common.security.SecurityUtils;
import com.nexusiam.common.tenant.TenantContext;
import com.nexusiam.ueba.dto.BaselineQuery;
import com.nexusiam.ueba.entity.UebaBaselineEntity;
import com.nexusiam.ueba.mapper.UebaBaselineMapper;
import com.nexusiam.ueba.support.ActiveTenants;
import com.nexusiam.ueba.support.AgentToolCallReader;
import com.nexusiam.ueba.support.AuditHistoryReader;
import com.nexusiam.ueba.support.Statistics;
import com.nexusiam.ueba.support.UebaConstants;
import com.nexusiam.ueba.support.UebaProperties;
import com.nexusiam.ueba.support.UebaTime;
import com.nexusiam.ueba.vo.BaselineRebuildVO;
import com.nexusiam.ueba.vo.BaselineVO;
import com.nexusiam.ueba.vo.SubjectBehaviorVO;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import java.time.LocalDate;
import java.time.LocalDateTime;
import java.time.temporal.ChronoUnit;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/**
 * 行为基线学习。
 *
 * <p>基线从审计日志（{@code nxi_audit_log}）派生，不依赖任何额外埋点：审计日志本身就是
 * append-only 且带哈希链的，用它作为行为数据源使基线的计算过程可追溯、
 * 可复算：出现争议时用同一段审计记录重新计算即可得到同样的结论。
 * 唯一例外是<b>工具使用</b>维度：放行的 Agent 调用按写入纪律只进明细表
 * {@code nxi_agent_call_log}（审计链是合规证据，不能被机器身份的高频调用淹没），
 * 因此该维度从明细表读，理由见 {@link AgentToolCallReader}。</p>
 *
 * <p><b>各列的统计口径</b>（口径不一致会使 σ 判据直接失效）：</p>
 * <ul>
 *   <li>{@code LOGIN_FREQ} 维度只有一个桶，样本是窗口内<b>每一天</b>的登录次数，
 *       包含零登录的 0 值天。频率检测判定「今天相对平时的活跃程度」，
 *       剔除 0 值天会系统性低估波动，使低频登录的账号永远检测不出突增。</li>
 *   <li>其余维度（时段/地点/设备/资源/工具）的样本是该桶<b>有观测的那些天</b>的每日次数。
 *       「在该主体确实于 07 时登录的那些天里通常登录几次」才是有意义的分布，
 *       计入大量 0 值天会使标准差被摊平到无法判定。</li>
 *   <li>{@code frequency_per_day} 一律是 {@code sample_count / 窗口天数}，即含 0 值天的整体日均，
 *       与上面的分布口径互补而不重复。</li>
 * </ul>
 */
@Slf4j
@Service
@RequiredArgsConstructor
public class BaselineService {

    private final UebaBaselineMapper baselineMapper;
    private final AuditService auditService;
    private final AuditHistoryReader historyReader;
    private final AgentToolCallReader toolCallReader;
    private final ActiveTenants activeTenants;
    private final IdentityEventPublisher eventPublisher;
    private final UebaProperties properties;

    // ============================== 重建 ==============================

    /**
     * 重建全部租户的基线，供定时任务调用。
     *
     * <p>单个租户失败只记日志、不中断整轮：多租户 SaaS 里一个租户的脏数据
     * 不该让其他所有租户当晚都没有基线。</p>
     *
     * <p>逐租户 {@code runAs}：调度线程上没有请求上下文，而重建过程里的审计与事件
     * 会回落到生效租户。不显式切过去，这些记录就没有租户归属。</p>
     */
    public List<BaselineRebuildVO> rebuildAll() {
        List<BaselineRebuildVO> results = new ArrayList<>();
        if (!properties.isEnabled()) {
            log.info("UEBA 已关闭（nexusiam.ueba.enabled=false），跳过基线重建");
            return results;
        }
        for (Long tenantId : activeTenants.ids()) {
            try {
                results.add(TenantContext.runAs(tenantId, true, true, () -> rebuild(tenantId, null, null)));
            } catch (Exception e) {
                log.error("租户 {} 的 UEBA 基线重建失败：{}", tenantId, e.getMessage(), e);
            }
        }
        log.info("UEBA 基线重建完成，覆盖 {} 个租户", results.size());
        return results;
    }

    /** 重建单个租户的全部基线。 */
    @Transactional(rollbackFor = Exception.class)
    public BaselineRebuildVO rebuildTenant(long tenantId) {
        return rebuild(tenantId, null, null);
    }

    /**
     * 只重建某个主体的基线，用于新账号入网后的即时学习或管理员手动触发。
     *
     * <p>清理过期桶时会带上主体条件：否则「只为一个人重算」会把该租户其他所有人的基线
     * 一并当成过期数据删掉——那是本模块能犯的最严重错误。</p>
     */
    @Transactional(rollbackFor = Exception.class)
    public BaselineRebuildVO rebuildSubject(long tenantId, String subjectType, Long subjectId) {
        if (subjectId == null) {
            throw new BizException(ErrorCode.BAD_REQUEST, "主体 ID 不能为空");
        }
        return rebuild(tenantId, normalizeSubjectType(subjectType), subjectId);
    }

    /**
     * 基线重建的统一实现。
     *
     * @param subjectType 非 null 时只重建该主体
     * @param subjectId   非 null 时只重建该主体
     */
    private BaselineRebuildVO rebuild(long tenantId, String subjectType, Long subjectId) {
        long startedAt = System.currentTimeMillis();
        // 截断到秒：nxi_ueba_baseline.computed_at 是 DATETIME(0)（整秒），而本次运行既拿它当
        // 写入值、又拿它当清理旧桶的边界（lt(computed_at, runAt)）。两者只要不是同一个值，
        // 刚写进去的行就会被同一次重建的清理语句删掉——H2 截断、MySQL 进位，两种落库行为
        // 都留不下一行（MySQL 上只是进位与否的概率问题，不是每次都中招）。
        // 截断到列的精度后，写入值与边界值恒等，「本次写的」永远不等于「旧的」，基线才留得住。
        LocalDateTime runAt = LocalDateTime.now().truncatedTo(ChronoUnit.SECONDS);
        int windowDays = Math.max(1, properties.getBaselineWindowDays());
        LocalDateTime from = UebaTime.daysAgo(windowDays);
        boolean singleSubject = subjectId != null;

        BaselineRebuildVO result = new BaselineRebuildVO();
        result.setTenantId(tenantId);
        result.setFrom(from);
        result.setTo(runAt);
        result.setWindowDays(windowDays);
        result.setEnabled(properties.isEnabled());
        if (!properties.isEnabled()) {
            result.setCompletedAt(runAt);
            result.setElapsedMs(System.currentTimeMillis() - startedAt);
            return result;
        }

        // 资源访问只按 event_type 过滤，不叠加 category：
        // 这两个事件的写入方在别的模块，category 归类可能随实现变化，
        // 而 event_type 是全局唯一的语义标识，按它过滤既准确又不会漏。
        Map<String, String> geoCache = historyReader.newGeoCache();
        AuditHistoryReader.ScanResult logins = historyReader.scan(tenantId,
                List.of(AuditCategory.AUTHENTICATION), List.of(IdentityEvents.LOGIN_SUCCESS),
                List.of(AuditResult.SUCCESS), from, runAt, properties.getMaxScanRecordsPerTenant());
        AuditHistoryReader.ScanResult accesses = historyReader.scan(tenantId, null,
                List.of(IdentityEvents.SSO_INITIATED, IdentityEvents.TOKEN_ISSUED),
                null, from, runAt, properties.getMaxScanRecordsPerTenant());
        // 工具调用从明细表读，不从审计表读：放行的调用按写入纪律只进 nxi_agent_call_log，
        // 审计链里只有被拒绝的那些。按 event_type=agent.tool_call 读审计表读不到放行记录，
        // 工具使用基线会恒为空且不报错。
        AgentToolCallReader.ScanResult toolCalls = toolCallReader.scan(tenantId, from, runAt,
                properties.getMaxScanRecordsPerTenant());

        result.setAuditRecordsScanned(logins.size() + accesses.size());
        result.setScanTruncated(logins.truncated() || accesses.truncated() || toolCalls.truncated());

        Map<String, SubjectAccumulator> subjects = new LinkedHashMap<>();
        for (AuditRecord record : logins.records()) {
            SubjectAccumulator acc = accumulatorOf(subjects, record, subjectType, subjectId);
            if (acc != null) {
                acc.observeLogin(record, historyReader.countryOf(record, tenantId, geoCache));
            }
        }
        for (AuditRecord record : accesses.records()) {
            SubjectAccumulator acc = accumulatorOf(subjects, record, subjectType, subjectId);
            if (acc != null) {
                acc.observeResource(record);
            }
        }
        for (AgentToolCallReader.ToolCall call : toolCalls.calls()) {
            SubjectAccumulator acc = agentAccumulatorOf(subjects, call, subjectType, subjectId);
            if (acc != null) {
                acc.observeTool(call.toolName(), call.calledAt());
            }
        }

        result.setSubjects(subjects.size());
        int minSamples = Math.max(1, properties.getMinSamplesForBaseline());
        List<String> insufficient = new ArrayList<>();
        int written = 0;
        for (SubjectAccumulator acc : subjects.values()) {
            for (UebaBaselineEntity row : acc.toRows(tenantId, windowDays, runAt, minSamples)) {
                baselineMapper.upsert(row);
                written++;
            }
            if (acc.loginCount() >= minSamples) {
                result.setSubjectsReady(result.getSubjectsReady() + 1);
            } else {
                insufficient.add(acc.describe(minSamples));
            }
        }
        result.setBucketsWritten(written);
        result.setSubjectsInsufficient(insufficient.size());
        result.setInsufficientSubjects(insufficient.stream().limit(50).toList());

        // 窗口内彻底消失的桶必须清掉：一个用户换了常驻国家之后，旧国家的桶若一直留着，
        // 「新地点登录」判定就再也不会对他触发。扫描被截断时不能清——
        // 那会把「没扫到」误当成「不再出现」，删掉本来完好的基线。
        int purged = 0;
        if (!result.isScanTruncated()) {
            LambdaQueryWrapper<UebaBaselineEntity> stale = new LambdaQueryWrapper<UebaBaselineEntity>()
                    .eq(UebaBaselineEntity::getTenantId, tenantId)
                    .lt(UebaBaselineEntity::getComputedAt, runAt);
            if (singleSubject) {
                stale.eq(UebaBaselineEntity::getSubjectType, subjectType)
                        .eq(UebaBaselineEntity::getSubjectId, subjectId);
            }
            purged = baselineMapper.delete(stale);
        }
        result.setBucketsPurged(purged);
        result.setCompletedAt(runAt);
        result.setElapsedMs(System.currentTimeMillis() - startedAt);

        auditRebuild(tenantId, result, singleSubject ? subjectType + ":" + subjectId : null);
        eventPublisher.publish(IdentityEvent.of(IdentityEvents.CONFIG_CHANGED, tenantId)
                .with("resource", "ueba_baseline")
                .with("action", "rebuilt")
                .with("subjectType", subjectType)
                .with("subjectId", subjectId)
                .with("subjects", result.getSubjects())
                .with("buckets", result.getBucketsWritten())
                .with("truncated", result.isScanTruncated()));
        return result;
    }

    // ============================== 查询 ==============================

    public PageResult<BaselineVO> page(long tenantId, BaselineQuery query) {
        LambdaQueryWrapper<UebaBaselineEntity> wrapper = new LambdaQueryWrapper<UebaBaselineEntity>()
                .eq(UebaBaselineEntity::getTenantId, tenantId)
                .eq(trimmed(query.getSubjectType()) != null, UebaBaselineEntity::getSubjectType,
                        normalizeSubjectType(query.getSubjectType()))
                .eq(query.getSubjectId() != null, UebaBaselineEntity::getSubjectId, query.getSubjectId())
                .eq(trimmed(query.getDimension()) != null, UebaBaselineEntity::getDimension,
                        upper(query.getDimension()))
                .eq(trimmed(query.getBucketKey()) != null, UebaBaselineEntity::getBucketKey,
                        trimmed(query.getBucketKey()))
                .ge(query.getMinConfidence() != null, UebaBaselineEntity::getConfidence,
                        query.getMinConfidence())
                .orderByAsc(UebaBaselineEntity::getSubjectId)
                .orderByAsc(UebaBaselineEntity::getDimension)
                .orderByDesc(UebaBaselineEntity::getSampleCount);
        Page<UebaBaselineEntity> page = baselineMapper.selectPage(
                new Page<>(query.getPageNum(), query.getPageSize()), wrapper);
        return PageResult.of(page.getRecords().stream()
                        .map(entity -> BaselineVO.from(entity, UebaConstants.USABLE_CONFIDENCE))
                        .toList(),
                page.getTotal(), page.getCurrent(), page.getSize());
    }

    /**
     * 单个主体的行为画像：登录时间、登录地点、使用设备、访问频率一屏看完。
     *
     * <p>基线不存在时返回 {@code totalLogins = 0} 的空画像而不是 404：
     * 新账号在第一次夜间重建之前本来就没有基线，这是正常状态而非错误。</p>
     */
    public SubjectBehaviorVO subjectProfile(long tenantId, String subjectType, Long subjectId) {
        String type = normalizeSubjectType(subjectType);
        SubjectBehaviorVO vo = new SubjectBehaviorVO();
        vo.setTenantId(tenantId);
        vo.setSubjectType(type);
        vo.setSubjectId(subjectId);
        vo.setWindowDays(properties.getBaselineWindowDays());
        vo.setTotalLogins(0);
        if (subjectId == null) {
            return vo;
        }
        List<UebaBaselineEntity> rows = baselineMapper.selectList(new LambdaQueryWrapper<UebaBaselineEntity>()
                .eq(UebaBaselineEntity::getTenantId, tenantId)
                .eq(UebaBaselineEntity::getSubjectType, type)
                .eq(UebaBaselineEntity::getSubjectId, subjectId));
        if (rows.isEmpty()) {
            return vo;
        }

        Map<String, List<UebaBaselineEntity>> byDimension = new LinkedHashMap<>();
        for (UebaBaselineEntity row : rows) {
            byDimension.computeIfAbsent(row.getDimension(), k -> new ArrayList<>()).add(row);
        }
        // 时段按小时升序（桶键 H00-H23 补零，字典序即时间序），其余按样本数降序
        vo.setUsualHours(bucketStats(byDimension.get(UebaConstants.DIM_LOGIN_HOUR), true));
        vo.setUsualGeos(bucketStats(byDimension.get(UebaConstants.DIM_LOGIN_GEO), false));
        vo.setUsualDevices(bucketStats(byDimension.get(UebaConstants.DIM_LOGIN_DEVICE), false));
        vo.setUsualResources(bucketStats(byDimension.get(UebaConstants.DIM_RESOURCE_ACCESS), false));
        vo.setUsualTools(bucketStats(byDimension.get(UebaConstants.DIM_TOOL_USAGE), false));

        vo.setTotalLogins(vo.getUsualHours().stream()
                .mapToInt(stat -> stat.getSampleCount() == null ? 0 : stat.getSampleCount())
                .sum());

        List<UebaBaselineEntity> freqRows = byDimension.get(UebaConstants.DIM_LOGIN_FREQ);
        if (freqRows != null && !freqRows.isEmpty()) {
            UebaBaselineEntity freq = freqRows.get(0);
            vo.setDailyLoginMean(freq.getMean());
            vo.setDailyLoginStddev(freq.getStddev());
            vo.setDailyLoginP95(freq.getP95());
            vo.setFrequencyBaselineUsable(isUsable(freq));
            vo.setConfidence(freq.getConfidence());
        }
        LocalDateTime earliest = null;
        LocalDateTime latest = null;
        LocalDateTime computed = null;
        for (UebaBaselineEntity row : rows) {
            if (row.getFirstSeenAt() != null && (earliest == null || row.getFirstSeenAt().isBefore(earliest))) {
                earliest = row.getFirstSeenAt();
            }
            if (row.getLastSeenAt() != null && (latest == null || row.getLastSeenAt().isAfter(latest))) {
                latest = row.getLastSeenAt();
            }
            if (row.getComputedAt() != null && (computed == null || row.getComputedAt().isAfter(computed))) {
                computed = row.getComputedAt();
            }
        }
        vo.setFirstSeenAt(earliest);
        vo.setLastSeenAt(latest);
        vo.setComputedAt(computed);
        return vo;
    }

    /** 该租户基线最近一次计算时间，用于回答「基线是不是很久没更新了」。 */
    public LocalDateTime lastComputedAt(long tenantId) {
        List<UebaBaselineEntity> rows = baselineMapper.selectList(new LambdaQueryWrapper<UebaBaselineEntity>()
                .select(UebaBaselineEntity::getComputedAt)
                .eq(UebaBaselineEntity::getTenantId, tenantId)
                .orderByDesc(UebaBaselineEntity::getComputedAt)
                .last("LIMIT 1"));
        return rows.isEmpty() ? null : rows.get(0).getComputedAt();
    }

    /**
     * 读取某个主体在某个维度上的全部桶，键为 bucket_key。
     *
     * <p>检测器的主要入口。返回空 Map 表示「基线尚未建立」，
     * 检测器必须据此跳过判定，而不是把一切都当成新事物——那会在系统上线第一天刷出满屏误报。</p>
     */
    public Map<String, UebaBaselineEntity> buckets(long tenantId, String subjectType, Long subjectId,
                                                   String dimension) {
        if (subjectId == null || dimension == null) {
            return Map.of();
        }
        List<UebaBaselineEntity> rows = baselineMapper.selectList(new LambdaQueryWrapper<UebaBaselineEntity>()
                .eq(UebaBaselineEntity::getTenantId, tenantId)
                .eq(UebaBaselineEntity::getSubjectType, normalizeSubjectType(subjectType))
                .eq(UebaBaselineEntity::getSubjectId, subjectId)
                .eq(UebaBaselineEntity::getDimension, dimension.trim().toUpperCase()));
        Map<String, UebaBaselineEntity> result = new LinkedHashMap<>();
        for (UebaBaselineEntity row : rows) {
            result.put(row.getBucketKey(), row);
        }
        return result;
    }

    /** 某个维度的总样本数，用于「历史是否足够」的门槛判断。 */
    public int dimensionSamples(long tenantId, String subjectType, Long subjectId, String dimension) {
        return buckets(tenantId, subjectType, subjectId, dimension).values().stream()
                .mapToInt(row -> row.getSampleCount() == null ? 0 : row.getSampleCount())
                .sum();
    }

    /** 基线是否已达到可用于判定的置信度。 */
    public boolean isUsable(UebaBaselineEntity baseline) {
        return baseline != null
                && baseline.getConfidence() != null
                && baseline.getConfidence() >= UebaConstants.USABLE_CONFIDENCE;
    }

    /** 该主体的登录基线是否已就绪，供检测器与 UI 共用同一个判断。 */
    public boolean isBaselineReady(long tenantId, String subjectType, Long subjectId) {
        return dimensionSamples(tenantId, subjectType, subjectId, UebaConstants.DIM_LOGIN_HOUR)
                >= Math.max(1, properties.getMinSamplesForBaseline());
    }

    // ============================== 内部实现 ==============================

    /** 把一条审计记录归入对应主体的累加器；主体类型无法建基线或不在过滤范围内时返回 null。 */
    private SubjectAccumulator accumulatorOf(Map<String, SubjectAccumulator> subjects, AuditRecord record,
                                             String wantedType, Long wantedId) {
        String type = AuditHistoryReader.subjectTypeOf(record.getActorType());
        Long id = AuditHistoryReader.subjectIdOf(record.getActorId());
        if (type == null || id == null) {
            return null;
        }
        if (wantedId != null && (!wantedId.equals(id) || !type.equals(wantedType))) {
            return null;
        }
        return subjects.computeIfAbsent(type + ":" + id,
                key -> new SubjectAccumulator(type, id, record.getActorName()));
    }

    /**
     * 取工具调用对应的主体累加器。
     *
     * <p>工具调用的主体恒为 Agent，与审计记录那条路不同：调用流水里没有 {@code actor_type}，
     * 主体就是 {@code agent_id} 本身，所以这里单独走一条，不去复用审计记录那套主体解析。</p>
     *
     * <p>只重建单个主体时（{@code rebuildSubject}）主体类型必须也是 Agent ——
     * 用 USER 的口径去重建一个 Agent 的工具基线没有意义，那条路本来就该一个桶都不产出。</p>
     */
    private SubjectAccumulator agentAccumulatorOf(Map<String, SubjectAccumulator> subjects,
                                                   AgentToolCallReader.ToolCall call,
                                                   String wantedType, Long wantedId) {
        Long agentId = call.agentId();
        if (agentId == null) {
            return null;
        }
        if (wantedId != null && (!wantedId.equals(agentId)
                || !UebaConstants.SUBJECT_AGENT.equals(wantedType))) {
            return null;
        }
        return subjects.computeIfAbsent(UebaConstants.SUBJECT_AGENT + ":" + agentId,
                key -> new SubjectAccumulator(UebaConstants.SUBJECT_AGENT, agentId, call.agentName()));
    }

    private List<SubjectBehaviorVO.BucketStat> bucketStats(List<UebaBaselineEntity> rows, boolean sortByKey) {
        if (rows == null || rows.isEmpty()) {
            return List.of();
        }
        int total = rows.stream().mapToInt(row -> row.getSampleCount() == null ? 0 : row.getSampleCount()).sum();
        Comparator<UebaBaselineEntity> order = sortByKey
                ? Comparator.comparing(UebaBaselineEntity::getBucketKey,
                        Comparator.nullsLast(Comparator.naturalOrder()))
                : Comparator.comparingInt((UebaBaselineEntity row) ->
                        row.getSampleCount() == null ? 0 : row.getSampleCount()).reversed();
        List<SubjectBehaviorVO.BucketStat> stats = new ArrayList<>();
        rows.stream().sorted(order).forEach(row -> {
            SubjectBehaviorVO.BucketStat stat = new SubjectBehaviorVO.BucketStat();
            stat.setBucketKey(row.getBucketKey());
            stat.setLabel(BaselineVO.bucketLabel(row.getDimension(), row.getBucketKey()));
            stat.setSampleCount(row.getSampleCount());
            stat.setShare(total <= 0 || row.getSampleCount() == null
                    ? 0d : Statistics.round2((double) row.getSampleCount() / total));
            stat.setFrequencyPerDay(row.getFrequencyPerDay());
            stat.setFirstSeenAt(row.getFirstSeenAt());
            stat.setLastSeenAt(row.getLastSeenAt());
            stat.setConfidence(row.getConfidence());
            stats.add(stat);
        });
        return stats;
    }

    private void auditRebuild(long tenantId, BaselineRebuildVO result, String subject) {
        AuditEvent event = AuditEvent.builder()
                .tenantId(tenantId)
                .category(AuditCategory.SYSTEM)
                .eventType("ueba.baseline_rebuilt")
                .action("baseline_rebuilt")
                .result(AuditResult.SUCCESS)
                .severity(result.isScanTruncated() ? AuditSeverity.WARN : AuditSeverity.INFO)
                .targetType(UebaConstants.TARGET_TYPE_UEBA_BASELINE)
                .targetId(subject == null ? String.valueOf(tenantId) : subject)
                .targetName(subject == null ? "租户 " + tenantId + " 行为基线" : "主体 " + subject + " 行为基线")
                .resource(UebaConstants.RESOURCE_UEBA)
                .occurredAt(LocalDateTime.now())
                .build();
        // 定时任务触发时线程上没有登录主体，记 SYSTEM；管理员通过接口触发时必须落到具体的人，
        // 这里显式写死 SYSTEM 会让 AuditService.enrich 失去回填机会（它只在 actorType 为空或
        // ANONYMOUS 时才回落到 SecurityContext），则无法查出全租户基线重算的发起方。
        if (SecurityUtils.currentPrincipal().isEmpty()) {
            event.setActorType("SYSTEM");
        }
        event.addDetail("windowDays", result.getWindowDays());
        event.addDetail("subjects", result.getSubjects());
        event.addDetail("subjectsReady", result.getSubjectsReady());
        event.addDetail("bucketsWritten", result.getBucketsWritten());
        event.addDetail("bucketsPurged", result.getBucketsPurged());
        event.addDetail("auditRecordsScanned", result.getAuditRecordsScanned());
        event.addDetail("scanTruncated", result.isScanTruncated());
        event.addDetail("elapsedMs", result.getElapsedMs());
        if (result.isScanTruncated()) {
            event.addDetail("warning", "审计回溯被 max-scan-records-per-tenant 截断，本轮基线不完整，已跳过过期桶清理");
        }
        auditService.record(event);
    }

    private String normalizeSubjectType(String subjectType) {
        String value = upper(subjectType);
        if (value == null) {
            return UebaConstants.SUBJECT_USER;
        }
        return switch (value) {
            case UebaConstants.SUBJECT_SERVICE_ACCOUNT, UebaConstants.SUBJECT_AGENT, UebaConstants.SUBJECT_IP -> value;
            default -> UebaConstants.SUBJECT_USER;
        };
    }

    private String upper(String value) {
        return value == null || value.isBlank() ? null : value.trim().toUpperCase();
    }

    private String trimmed(String value) {
        return value == null || value.isBlank() ? null : value.trim();
    }

    /** 一个桶的观测时间跨度。 */
    private static final class Span {

        private LocalDateTime first;
        private LocalDateTime last;

        private Span(LocalDateTime at) {
            this.first = at;
            this.last = at;
        }

        private void touch(LocalDateTime at) {
            if (at.isBefore(first)) {
                first = at;
            }
            if (at.isAfter(last)) {
                last = at;
            }
        }
    }

    /**
     * 单个主体在一次重建中的累加器。
     *
     * <p>刻意不用 SQL 的 {@code GROUP BY} 在库里直接计算：时段桶按小时分组、地点桶要先把 IP
     * 转换为国家码（这一步在 Java 侧走信誉库与 {@code GeoCatalog}）、频率桶还要按天补齐 0 值。
     * 三种口径混合时，用 SQL 表达比在内存里累加更难读也更难修改。
     * 单租户单窗口的记录量由 {@code maxScanRecordsPerTenant} 限定，内存可控。</p>
     */
    private static final class SubjectAccumulator {

        private final String subjectType;
        private final Long subjectId;
        private String subjectName;

        /** 维度 → 桶键 → 日期 → 当日观测次数。 */
        private final Map<String, Map<String, Map<LocalDate, Integer>>> buckets = new LinkedHashMap<>();
        /** 维度 → 桶键 → 观测时间跨度。 */
        private final Map<String, Map<String, Span>> spans = new LinkedHashMap<>();
        /** 日期 → 当日登录次数，用于 LOGIN_FREQ 维度补 0 值天。 */
        private final Map<LocalDate, Integer> loginsPerDay = new LinkedHashMap<>();

        private int logins;
        private LocalDateTime firstLoginAt;
        private LocalDateTime lastLoginAt;

        private SubjectAccumulator(String subjectType, Long subjectId, String subjectName) {
            this.subjectType = subjectType;
            this.subjectId = subjectId;
            this.subjectName = subjectName;
        }

        private int loginCount() {
            return logins;
        }

        private String describe(int minSamples) {
            return subjectType + ":" + subjectId
                    + (subjectName == null || subjectName.isBlank() ? "" : "(" + subjectName + ")")
                    + " 窗口内仅 " + logins + " 次成功登录，不足 " + minSamples + " 次";
        }

        private void observeLogin(AuditRecord record, String country) {
            LocalDateTime at = record.getCreatedAt();
            if (at == null) {
                return;
            }
            if (record.getActorName() != null && !record.getActorName().isBlank()) {
                subjectName = record.getActorName();
            }
            logins++;
            firstLoginAt = firstLoginAt == null || at.isBefore(firstLoginAt) ? at : firstLoginAt;
            lastLoginAt = lastLoginAt == null || at.isAfter(lastLoginAt) ? at : lastLoginAt;
            loginsPerDay.merge(at.toLocalDate(), 1, Integer::sum);

            observe(UebaConstants.DIM_LOGIN_HOUR, String.format("H%02d", at.getHour()), at);
            observe(UebaConstants.DIM_LOGIN_GEO, country, at);
            if (record.getActorDevice() != null && !record.getActorDevice().isBlank()) {
                observe(UebaConstants.DIM_LOGIN_DEVICE, record.getActorDevice(), at);
            }
        }

        private void observeResource(AuditRecord record) {
            LocalDateTime at = record.getCreatedAt();
            if (at == null) {
                return;
            }
            String bucket;
            if (record.getAppId() != null) {
                bucket = "APP:" + record.getAppId();
            } else if (record.getResource() != null && !record.getResource().isBlank()) {
                bucket = record.getResource();
            } else {
                bucket = record.getTargetName();
            }
            observe(UebaConstants.DIM_RESOURCE_ACCESS, bucket, at);
        }

        private void observeTool(String toolName, LocalDateTime at) {
            if (at == null) {
                return;
            }
            observe(UebaConstants.DIM_TOOL_USAGE, toolName, at);
        }

        private void observe(String dimension, String rawBucketKey, LocalDateTime at) {
            if (rawBucketKey == null || rawBucketKey.isBlank()) {
                return;
            }
            String bucketKey = rawBucketKey.length() > UebaConstants.LEN_BUCKET_KEY
                    ? rawBucketKey.substring(0, UebaConstants.LEN_BUCKET_KEY)
                    : rawBucketKey;
            buckets.computeIfAbsent(dimension, k -> new LinkedHashMap<>())
                    .computeIfAbsent(bucketKey, k -> new LinkedHashMap<>())
                    .merge(at.toLocalDate(), 1, Integer::sum);
            spans.computeIfAbsent(dimension, k -> new LinkedHashMap<>())
                    .computeIfAbsent(bucketKey, k -> new Span(at))
                    .touch(at);
        }

        private List<UebaBaselineEntity> toRows(long tenantId, int windowDays, LocalDateTime computedAt,
                                                int minSamples) {
            List<UebaBaselineEntity> rows = new ArrayList<>();
            if (logins > 0) {
                // LOGIN_FREQ：窗口内每一天都是一个样本，没登录的天记 0
                List<Double> series = new ArrayList<>(windowDays);
                LocalDate cursor = computedAt.toLocalDate().minusDays(windowDays - 1L);
                for (int day = 0; day < windowDays; day++) {
                    series.add((double) loginsPerDay.getOrDefault(cursor, 0));
                    cursor = cursor.plusDays(1);
                }
                rows.add(row(tenantId, UebaConstants.DIM_LOGIN_FREQ, UebaConstants.BUCKET_DAILY_LOGIN_COUNT,
                        series, logins, windowDays, firstLoginAt, lastLoginAt, computedAt, minSamples,
                        loginsPerDay.size()));
            }
            buckets.forEach((dimension, dimensionBuckets) -> dimensionBuckets.forEach((bucketKey, perDay) -> {
                List<Double> series = new ArrayList<>(perDay.size());
                perDay.values().forEach(count -> series.add((double) count));
                int sampleCount = perDay.values().stream().mapToInt(Integer::intValue).sum();
                Span span = spans.getOrDefault(dimension, Map.of()).get(bucketKey);
                rows.add(row(tenantId, dimension, bucketKey, series, sampleCount, windowDays,
                        span == null ? computedAt : span.first,
                        span == null ? computedAt : span.last,
                        computedAt, minSamples, perDay.size()));
            }));
            return rows;
        }

        private UebaBaselineEntity row(long tenantId, String dimension, String bucketKey, List<Double> series,
                                       int sampleCount, int windowDays, LocalDateTime firstSeenAt,
                                       LocalDateTime lastSeenAt, LocalDateTime computedAt, int minSamples,
                                       int observedDays) {
            List<Double> sorted = Statistics.sortedCopy(series);
            double mean = Statistics.mean(sorted);
            UebaBaselineEntity entity = new UebaBaselineEntity();
            entity.setTenantId(tenantId);
            entity.setSubjectType(subjectType);
            entity.setSubjectId(subjectId);
            entity.setDimension(dimension);
            entity.setBucketKey(bucketKey);
            entity.setSampleCount(sampleCount);
            entity.setMean(Statistics.round2(mean));
            entity.setStddev(Statistics.round2(Statistics.populationStddev(sorted, mean)));
            entity.setMinValue(sorted.isEmpty() ? 0d : sorted.get(0));
            entity.setMaxValue(sorted.isEmpty() ? 0d : sorted.get(sorted.size() - 1));
            entity.setP50(Statistics.round2(Statistics.percentile(sorted, 50)));
            entity.setP95(Statistics.round2(Statistics.percentile(sorted, 95)));
            entity.setFrequencyPerDay(Statistics.round2(windowDays <= 0 ? 0d
                    : (double) sampleCount / windowDays));
            entity.setFirstSeenAt(firstSeenAt);
            entity.setLastSeenAt(lastSeenAt);
            entity.setConfidence(confidence(sampleCount, observedDays, windowDays, minSamples));
            entity.setComputedAt(computedAt);
            return entity;
        }

        /**
         * 置信度 = 0.7 × 样本量达成度 + 0.3 × 窗口覆盖度。
         *
         * <p>两项分别回答「见得到够不够多」和「见得够不够久」：一个用户在两天里狂登 100 次，
         * 样本量达标但覆盖度极低，这种基线不该被当成「他平时的样子」去判定异常。
         * 覆盖度按<b>有观测的天数</b>算而不是按序列长度算——频率桶的序列含 0 值天，
         * 长度恒等于窗口天数，用它算覆盖度会得到恒为 1 的假置信度。</p>
         */
        private double confidence(int sampleCount, int observedDays, int windowDays, int minSamples) {
            double volume = Statistics.clamp01((double) sampleCount / Math.max(1, minSamples));
            double coverage = Statistics.clamp01((double) observedDays / Math.max(1, windowDays));
            return Statistics.round2(Statistics.clamp01(0.7d * volume + 0.3d * coverage));
        }
    }
}
