package com.nexusiam.sync.service;

import com.baomidou.mybatisplus.core.conditions.query.LambdaQueryWrapper;
import com.baomidou.mybatisplus.extension.plugins.pagination.Page;
import com.nexusiam.audit.AuditCategory;
import com.nexusiam.audit.AuditEvent;
import com.nexusiam.audit.AuditResult;
import com.nexusiam.audit.AuditSeverity;
import com.nexusiam.audit.AuditService;
import com.nexusiam.common.api.BizException;
import com.nexusiam.common.api.ErrorCode;
import com.nexusiam.common.api.PageResult;
import com.nexusiam.sync.SyncConstants;
import com.nexusiam.sync.dto.ScheduledJobQuery;
import com.nexusiam.sync.dto.SyncJobQuery;
import com.nexusiam.sync.dto.SyncLogQuery;
import com.nexusiam.sync.dto.SyncStartRequest;
import com.nexusiam.sync.engine.SyncEngine;
import com.nexusiam.sync.engine.SyncLock;
import com.nexusiam.sync.entity.IdSourceEntity;
import com.nexusiam.sync.entity.SyncJobEntity;
import com.nexusiam.sync.entity.SyncLogEntity;
import com.nexusiam.sync.entity.SyncScheduledJobEntity;
import com.nexusiam.sync.mapper.IdSourceMapper;
import com.nexusiam.sync.mapper.SyncJobMapper;
import com.nexusiam.sync.mapper.SyncLogMapper;
import com.nexusiam.sync.mapper.SyncScheduledJobMapper;
import com.nexusiam.sync.scheduler.SyncScheduler;
import com.nexusiam.sync.vo.ScheduledJobVO;
import com.nexusiam.sync.vo.SyncDryRunVO;
import com.nexusiam.sync.vo.SyncJobVO;
import com.nexusiam.sync.vo.SyncLogVO;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.stereotype.Service;

import java.time.Duration;
import java.time.LocalDateTime;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Objects;
import java.util.Set;

/**
 * 同步任务的触发、试跑、取消与查询。
 *
 * <p>本服务是 {@link SyncEngine} 的对外壳，不重复实现任何同步逻辑：真正的建任务行、抢 Redis 锁、
 * 异步执行都在引擎里。这里只做三件引擎不该管的事——</p>
 * <ol>
 *   <li><b>入参与租户校验</b>：方向/模式是否被引擎支持、身份源是否属于当前租户；</li>
 *   <li><b>失联任务收敛</b>：进程被 kill 时 {@code nxi_sync_job} 会留下一行永远 RUNNING 的记录，
 *       而 Redis 锁 30 分钟后就过期了。不收敛的话，历史列表里会一直挂着「进行中」，
 *       身份源详情的 {@code syncing} 标记也永远为真，进而永久拦住删除操作。
 *       实际收敛实现在 {@link SyncEngine#reconcileStaleJobs}（定时/webhook 触发也汇到那里），
 *       这里只在触发前提前做一次，好让审计里能带上被收敛的任务 ID；</li>
 *   <li><b>读侧装配</b>：批量补身份源编码/名称、明细条数，避免列表页 N+1。</li>
 * </ol>
 *
 * <p>并发防护仍以 {@code SyncLock} 为准：本服务的失联收敛只处理「锁已过期但行还在」的情况，
 * 锁还活着时引擎自己会以 {@code CONFLICT} 拒绝第二次触发。</p>
 */
@Slf4j
@Service
@RequiredArgsConstructor
public class SyncJobService {

    /**
     * RUNNING 行的失联容忍窗口。取值与 {@code SyncEngine.LOCK_TTL} 对齐，见
     * {@link SyncConstants#JOB_STALE_TOLERANCE}。
     */
    public static final Duration STALE_JOB_TOLERANCE = SyncConstants.JOB_STALE_TOLERANCE;

    /** {@code nxi_sync_job.error_message} 列宽。 */
    private static final int ERROR_MESSAGE_MAX = 1024;

    private final SyncJobMapper syncJobMapper;
    private final SyncLogMapper syncLogMapper;
    private final IdSourceMapper idSourceMapper;
    private final SyncScheduledJobMapper scheduledJobMapper;
    private final IdentitySourceService identitySourceService;
    private final SyncEngine syncEngine;
    private final SyncLock syncLock;
    private final SyncScheduler syncScheduler;
    private final AuditService auditService;

    // ============================== 触发 / 试跑 / 取消 ==============================

    /**
     * 手动触发一次同步。
     *
     * <p>{@code direction} 为空表示「按身份源自己配置的方向来」，由
     * {@code SyncEngine.resolvePhases} 展开成阶段序列：INBOUND 一条任务、OUTBOUND 一条、
     * BIDIRECTIONAL 两条（先拉后推，共用同一把源级锁）。请求方向与配置冲突、连接器缺少
     * push 能力、或反向推送开关没打开，都由那里统一拒绝：本方法不另写一份判定，
     * 两份判定会随时间分叉。</p>
     *
     * @param tenantId 租户
     * @param request  身份源、模式与方向
     * @param operator 触发人，写入 {@code nxi_sync_job.triggered_by}
     * @return 第一个阶段的 {@code nxi_sync_job.id}，实际执行在 {@code syncExecutor} 上异步进行；
     *         BIDIRECTIONAL 的第二条任务由引擎自己补，调用方拿不到它的 ID
     */
    // 刻意不加 @Transactional：引擎在 startSync 里 insertJob(RUNNING) 之后立刻把任务丢进
    // syncExecutor，异步线程用的是另一条连接。一旦把这个方法包进事务，insert 到方法返回之间
    // 那行对异步线程永远不可见 —— 它会读到 job == null 直接 return，任务行永久停在 RUNNING，
    // 而取消信号没有任何 worker 去消费，界面上的「执行中」既不会结束也取消不掉。
    // 这里每一步都是独立提交的短操作，本来也不需要原子性。
    public Long start(Long tenantId, SyncStartRequest request, String operator) {
        return start(tenantId, request, operator, SyncConstants.TRIGGER_MANUAL);
    }

    /**
     * 同上，并显式声明触发方式（{@code nxi_sync_job.trigger_type} 的 DDL 注释就是 MANUAL/SCHEDULE/WEBHOOK）。
     *
     * <p>为什么要有这个重载：入站回调（{@link SyncCallbackService}）触发的也是一次增量拉取，
     * 但它的来源是源侧系统而不是管理员点了按钮。沿用三参版本会把这类任务记成 MANUAL，
     * 于是审计与任务历史里「谁触发的」是一条假信息——排查一次半夜的自动同步时，
     * 运维会去找一个根本不存在的操作人。</p>
     *
     * @param triggerType MANUAL / SCHEDULE / WEBHOOK，写进任务行与审计明细
     */
    public Long start(Long tenantId, SyncStartRequest request, String operator, String triggerType) {
        IdSourceEntity source = identitySourceService.requireOwned(tenantId, request.getSourceId());
        String direction = upperOrNull(request.getDirection());
        String resolvedMode = trimToNull(request.getMode()) == null
                ? null : request.getMode().trim().toUpperCase(Locale.ROOT);
        if (resolvedMode == null && SyncConstants.MODE_REALTIME.equalsIgnoreCase(source.getSyncMode())) {
            // REALTIME 身份源的 sync_mode 不是可执行的拉取模式，引擎会把它当 INCREMENTAL 处理；
            // 手动触发时明确落到 INCREMENTAL，避免调用方以为触发了一次「实时同步」
            resolvedMode = SyncConstants.MODE_INCREMENTAL;
        }
        Long staleJobId = reconcileStaleJobs(tenantId, source.getId());
        Long runningJobId = currentRunningJobId(tenantId, source.getId());
        if (runningJobId != null) {
            throw new BizException(ErrorCode.CONFLICT, "该身份源正在同步中（任务 " + runningJobId
                    + "），请等待其结束或先取消后再触发");
        }
        Long jobId;
        try {
            jobId = syncEngine.startSync(tenantId, source.getId(), resolvedMode,
                    triggerType, operator, direction);
        } catch (BizException e) {
            audit(tenantId, "sync.start_rejected", AuditResult.FAILURE, source.getId(), source.getCode(),
                    Map.of("errorCode", e.getErrorCode().name(), "mode", orDefault(resolvedMode, ""),
                            "direction", orDefault(direction, ""),
                            "reason", orDefault(e.getMessage(), "")),
                    e.getErrorCode().name(), e.getMessage());
            throw e;
        }
        audit(tenantId, "sync.started", AuditResult.SUCCESS, source.getId(), source.getCode(),
                Map.of("jobId", jobId, "mode", orDefault(resolvedMode, ""),
                        "direction", orDefault(direction, orDefault(source.getDirection(), "")),
                        "triggerType", triggerType,
                        "operator", orDefault(operator, ""),
                        "staleJobReconciled", staleJobId == null ? "" : String.valueOf(staleJobId)),
                null, null);
        log.info("[sync] 触发同步 tenantId={} sourceId={} jobId={} mode={} direction={} triggerType={} operator={}",
                tenantId, source.getId(), jobId, resolvedMode, direction, triggerType, operator);
        return jobId;
    }

    /**
     * 试跑：完整走一遍拉取 + 字段映射 + 匹配键解析，但不写任何业务数据。
     *
     * <p>默认只跑前 {@code config.dryRunPages}（缺省 3）页，因此它是同步执行的、
     * 会在 HTTP 请求线程上阻塞数秒——这正是它作为「配置校验」而非「预演全量」的定位。</p>
     */
    public SyncDryRunVO dryRun(Long tenantId, Long sourceId, String operator) {
        IdSourceEntity source = identitySourceService.requireOwned(tenantId, sourceId);
        SyncEngine.DryRunResult result;
        try {
            result = syncEngine.dryRun(tenantId, sourceId);
        } catch (RuntimeException e) {
            audit(tenantId, "sync.dry_run_failed", AuditResult.FAILURE, sourceId, source.getCode(),
                    Map.of("error", orDefault(e.getMessage(), e.getClass().getSimpleName())),
                    "DRY_RUN_FAILED", truncate(e.getMessage(), ERROR_MESSAGE_MAX));
            throw e;
        }
        audit(tenantId, "sync.dry_run", AuditResult.SUCCESS, sourceId, source.getCode(),
                Map.of("mode", orDefault(result.getMode(), ""),
                        "readCount", result.getReadCount(),
                        "wouldCreate", result.getWouldCreate(),
                        "wouldUpdate", result.getWouldUpdate(),
                        "wouldSkip", result.getWouldSkip(),
                        "wouldFail", result.getWouldFail(),
                        "operator", orDefault(operator, "")),
                null, null);
        log.info("[sync] 试跑完成 tenantId={} sourceId={} read={} create={} update={} fail={}",
                tenantId, sourceId, result.getReadCount(), result.getWouldCreate(),
                result.getWouldUpdate(), result.getWouldFail());
        return SyncDryRunVO.from(result);
    }

    /**
     * 取消一个仍在运行的任务。
     *
     * <p>终端看到的终态由 {@code SyncEngine.cancel} 当场落库（{@code CANCELLED}），因此在一次请求
     * 返回后刷新列表即可看到「已取消」，不必等到 worker 在下一个页边界恢复执行。随后写入的
     * Redis 信号才是给 worker 的：它在那之后停止继续拉取/推送。</p>
     *
     * <p>同样不加事务：取消是管理员的显式指令，不应因为后续写入审计失败而回滚。
     * 数据库终态与 Redis 信号也不在一个事务的覆盖范围内（Redis 不参与本地事务）。</p>
     */
    public void cancel(Long tenantId, Long jobId, String operator) {
        SyncJobEntity job = requireJob(tenantId, jobId);
        syncEngine.cancel(tenantId, jobId);
        audit(tenantId, "sync.cancelled", AuditResult.SUCCESS, job.getIdSourceId(), null,
                Map.of("jobId", jobId, "status", orDefault(job.getStatus(), ""),
                        "operator", orDefault(operator, "")),
                null, null);
        log.info("[sync] 已请求取消同步任务 tenantId={} jobId={} sourceId={} operator={}",
                tenantId, jobId, job.getIdSourceId(), operator);
    }

    // ============================== 查询 ==============================

    public PageResult<SyncJobVO> page(Long tenantId, SyncJobQuery query) {
        String keyword = query.getKeyword();
        LambdaQueryWrapper<SyncJobEntity> wrapper = new LambdaQueryWrapper<SyncJobEntity>()
                .eq(SyncJobEntity::getTenantId, tenantId)
                .eq(query.getIdSourceId() != null, SyncJobEntity::getIdSourceId, query.getIdSourceId())
                .eq(trimToNull(query.getStatus()) != null, SyncJobEntity::getStatus,
                        upperOrNull(query.getStatus()))
                .eq(trimToNull(query.getMode()) != null, SyncJobEntity::getMode, upperOrNull(query.getMode()))
                .eq(trimToNull(query.getDirection()) != null, SyncJobEntity::getDirection,
                        upperOrNull(query.getDirection()))
                .eq(trimToNull(query.getTriggerType()) != null, SyncJobEntity::getTriggerType,
                        upperOrNull(query.getTriggerType()))
                .ge(query.getFrom() != null, SyncJobEntity::getStartedAt, query.getFrom())
                .le(query.getTo() != null, SyncJobEntity::getStartedAt, query.getTo())
                .gt(Boolean.TRUE.equals(query.getHasFailure()), SyncJobEntity::getFailedCount, 0)
                .like(keyword != null, SyncJobEntity::getErrorMessage, keyword)
                .orderByDesc(SyncJobEntity::getId);
        Page<SyncJobEntity> page = syncJobMapper.selectPage(
                new Page<>(query.getPageNum(), query.getPageSize()), wrapper);
        List<SyncJobEntity> records = page.getRecords();
        if (records.isEmpty()) {
            return PageResult.empty(page.getCurrent(), page.getSize());
        }
        Map<Long, IdSourceEntity> sources = loadSources(tenantId,
                records.stream().map(SyncJobEntity::getIdSourceId).toList());
        // 列表页刻意不统计明细条数：nxi_sync_log 是本模块数据量最大的表，
        // 每行一次 COUNT 在 pageSize=500 时就是 500 次查询。需要 logCount 时走任务详情接口。
        List<SyncJobVO> vos = records.stream()
                .map(job -> decorate(SyncJobVO.from(job), sources.get(job.getIdSourceId())))
                .toList();
        return PageResult.of(vos, page.getTotal(), page.getCurrent(), page.getSize());
    }

    public SyncJobVO get(Long tenantId, Long jobId) {
        SyncJobEntity job = requireJob(tenantId, jobId);
        IdSourceEntity source = findSource(tenantId, job.getIdSourceId());
        SyncJobVO vo = decorate(SyncJobVO.from(job), source);
        vo.setLogCount(countLogs(tenantId, jobId));
        return vo;
    }

    /** 当前仍在运行的任务，按开始时间倒序。用于运维总览与「谁在占用同步线程池」。 */
    public List<SyncJobVO> running(Long tenantId) {
        List<SyncJobEntity> jobs = syncJobMapper.selectList(new LambdaQueryWrapper<SyncJobEntity>()
                .eq(SyncJobEntity::getTenantId, tenantId)
                .eq(SyncJobEntity::getStatus, SyncConstants.JOB_RUNNING)
                .orderByDesc(SyncJobEntity::getStartedAt));
        if (jobs.isEmpty()) {
            return List.of();
        }
        Map<Long, IdSourceEntity> sources = loadSources(tenantId,
                jobs.stream().map(SyncJobEntity::getIdSourceId).toList());
        return jobs.stream().map(job -> decorate(SyncJobVO.from(job), sources.get(job.getIdSourceId()))).toList();
    }

    /**
     * 某个任务的明细日志。
     *
     * <p>注意 CREATE / UPDATE 默认<b>不写</b>明细（只有 {@code config.logAllActions=true} 时才写），
     * SKIP / FAIL / DISABLE / DELETE 恒写。所以「日志条数远小于更新条数」是预期行为。</p>
     */
    public PageResult<SyncLogVO> logs(Long tenantId, Long jobId, SyncLogQuery query) {
        SyncJobEntity job = requireJob(tenantId, jobId);
        LambdaQueryWrapper<SyncLogEntity> wrapper = new LambdaQueryWrapper<SyncLogEntity>()
                .eq(SyncLogEntity::getTenantId, tenantId)
                .eq(SyncLogEntity::getSyncJobId, job.getId())
                .eq(trimToNull(query.getAction()) != null, SyncLogEntity::getAction,
                        upperOrNull(query.getAction()))
                .eq(trimToNull(query.getObjectType()) != null, SyncLogEntity::getObjectType,
                        upperOrNull(query.getObjectType()))
                .eq(query.getObjectId() != null, SyncLogEntity::getObjectId, query.getObjectId())
                .eq(trimToNull(query.getExternalId()) != null, SyncLogEntity::getExternalId,
                        trimToNull(query.getExternalId()))
                .and(query.getKeyword() != null, w -> w
                        .like(SyncLogEntity::getObjectName, query.getKeyword()).or()
                        .like(SyncLogEntity::getReason, query.getKeyword()).or()
                        .like(SyncLogEntity::getExternalId, query.getKeyword()))
                .orderByDesc(SyncLogEntity::getId);
        Page<SyncLogEntity> page = syncLogMapper.selectPage(
                new Page<>(query.getPageNum(), query.getPageSize()), wrapper);
        List<SyncLogVO> vos = page.getRecords().stream().map(SyncLogVO::from).toList();
        return PageResult.of(vos, page.getTotal(), page.getCurrent(), page.getSize());
    }

    /** 定时同步计划列表（{@code nxi_scheduled_job}），带进程内的真实武装状态。 */
    public PageResult<ScheduledJobVO> schedules(Long tenantId, ScheduledJobQuery query) {
        String jobType = query.getJobType() == null || query.getJobType().isBlank()
                ? SyncScheduler.JOB_TYPE_ID_SOURCE_SYNC
                : query.getJobType().trim().toUpperCase(Locale.ROOT);
        LambdaQueryWrapper<SyncScheduledJobEntity> wrapper = new LambdaQueryWrapper<SyncScheduledJobEntity>()
                .eq(SyncScheduledJobEntity::getTenantId, tenantId)
                .eq(SyncScheduledJobEntity::getJobType, jobType)
                .eq(query.getTargetId() != null, SyncScheduledJobEntity::getTargetId, query.getTargetId())
                .eq(query.getEnabled() != null, SyncScheduledJobEntity::getEnabled, query.getEnabled())
                .gt(Boolean.TRUE.equals(query.getHasFailure()), SyncScheduledJobEntity::getFailCount, 0)
                .orderByDesc(SyncScheduledJobEntity::getEnabled)
                .orderByAsc(SyncScheduledJobEntity::getTargetId);
        Page<SyncScheduledJobEntity> page = scheduledJobMapper.selectPage(
                new Page<>(query.getPageNum(), query.getPageSize()), wrapper);
        List<SyncScheduledJobEntity> records = page.getRecords();
        if (records.isEmpty()) {
            return PageResult.empty(page.getCurrent(), page.getSize());
        }
        List<Long> targetIds = records.stream()
                .map(SyncScheduledJobEntity::getTargetId)
                .filter(Objects::nonNull)
                .toList();
        Map<Long, IdSourceEntity> sources = loadSources(tenantId, targetIds);
        List<ScheduledJobVO> vos = records.stream().map(row -> {
            ScheduledJobVO vo = ScheduledJobVO.from(row);
            IdSourceEntity source = row.getTargetId() == null ? null : sources.get(row.getTargetId());
            if (source != null) {
                vo.setSourceCode(source.getCode());
                vo.setSourceName(source.getName());
            }
            vo.setArmed(syncScheduler.isArmed(row.getTargetId()));
            return vo;
        }).toList();
        return PageResult.of(vos, page.getTotal(), page.getCurrent(), page.getSize());
    }

    // ============================== 内部工具 ==============================

    /** 按 id 取本租户的任务行。跨租户一律 {@code NOT_FOUND}，不泄露 id 是否存在。 */
    public SyncJobEntity requireJob(Long tenantId, Long jobId) {
        if (jobId == null) {
            throw new BizException(ErrorCode.BAD_REQUEST, "同步任务 ID 不能为空");
        }
        SyncJobEntity job = syncJobMapper.selectOne(new LambdaQueryWrapper<SyncJobEntity>()
                .eq(SyncJobEntity::getId, jobId)
                .eq(SyncJobEntity::getTenantId, tenantId)
                .last("LIMIT 1"));
        if (job == null) {
            throw new BizException(ErrorCode.NOT_FOUND, "同步任务不存在: " + jobId);
        }
        return job;
    }

    /**
     * 把超过 {@link #STALE_JOB_TOLERANCE} 仍处于 RUNNING 的任务改判为 FAILED。
     *
     * <p>实现在引擎里（定时/webhook 路径要在抢锁后复用同一段逻辑），这里只负责一件事：
     * <b>锁存活期间不得收敛</b>。锁存活说明执行线程确实在运行 —— 引擎续的是 Redis 锁的 TTL，
     * 不是 {@code nxi_sync_job.started_at}，所以一个执行超过 30 分钟的长任务在时间维度上
     * 与僵尸任务无法区分，单靠时间判断会把正常任务判为失败。</p>
     *
     * @return 被收敛的第一个任务 ID，没有则返回 {@code null}
     */
    private Long reconcileStaleJobs(Long tenantId, Long sourceId) {
        if (syncLock.isLocked(sourceId)) {
            return null;
        }
        return syncEngine.reconcileStaleJobs(tenantId, sourceId);
    }

    /** 当前未失联的 RUNNING 任务 ID；已被 {@link #reconcileStaleJobs} 收敛的不会再出现。 */
    private Long currentRunningJobId(Long tenantId, Long sourceId) {
        LocalDateTime cutoff = LocalDateTime.now().minus(STALE_JOB_TOLERANCE);
        List<SyncJobEntity> jobs = syncJobMapper.selectList(new LambdaQueryWrapper<SyncJobEntity>()
                .eq(SyncJobEntity::getTenantId, tenantId)
                .eq(SyncJobEntity::getIdSourceId, sourceId)
                .eq(SyncJobEntity::getStatus, SyncConstants.JOB_RUNNING)
                .ge(SyncJobEntity::getStartedAt, cutoff)
                .orderByDesc(SyncJobEntity::getId));
        return jobs.isEmpty() ? null : jobs.get(0).getId();
    }

    private long countLogs(Long tenantId, Long jobId) {
        Long count = syncLogMapper.selectCount(new LambdaQueryWrapper<SyncLogEntity>()
                .eq(SyncLogEntity::getTenantId, tenantId)
                .eq(SyncLogEntity::getSyncJobId, jobId));
        return count == null ? 0L : count;
    }

    private Map<Long, IdSourceEntity> loadSources(Long tenantId, List<Long> sourceIds) {
        Set<Long> ids = new LinkedHashSet<>();
        for (Long id : sourceIds) {
            if (id != null) {
                ids.add(id);
            }
        }
        if (ids.isEmpty()) {
            return Map.of();
        }
        List<IdSourceEntity> sources = idSourceMapper.selectList(new LambdaQueryWrapper<IdSourceEntity>()
                .eq(IdSourceEntity::getTenantId, tenantId)
                .in(IdSourceEntity::getId, ids));
        Map<Long, IdSourceEntity> result = new LinkedHashMap<>();
        for (IdSourceEntity source : sources) {
            result.put(source.getId(), source);
        }
        return result;
    }

    private IdSourceEntity findSource(Long tenantId, Long sourceId) {
        if (sourceId == null) {
            return null;
        }
        return loadSources(tenantId, List.of(sourceId)).get(sourceId);
    }

    private SyncJobVO decorate(SyncJobVO vo, IdSourceEntity source) {
        if (vo == null) {
            return null;
        }
        if (source != null) {
            vo.setSourceCode(source.getCode());
            vo.setSourceName(source.getName());
            vo.setSourceType(source.getType());
        }
        return vo;
    }

    private void audit(Long tenantId, String eventType, AuditResult result, Long targetId, String targetName,
                       Map<String, Object> detail, String errorCode, String errorMessage) {
        AuditEvent event = AuditEvent.builder()
                .tenantId(tenantId)
                .category(AuditCategory.SYNC)
                .eventType(eventType)
                .action(eventType.substring(eventType.indexOf('.') + 1))
                .result(result)
                .severity(result == AuditResult.SUCCESS ? AuditSeverity.INFO : AuditSeverity.WARN)
                .targetType("ID_SOURCE")
                .targetId(targetId == null ? null : String.valueOf(targetId))
                .targetName(targetName)
                .resource("sync-jobs")
                .errorCode(errorCode)
                .errorMessage(errorMessage)
                .build();
        if (detail != null) {
            Map<String, Object> safe = new LinkedHashMap<>();
            detail.forEach((key, value) -> {
                if (value != null) {
                    safe.put(key, value);
                }
            });
            safe.forEach(event::addDetail);
        }
        auditService.record(event);
    }

    private String truncate(String value, int max) {
        if (value == null) {
            return null;
        }
        return value.length() <= max ? value : value.substring(0, max);
    }

    private String upperOrNull(String value) {
        return value == null || value.isBlank() ? null : value.trim().toUpperCase(Locale.ROOT);
    }

    private String trimToNull(String value) {
        return value == null || value.isBlank() ? null : value.trim();
    }

    private String orDefault(String value, String defaultValue) {
        return value == null || value.isBlank() ? defaultValue : value;
    }
}
