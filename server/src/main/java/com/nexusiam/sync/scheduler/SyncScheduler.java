package com.nexusiam.sync.scheduler;

import com.baomidou.mybatisplus.core.conditions.query.LambdaQueryWrapper;
import com.baomidou.mybatisplus.core.conditions.update.LambdaUpdateWrapper;
import com.nexusiam.common.api.BizException;
import com.nexusiam.common.api.ErrorCode;
import com.nexusiam.common.tenant.TenantContext;
import com.nexusiam.common.util.JsonUtils;
import com.nexusiam.sync.SyncConstants;
import com.nexusiam.sync.engine.SyncEngine;
import com.nexusiam.sync.entity.IdSourceEntity;
import com.nexusiam.sync.entity.SyncScheduledJobEntity;
import com.nexusiam.sync.mapper.IdSourceMapper;
import com.nexusiam.sync.mapper.SyncScheduledJobMapper;
import jakarta.annotation.PreDestroy;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.boot.context.event.ApplicationReadyEvent;
import org.springframework.context.event.EventListener;
import org.springframework.scheduling.TaskScheduler;
import org.springframework.scheduling.support.CronExpression;
import org.springframework.scheduling.support.CronTrigger;
import org.springframework.stereotype.Component;

import java.time.LocalDateTime;
import java.util.Collection;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.ScheduledFuture;

/**
 * 身份源定时同步调度器。
 *
 * <p>{@code @EnableScheduling} + {@code @Scheduled} 只能表达「编译期已知的固定 cron」，
 * 而身份源的 cron 是租户在运行期增删改的数据。因此这里用 {@code AsyncConfig} 已有的
 * {@link TaskScheduler}（线程池 4，前缀 {@code nxi-sched-}）配合 {@link CronTrigger} 动态装配触发器，
 * 并把 {@link ScheduledFuture} 句柄留在 {@link #armed} 里，以便在身份源被停用/删除/cron 改动时干净地撤销——
 * 不留句柄就只能靠重启进程来取消一个定时任务，这在多租户 SaaS 上不可接受。</p>
 *
 * <p>两条不可让步的健壮性要求：</p>
 * <ol>
 *   <li><b>非法 cron 不得终止调度线程。</b>保存路径（{@code IdentitySourceService}）已经拦下非法表达式，
 *       这里再兜一层：直接改库、历史脏数据都可能带进来一个 {@code CronTrigger} 构造即抛的字符串。
 *       任何异常都在 {@link #fire} 与 {@link #refresh} 内部收口，只会让这一个触发器失效，
 *       不影响同进程其它身份源的调度。</li>
 *   <li><b>单次执行失败不能让触发器停摆。</b>{@link CronTrigger} 的重复调度依赖任务正常返回，
 *       所以 {@link #fire} 捕获 {@link Throwable} 并把结果回写 {@code nxi_scheduled_job}，
 *       使运维在库里即可看到上次执行失败、失败原因与下次执行时间。</li>
 * </ol>
 *
 * <p>并发安全：{@link #armed} 用 {@code ConcurrentHashMap}；{@code refresh}/{@code disarm}/{@code armAll}
 * 对调度器实例加锁，因为它们是低频的配置变更操作；{@link #fire} 走调度线程、不加锁，
 * 不会与配置变更互相阻塞。从 {@code fire} 内部调用 {@code disarm} 也是安全的：Spring 的
 * {@code ReschedulingRunnable.run()} 先执行完任务体、再进入 {@code triggerContextMonitor} 判断
 * {@code isCancelled()} 决定是否续期，因此任务体内 {@code cancel(false)} 正好能终止这条触发链，
 * 且不会与 {@code run()} 争用同一把锁。</p>
 */
@Slf4j
@Component
@RequiredArgsConstructor
public class SyncScheduler {

    /** {@code nxi_scheduled_job.job_type}，身份源同步专用。 */
    public static final String JOB_TYPE_ID_SOURCE_SYNC = "ID_SOURCE_SYNC";

    /** {@code nxi_scheduled_job.job_key} 前缀，后接 sourceId。 */
    public static final String JOB_KEY_PREFIX = JOB_TYPE_ID_SOURCE_SYNC + ":";

    /** 写入 {@code nxi_sync_job.triggered_by} 的操作者标识。 */
    public static final String SCHEDULER_OPERATOR = "scheduler";

    /** {@code nxi_scheduled_job.last_run_status} 取值。 */
    public static final String RUN_SUCCESS = "SUCCESS";
    public static final String RUN_FAILED = "FAILED";
    public static final String RUN_SKIPPED = "SKIPPED";

    /** 列宽，超长必须截断：MySQL 严格模式下会直接报错，非严格模式下会静默截断并产生错误编码。 */
    private static final int JOB_NAME_MAX = 128;
    private static final int LAST_RUN_MESSAGE_MAX = 512;

    /** 进程内已武装的触发器，key = nxi_id_source.id。 */
    private final Map<Long, ArmedTrigger> armed = new ConcurrentHashMap<>();

    private final TaskScheduler taskScheduler;
    private final IdSourceMapper idSourceMapper;
    private final SyncScheduledJobMapper scheduledJobMapper;
    private final SyncEngine syncEngine;

    /**
     * 一个已武装触发器的全部状态。
     *
     * @param future   {@code TaskScheduler.schedule} 返回的句柄，撤销时 {@code cancel(false)}
     * @param cron     武装时用的表达式，用于实时计算下次执行时间
     * @param tenantId 触发时要切回的租户上下文
     */
    private record ArmedTrigger(ScheduledFuture<?> future, String cron, Long tenantId) {
    }

    // ============================== 生命周期 ==============================

    /**
     * 进程就绪后按库里的配置重建全部触发器。
     *
     * <p>这是跨重启的唯一恢复路径：{@code ScheduledFuture} 是内存态，重启即丢，
     * 若不重建，租户配好的定时同步会在一次发布之后静默消失。</p>
     */
    @EventListener(ApplicationReadyEvent.class)
    public synchronized void armAll() {
        List<IdSourceEntity> sources;
        try {
            // 全租户扫描：调度器是系统组件，此时没有 SecurityContext 也没有租户上下文，
            // 每个触发器执行时会用 TenantContext.runAs 切回自己的租户。
            sources = idSourceMapper.selectList(new LambdaQueryWrapper<IdSourceEntity>()
                    .isNotNull(IdSourceEntity::getCronExpression)
                    .ne(IdSourceEntity::getCronExpression, ""));
        } catch (RuntimeException e) {
            log.error("[sync-scheduler] 启动时装载身份源失败，定时同步未武装", e);
            return;
        }
        int ok = 0;
        int skipped = 0;
        for (IdSourceEntity source : sources) {
            try {
                refresh(source);
                if (isArmed(source.getId())) {
                    ok++;
                } else {
                    skipped++;
                }
            } catch (RuntimeException e) {
                // 一个身份源的脏数据不能连累其它身份源
                skipped++;
                log.error("[sync-scheduler] 武装定时同步失败 sourceId={} code={} cron={}",
                        source.getId(), source.getCode(), source.getCronExpression(), e);
            }
        }
        log.info("[sync-scheduler] 定时同步武装完成: armed={} skipped={} scanned={}", ok, skipped, sources.size());
    }

    /** 进程关闭时撤销所有句柄，避免优雅停机过程中还在触发同步。 */
    @PreDestroy
    public synchronized void shutdown() {
        armed.forEach((sourceId, trigger) -> cancelQuietly(sourceId, trigger.future()));
        armed.clear();
    }

    // ============================== 武装 / 解除 ==============================

    /**
     * 按身份源当前状态武装或解除定时触发。
     *
     * <p>调用点：{@code IdentitySourceService} 的 create / update / changeStatus / delete，
     * 以及启动时的 {@link #armAll()}。幂等——重复调用同一个身份源只会替换掉旧触发器。</p>
     *
     * <p>方向不参与判定：入站、出站、双向都由 {@code SyncEngine.startSync} 按身份源配置的
     * 方向展开成阶段序列执行。真的跑不起来（例如方向是 OUTBOUND 但没开反向推送开关）会在
     * 触发时被引擎拒绝，由 {@link #recordFireFailure} 记一条 SKIPPED 并解除触发器，
     * 运维在 {@code nxi_scheduled_job.last_run_message} 里能看到确切原因；
     * 之后任何一次保存都会经 {@code refresh} 重新武装，因此不存在「配好了却再也不触发」的死局。</p>
     *
     * @param source 身份源；为 {@code null} 或没有 id 时什么都不做
     */
    public synchronized void refresh(IdSourceEntity source) {
        if (source == null || source.getId() == null) {
            return;
        }
        Long sourceId = source.getId();
        Long tenantId = source.getTenantId();
        String cron = trimToNull(source.getCronExpression());
        if (cron == null) {
            disarm(sourceId, tenantId, "未配置 cron 表达式，定时同步已解除");
            return;
        }
        if (!SyncConstants.SOURCE_ACTIVE.equalsIgnoreCase(
                orDefault(source.getStatus(), SyncConstants.SOURCE_ACTIVE))) {
            disarm(sourceId, tenantId, "身份源已停用，定时同步已解除");
            return;
        }
        if (!CronExpression.isValidExpression(cron)) {
            disarm(sourceId, tenantId, "cron 表达式非法，定时同步已解除: " + cron);
            log.warn("[sync-scheduler] cron 表达式非法，拒绝武装 sourceId={} cron={}", sourceId, cron);
            return;
        }
        arm(source, cron);
    }

    /**
     * 解除某个身份源的定时触发。
     *
     * <p>保留 {@code nxi_scheduled_job} 行、只把 {@code enabled} 置 0：运维需要看到
     * 「该身份源配置过定时、何时被解除、解除原因是什么」，直接删行会丢失这段历史。</p>
     */
    public synchronized void disarm(Long sourceId) {
        if (sourceId == null) {
            return;
        }
        ArmedTrigger previous = armed.get(sourceId);
        disarm(sourceId, previous == null ? null : previous.tenantId(), "定时同步已解除");
    }

    private void disarm(Long sourceId, Long tenantId, String reason) {
        ArmedTrigger previous = armed.remove(sourceId);
        if (previous != null) {
            cancelQuietly(sourceId, previous.future());
            log.info("[sync-scheduler] 已解除定时同步 sourceId={} cron={} 原因={}",
                    sourceId, previous.cron(), reason);
        }
        Long effectiveTenantId = tenantId != null ? tenantId : (previous == null ? null : previous.tenantId());
        try {
            persistDisarmed(sourceId, effectiveTenantId, reason);
        } catch (RuntimeException e) {
            // 内存态已经解除干净，落库失败只影响运维可见性，不能让它把调用方的配置变更事务一起带崩
            log.error("[sync-scheduler] 回写 nxi_scheduled_job 失败 sourceId={}", sourceId, e);
        }
    }

    private void arm(IdSourceEntity source, String cron) {
        Long sourceId = source.getId();
        ArmedTrigger previous = armed.remove(sourceId);
        if (previous != null) {
            cancelQuietly(sourceId, previous.future());
        }
        ScheduledFuture<?> future;
        try {
            future = taskScheduler.schedule(() -> fire(sourceId), new CronTrigger(cron));
        } catch (IllegalArgumentException e) {
            // isValidExpression 已经校验过一遍，此处覆盖 CronTrigger 与 CronExpression 判定不一致的极端情况
            log.error("[sync-scheduler] CronTrigger 构造失败，拒绝武装 sourceId={} cron={}", sourceId, cron, e);
            persistDisarmedQuietly(sourceId, source.getTenantId(), "cron 表达式无法武装: " + e.getMessage());
            return;
        } catch (RuntimeException e) {
            // 线程池已关闭 / 任务被拒绝：不留半武装状态
            log.error("[sync-scheduler] 提交定时任务失败 sourceId={} cron={}", sourceId, cron, e);
            persistDisarmedQuietly(sourceId, source.getTenantId(), "定时任务提交失败: " + e.getMessage());
            return;
        }
        if (future == null) {
            log.error("[sync-scheduler] TaskScheduler 未返回任务句柄，无法跟踪定时任务 sourceId={} cron={}",
                    sourceId, cron);
            persistDisarmedQuietly(sourceId, source.getTenantId(), "调度器未返回任务句柄，定时同步未生效");
            return;
        }
        armed.put(sourceId, new ArmedTrigger(future, cron, source.getTenantId()));
        try {
            persistArmed(source, cron);
        } catch (RuntimeException e) {
            // 触发器已经在跑了，落库失败不能反过来把它撤掉——否则配置明明是对的却不再同步
            log.error("[sync-scheduler] 写入 nxi_scheduled_job 失败，触发器保持武装 sourceId={}", sourceId, e);
        }
        log.info("[sync-scheduler] 已武装定时同步 sourceId={} code={} cron={} next={}",
                sourceId, source.getCode(), cron, nextRunAt(sourceId));
    }

    private void cancelQuietly(Long sourceId, ScheduledFuture<?> future) {
        try {
            // 不打断正在执行的同步：中途掐断会让 Redis 锁与 nxi_sync_job 停在 RUNNING，
            // 需要等 30 分钟锁 TTL 才能重试。cancel(false) 只阻止后续触发。
            future.cancel(false);
        } catch (RuntimeException e) {
            log.warn("[sync-scheduler] 取消定时任务句柄失败 sourceId={}: {}", sourceId, e.getMessage());
        }
    }

    // ============================== 执行 ==============================

    /**
     * cron 到点时执行：切回身份源所属租户，交给 {@link SyncEngine#startSync} 建任务行并异步跑。
     *
     * <p>捕获 {@link Throwable} 是必须的：{@link CronTrigger} 靠任务正常返回来安排下一次执行，
     * 异常穿透会让这个触发器彻底停摆，而运维只能看到一条日志。</p>
     */
    private void fire(Long sourceId) {
        ArmedTrigger trigger = armed.get(sourceId);
        Long tenantId = trigger == null ? null : trigger.tenantId();
        IdSourceEntity source;
        try {
            source = idSourceMapper.selectById(sourceId);
        } catch (RuntimeException e) {
            log.error("[sync-scheduler] 读取身份源失败 sourceId={}", sourceId, e);
            recordRun(sourceId, tenantId, RUN_FAILED, "读取身份源失败: " + e.getMessage(), true);
            return;
        }
        if (source == null) {
            // 行被直接删掉（绕过 API）或逻辑删除：解除触发器，否则每个 cron 周期都会执行一次无效触发
            log.warn("[sync-scheduler] 身份源已不存在，自动解除定时同步 sourceId={}", sourceId);
            disarm(sourceId, tenantId, "身份源已不存在，定时同步已自动解除");
            recordRun(sourceId, tenantId, RUN_SKIPPED, "身份源已不存在，跳过本次定时同步", false);
            return;
        }
        Long effectiveTenantId = source.getTenantId();
        long begin = System.currentTimeMillis();
        try {
            Long jobId = TenantContext.runAs(effectiveTenantId, false, true,
                    () -> syncEngine.startSync(effectiveTenantId, sourceId, null,
                            SyncConstants.TRIGGER_SCHEDULE, SCHEDULER_OPERATOR));
            recordRun(sourceId, effectiveTenantId, RUN_SUCCESS,
                    "已提交同步任务 jobId=" + jobId + "，提交耗时 " + (System.currentTimeMillis() - begin) + "ms",
                    false);
        } catch (Throwable t) {
            recordFireFailure(sourceId, effectiveTenantId, t);
        }
    }

    private void recordFireFailure(Long sourceId, Long tenantId, Throwable t) {
        // 「上一轮还没跑完」不是故障：引擎用 Redis 锁拒绝并发，此时应记 SKIPPED 且不计入 failCount，
        // 否则一个耗时超过 cron 间隔的身份源会把失败率刷满，触发无意义的告警。
        if (t instanceof BizException biz && biz.getErrorCode() == ErrorCode.CONFLICT) {
            log.info("[sync-scheduler] 上一轮同步仍在进行，跳过本次定时触发 sourceId={}", sourceId);
            recordRun(sourceId, tenantId, RUN_SKIPPED, "上一轮同步仍在进行，本次定时触发已跳过", false);
            return;
        }
        if (t instanceof BizException biz && biz.getErrorCode() == ErrorCode.OPERATION_NOT_ALLOWED) {
            // 身份源被停用、方向值无法识别、请求方向与配置冲突、连接器没有 push 能力、
            // 或反向推送开关没打开：这些都是配置层面的既定状态，不是瞬时故障，
            // 直接解除触发器，别每个周期都失败一次
            log.warn("[sync-scheduler] 身份源当前状态不允许同步，解除定时触发 sourceId={}: {}",
                    sourceId, biz.getMessage());
            disarm(sourceId, tenantId, "身份源当前状态不允许同步: " + biz.getMessage());
            recordRun(sourceId, tenantId, RUN_SKIPPED, truncate(biz.getMessage(), LAST_RUN_MESSAGE_MAX), false);
            return;
        }
        log.error("[sync-scheduler] 定时同步提交失败 sourceId={}", sourceId, t);
        recordRun(sourceId, tenantId, RUN_FAILED,
                truncate(t.getClass().getSimpleName() + ": " + t.getMessage(), LAST_RUN_MESSAGE_MAX), true);
    }

    // ============================== 查询 ==============================

    /** 该身份源在当前进程内是否真的挂着活跃触发器。 */
    public boolean isArmed(Long sourceId) {
        ArmedTrigger trigger = sourceId == null ? null : armed.get(sourceId);
        if (trigger == null) {
            return false;
        }
        ScheduledFuture<?> future = trigger.future();
        return !future.isCancelled() && !future.isDone();
    }

    /** 当前进程已武装的身份源 ID 集合，用于列表页批量标注。 */
    public Set<Long> armedSourceIds() {
        return Set.copyOf(armed.keySet());
    }

    /**
     * 下一次执行时间，按已武装的 cron 实时计算。
     *
     * <p>不读 {@code nxi_scheduled_job.next_run_at}：那个列只在武装与每次执行后回写，
     * 而这里要的是「此刻算出来的下次时间」，两者在有任务正在跑时会不一致。</p>
     */
    public LocalDateTime nextRunAt(Long sourceId) {
        ArmedTrigger trigger = sourceId == null ? null : armed.get(sourceId);
        if (trigger == null || !isArmed(sourceId)) {
            return null;
        }
        return nextOf(trigger.cron());
    }

    /** 批量取下次执行时间，避免列表页对每个身份源单独算一遍。 */
    public Map<Long, LocalDateTime> nextRunAtBatch(Collection<Long> sourceIds) {
        Map<Long, LocalDateTime> result = new LinkedHashMap<>();
        if (sourceIds == null) {
            return result;
        }
        for (Long sourceId : sourceIds) {
            LocalDateTime next = nextRunAt(sourceId);
            if (next != null) {
                result.put(sourceId, next);
            }
        }
        return result;
    }

    /**
     * 校验 cron 表达式，非法或永不触发时抛 {@link BizException}。
     *
     * <p>供保存路径在事务内调用：把错误挡在写库之前，而不是等到调度器武装时才发现——
     * 那时接口早已返回 200，租户只会看到「配了定时但从来没跑」。</p>
     *
     * @return 去掉首尾空白的表达式；入参为空时返回 {@code null} 表示「不启用定时」
     */
    public static String requireValidCron(String cronExpression) {
        String cron = trimToNull(cronExpression);
        if (cron == null) {
            return null;
        }
        if (!CronExpression.isValidExpression(cron)) {
            throw new BizException(ErrorCode.BAD_REQUEST,
                    "cron 表达式非法: " + cron + "；需为 Spring 6 段式（秒 分 时 日 月 周），例如 0 0 2 * * ?");
        }
        if (nextOf(cron) == null) {
            throw new BizException(ErrorCode.BAD_REQUEST,
                    "cron 表达式合法但永远不会触发: " + cron + "（例如指定了一个已经过去的固定日期）");
        }
        return cron;
    }

    private static LocalDateTime nextOf(String cron) {
        try {
            return CronExpression.parse(cron).next(LocalDateTime.now());
        } catch (IllegalArgumentException e) {
            return null;
        }
    }

    // ============================== nxi_scheduled_job 落库 ==============================

    /**
     * 按 {@code job_key} 查行。
     *
     * <p>不带 tenant_id 条件：{@code job_key} 形如 {@code ID_SOURCE_SYNC:{sourceId}}，
     * 而 {@code nxi_id_source.id} 是全局自增主键，因此 job_key 天然全局唯一；
     * 加租户条件反而会在调度器没有租户上下文（启动扫描、身份源已被删）时查不到行。
     * 写入前仍会比对 tenantId，防止串租户覆盖。</p>
     */
    private SyncScheduledJobEntity findRow(Long sourceId) {
        return scheduledJobMapper.selectOne(new LambdaQueryWrapper<SyncScheduledJobEntity>()
                .eq(SyncScheduledJobEntity::getJobKey, jobKey(sourceId))
                .last("LIMIT 1"));
    }

    private void persistArmed(IdSourceEntity source, String cron) {
        Long sourceId = source.getId();
        SyncScheduledJobEntity row = findRow(sourceId);
        String jobName = truncate("身份源定时同步: " + orDefault(source.getCode(), String.valueOf(sourceId)),
                JOB_NAME_MAX);
        if (row == null) {
            scheduledJobMapper.insert(SyncScheduledJobEntity.builder()
                    .tenantId(source.getTenantId())
                    .jobKey(jobKey(sourceId))
                    .jobName(jobName)
                    .jobType(JOB_TYPE_ID_SOURCE_SYNC)
                    .targetId(sourceId)
                    .cronExpression(cron)
                    .jobParams(JsonUtils.toJson(jobParams(source)))
                    .concurrentAllowed(0)
                    .nextRunAt(nextOf(cron))
                    .runCount(0L)
                    .failCount(0L)
                    .enabled(1)
                    .build());
            return;
        }
        if (row.getTenantId() != null && source.getTenantId() != null
                && !row.getTenantId().equals(source.getTenantId())) {
            throw new BizException(ErrorCode.CONFLICT,
                    "定时任务注册表归属租户不一致，拒绝覆盖: jobKey=" + jobKey(sourceId));
        }
        // 用 UpdateWrapper 而不是 updateById：next_run_at 可能算出 null（永不触发的 cron），
        // 而 MyBatis-Plus 的 updateById 默认忽略 null 字段，会把上一次的旧值留在库里误导运维。
        scheduledJobMapper.update(null, new LambdaUpdateWrapper<SyncScheduledJobEntity>()
                .eq(SyncScheduledJobEntity::getId, row.getId())
                .set(SyncScheduledJobEntity::getTenantId, source.getTenantId())
                .set(SyncScheduledJobEntity::getJobName, jobName)
                .set(SyncScheduledJobEntity::getCronExpression, cron)
                .set(SyncScheduledJobEntity::getJobParams, JsonUtils.toJson(jobParams(source)))
                .set(SyncScheduledJobEntity::getNextRunAt, nextOf(cron))
                .set(SyncScheduledJobEntity::getEnabled, 1)
                .set(SyncScheduledJobEntity::getUpdatedAt, LocalDateTime.now()));
    }

    private void persistDisarmed(Long sourceId, Long tenantId, String reason) {
        SyncScheduledJobEntity row = findRow(sourceId);
        if (row == null) {
            if (tenantId == null) {
                // 既没有行也没有租户信息，无处落库；内存态已解除干净，记日志即可
                log.debug("[sync-scheduler] 无 nxi_scheduled_job 行可置为停用 sourceId={}", sourceId);
                return;
            }
            // 首次保存就没武装成功（非法 cron / OUTBOUND / 未配 cron）：也留一行，
            // 让运维能直接看到「为什么这个身份源没有定时同步」
            scheduledJobMapper.insert(SyncScheduledJobEntity.builder()
                    .tenantId(tenantId)
                    .jobKey(jobKey(sourceId))
                    .jobName(truncate("身份源定时同步: " + sourceId, JOB_NAME_MAX))
                    .jobType(JOB_TYPE_ID_SOURCE_SYNC)
                    .targetId(sourceId)
                    .cronExpression("")
                    .concurrentAllowed(0)
                    .runCount(0L)
                    .failCount(0L)
                    .enabled(0)
                    .lastRunMessage(truncate(reason, LAST_RUN_MESSAGE_MAX))
                    .build());
            return;
        }
        // 保留 last_run_* 与 cron 历史，只关开关、清 next_run_at
        scheduledJobMapper.update(null, new LambdaUpdateWrapper<SyncScheduledJobEntity>()
                .eq(SyncScheduledJobEntity::getId, row.getId())
                .set(SyncScheduledJobEntity::getEnabled, 0)
                .set(SyncScheduledJobEntity::getNextRunAt, null)
                .set(SyncScheduledJobEntity::getLastRunMessage, truncate(reason, LAST_RUN_MESSAGE_MAX))
                .set(SyncScheduledJobEntity::getUpdatedAt, LocalDateTime.now()));
    }

    private void persistDisarmedQuietly(Long sourceId, Long tenantId, String reason) {
        try {
            persistDisarmed(sourceId, tenantId, reason);
        } catch (RuntimeException e) {
            log.error("[sync-scheduler] 回写 nxi_scheduled_job 失败 sourceId={}", sourceId, e);
        }
    }

    private void recordRun(Long sourceId, Long tenantId, String status, String message, boolean failed) {
        try {
            LocalDateTime now = LocalDateTime.now();
            ArmedTrigger trigger = armed.get(sourceId);
            LocalDateTime next = trigger == null ? null : nextOf(trigger.cron());
            SyncScheduledJobEntity row = findRow(sourceId);
            if (row == null) {
                if (tenantId == null) {
                    log.warn("[sync-scheduler] 无 nxi_scheduled_job 行可回写运行结果 sourceId={} status={}",
                            sourceId, status);
                    return;
                }
                scheduledJobMapper.insert(SyncScheduledJobEntity.builder()
                        .tenantId(tenantId)
                        .jobKey(jobKey(sourceId))
                        .jobName(truncate("身份源定时同步: " + sourceId, JOB_NAME_MAX))
                        .jobType(JOB_TYPE_ID_SOURCE_SYNC)
                        .targetId(sourceId)
                        .cronExpression(orDefault(trigger == null ? null : trigger.cron(), ""))
                        .concurrentAllowed(0)
                        .lastRunAt(now)
                        .lastRunStatus(status)
                        .lastRunMessage(truncate(message, LAST_RUN_MESSAGE_MAX))
                        .nextRunAt(next)
                        .runCount(1L)
                        .failCount(failed ? 1L : 0L)
                        .enabled(1)
                        .build());
                return;
            }
            long runCount = row.getRunCount() == null ? 0L : row.getRunCount();
            long failCount = row.getFailCount() == null ? 0L : row.getFailCount();
            scheduledJobMapper.update(null, new LambdaUpdateWrapper<SyncScheduledJobEntity>()
                    .eq(SyncScheduledJobEntity::getId, row.getId())
                    .set(SyncScheduledJobEntity::getLastRunAt, now)
                    .set(SyncScheduledJobEntity::getLastRunStatus, status)
                    .set(SyncScheduledJobEntity::getLastRunMessage, truncate(message, LAST_RUN_MESSAGE_MAX))
                    .set(SyncScheduledJobEntity::getNextRunAt, next)
                    .set(SyncScheduledJobEntity::getRunCount, runCount + 1)
                    .set(SyncScheduledJobEntity::getFailCount, failCount + (failed ? 1 : 0))
                    .set(SyncScheduledJobEntity::getUpdatedAt, now));
        } catch (RuntimeException e) {
            // 运行统计回写失败不影响同步本身，也不能让异常冒到调度线程外停掉触发器
            log.error("[sync-scheduler] 回写定时任务运行结果失败 sourceId={} status={}", sourceId, status, e);
        }
    }

    private Map<String, Object> jobParams(IdSourceEntity source) {
        Map<String, Object> params = new LinkedHashMap<>();
        params.put("sourceCode", source.getCode());
        params.put("sourceType", source.getType());
        params.put("direction", source.getDirection());
        params.put("syncMode", source.getSyncMode());
        params.put("triggerType", SyncConstants.TRIGGER_SCHEDULE);
        return params;
    }

    private String jobKey(Long sourceId) {
        return JOB_KEY_PREFIX + sourceId;
    }

    private static String truncate(String value, int max) {
        if (value == null) {
            return null;
        }
        return value.length() <= max ? value : value.substring(0, max);
    }

    private static String orDefault(String value, String defaultValue) {
        return value == null || value.isBlank() ? defaultValue : value;
    }

    private static String trimToNull(String value) {
        return value == null || value.isBlank() ? null : value.trim();
    }
}
