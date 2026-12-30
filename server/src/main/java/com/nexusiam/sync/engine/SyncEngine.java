package com.nexusiam.sync.engine;

import com.baomidou.mybatisplus.core.conditions.query.LambdaQueryWrapper;
import com.baomidou.mybatisplus.core.conditions.update.LambdaUpdateWrapper;
import com.nexusiam.audit.AuditCategory;
import com.nexusiam.audit.AuditEvent;
import com.nexusiam.audit.AuditResult;
import com.nexusiam.audit.AuditService;
import com.nexusiam.authz.spi.AuthorizationWritePort;
import com.nexusiam.authz.spi.AuthorizationWritePort.PermissionUpsertRequest;
import com.nexusiam.authz.spi.AuthorizationWritePort.RoleUpsertRequest;
import com.nexusiam.common.api.BizException;
import com.nexusiam.common.api.ErrorCode;
import com.nexusiam.common.event.IdentityEvent;
import com.nexusiam.common.event.IdentityEventPublisher;
import com.nexusiam.common.event.IdentityEvents;
import com.nexusiam.common.tenant.TenantContext;
import com.nexusiam.common.util.JsonUtils;
import com.nexusiam.crypto.DataCryptoService;
import com.nexusiam.identity.principal.UserPrincipal;
import com.nexusiam.identity.spi.UserDirectoryPort;
import com.nexusiam.identity.spi.UserWritePort;
import com.nexusiam.identity.spi.UserWritePort.OrgUpsertRequest;
import com.nexusiam.identity.spi.UserWritePort.UserUpsertRequest;
import com.nexusiam.sync.SyncConstants;
import com.nexusiam.sync.connector.ConnectorRegistry;
import com.nexusiam.sync.connector.HttpConnectorSupport;
import com.nexusiam.sync.connector.IdentitySourceConnector;
import com.nexusiam.sync.connector.OutboundUser;
import com.nexusiam.sync.connector.PullCursor;
import com.nexusiam.sync.connector.PullResult;
import com.nexusiam.sync.connector.SourceConfig;
import com.nexusiam.sync.connector.SourceOrg;
import com.nexusiam.sync.connector.SourcePermission;
import com.nexusiam.sync.connector.SourceRole;
import com.nexusiam.sync.connector.SourceRolePermission;
import com.nexusiam.sync.connector.SourceUser;
import com.nexusiam.sync.connector.SourceUserOrg;
import com.nexusiam.sync.entity.IdSourceEntity;
import com.nexusiam.sync.entity.SyncJobEntity;
import com.nexusiam.sync.entity.SyncLogEntity;
import com.nexusiam.sync.entity.UserLinkEntity;
import com.nexusiam.sync.mapper.IdSourceMapper;
import com.nexusiam.sync.mapper.SyncJobMapper;
import com.nexusiam.sync.mapper.SyncLogMapper;
import com.nexusiam.sync.mapper.UserLinkMapper;
import com.nexusiam.sync.mapping.FieldMapper;
import com.nexusiam.sync.mapping.MappedUser;
import com.nexusiam.sync.mapping.MatchKeyResolver;
import com.nexusiam.sync.outbound.OutboundFields;
import com.nexusiam.sync.outbound.OutboundObject;
import com.nexusiam.sync.outbound.OutboundObjectAssembler;
import com.nexusiam.sync.outbound.OutboundUserAssembler;
import com.nexusiam.sync.outbound.OutboundUserSelector;
import lombok.Builder;
import lombok.Data;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.stereotype.Service;

import java.time.Duration;
import java.time.Instant;
import java.time.LocalDateTime;
import java.time.OffsetDateTime;
import java.time.format.DateTimeParseException;
import java.util.ArrayDeque;
import java.util.ArrayList;
import java.util.Deque;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import java.util.regex.Pattern;

/**
 * 同步引擎：身份源与 IAM 之间的双向同步主流程。
 *
 * <p>入站（{@link #runInbound}）：Redis 互斥锁 → 建 {@code nxi_sync_job} 行 → 异步执行
 * （{@link SyncJobRunner}，线程池 {@code AsyncConfig.EXECUTOR_SYNC}）→ 逐页拉取 →
 * 组织拓扑排序后 createOrUpdateOrg → 用户经 {@link FieldMapper} 映射、
 * {@link MatchKeyResolver} 匹配后 createOrUpdateUser → 计数与逐条失败明细落
 * {@code nxi_sync_log}（单条失败继续，仅致命错误中断）→ 全量同步做删除检测 →
 * 推进增量水位 → 发布 {@code sync.started/completed/failed} 并写
 * {@link AuditCategory#SYNC} 审计。</p>
 *
 * <p>出站（{@link #runOutbound}）：按 {@code reverse_push_config.scope} 选出用户 ID →
 * {@link OutboundUserAssembler} 分批装配 {@link com.nexusiam.sync.connector.OutboundUser} →
 * {@link IdentitySourceConnector#pushUsers} 下发。出站只写外部系统、不写 IAM，
 * 因此不产生回声环，也不做删除检测与水位推进。单行级失败除落明细外还入 {@code nxi_sync_push_delivery}，
 * 由 {@link SyncPushRetryWorker} 按租约重推；致命错误中断整批，不入台账。</p>
 *
 * <p>{@code BIDIRECTIONAL} 的一次触发产生<b>两条</b> {@code nxi_sync_job}（先入站后出站），
 * 各自带自己的计数：读取数与写入数语义不同，不能合并进同一组列。两条任务共用同一把
 * {@code SyncLock}——出站阶段在入站阶段的锁里链式执行，另起一次
 * {@code tryLock} 会和自己死锁。</p>
 *
 * <p>冲突策略取自 {@code nxi_id_source.conflict_strategy}：
 * {@code SOURCE_WINS} 覆盖全部字段、{@code IAM_WINS} 命中已有用户即跳过（计入 skipped）、
 * {@code FIELD_MERGE} 只覆盖 {@code merge_fields} 列出的字段。删除策略没有独立列，
 * 由 {@code auto_delete_user}（软删）→ {@code auto_disable_user}（停用）→ 都不开则仅标记决定。</p>
 */
@Slf4j
@Service
@RequiredArgsConstructor
public class SyncEngine {

    private static final Duration LOCK_TTL = Duration.ofMinutes(30);
    private static final Duration CANCEL_TTL = Duration.ofHours(6);
    private static final int MAX_PAGE_LOOPS = 5000;
    private static final int LINK_PAGE_SIZE = 500;
    private static final int REASON_MAX = 512;
    private static final int EXTERNAL_ID_MAX = 128;
    private static final int OPEN_ID_MAX = 255;
    private static final int CODE_MAX = 64;
    private static final int OPERATOR_MAX = 64;
    private static final int DRY_RUN_SAMPLES = 20;

    /** {@code nxi_sync_log.object_name} 的宽度，不是通用名称上限。 */
    private static final int SYNC_LOG_NAME_MAX = 255;
    /** {@code nxi_org.name} 的宽度，比 object_name 窄，两者不能互换。 */
    private static final int ORG_NAME_MAX = 128;
    private static final int ORG_TYPE_MAX = 16;
    private static final int ORG_PHONE_MAX = 32;
    private static final int ORG_EMAIL_MAX = 128;

    /**
     * 授权目录各列的宽度，取自 {@code 04_authz_policy.sql}。
     *
     * <p>{@code nxi_role.name} 与 {@code nxi_permission.name} 都是 128，与 {@code nxi_org.name} 同宽，
     * 但各自独立声明：改一张表的列宽不应连带另两张。编码列刻意没有常量，
     * 见 {@code applyRole} / {@code applyPermission}。</p>
     */
    private static final int AUTHZ_NAME_MAX = 128;
    private static final int AUTHZ_DESCRIPTION_MAX = 512;
    private static final int AUTHZ_RESOURCE_TYPE_MAX = 64;
    private static final int AUTHZ_RESOURCE_PATTERN_MAX = 255;
    private static final int AUTHZ_ACTION_MAX = 64;
    private static final int AUTHZ_CATEGORY_MAX = 64;

    /** 出站推送每批装配并下发的用户数，可被 {@code reverse_push_config.batchSize} 覆盖。 */
    private static final int DEFAULT_PUSH_BATCH_SIZE = 500;
    /**
     * batchSize 的上限，约束单条 UPSERT 的参数个数与失败重放代价。
     * {@code SourceConfigValidator.validatePushConfig} 在保存期按同一个数字拒绝，不在运行期截断。
     */
    public static final int MAX_PUSH_BATCH_SIZE = 2000;

    /** 明细里可能混入的凭据片段，一律打码。 */
    private static final Pattern SENSITIVE_IN_TEXT = Pattern.compile(
            "(?i)(password|passwd|secret|token|credential|authorization)([\"'\\s:=]+)[^\\s,\"'}]+");

    private final IdSourceMapper idSourceMapper;
    private final SyncJobMapper syncJobMapper;
    private final SyncLogMapper syncLogMapper;
    private final UserLinkMapper userLinkMapper;
    private final ConnectorRegistry connectorRegistry;
    private final FieldMapper fieldMapper;
    private final MatchKeyResolver matchKeyResolver;
    private final UserWritePort userWritePort;
    private final AuthorizationWritePort authorizationWritePort;
    private final UserDirectoryPort userDirectoryPort;
    private final DataCryptoService dataCryptoService;
    private final SyncLock syncLock;
    private final IdentityEventPublisher eventPublisher;
    private final AuditService auditService;
    private final SyncJobRunner syncJobRunner;
    private final OutboundUserSelector outboundUserSelector;
    private final OutboundUserAssembler outboundUserAssembler;
    private final OutboundObjectAssembler outboundObjectAssembler;
    private final SyncPushRetryService syncPushRetryService;

    /** 单条源用户的处理结果，试跑与明细日志都会用到。 */
    public record ApplyOutcome(String action, Long userId, String externalId, String objectName,
                               String matchedBy, boolean matched, String reason) {
    }

    /** 试跑结果。 */
    @Data
    @Builder
    public static class DryRunResult {
        private Long sourceId;
        private String sourceType;
        private String mode;
        private int readCount;
        private int wouldCreate;
        private int wouldUpdate;
        private int wouldSkip;
        private int wouldFail;
        private int orgCount;
        /**
         * 本轮读到的角色 / 权限点条数，与 {@code readCount} 分开报：三个授权查询都可选，
         * 合并计数无法区分「没配 roleQuery」与「配了但零匹配」，后者通常是列映射写错。
         */
        private int roleCount;
        private int permissionCount;
        private List<String> warnings;
        private List<Map<String, Object>> samples;
    }

    // ============================== 入口 ==============================

    /** 手动触发同步，返回任务 ID；实际执行在 {@code syncExecutor} 上异步进行。 */
    public Long startSync(Long sourceId, String mode) {
        return startSync(TenantContext.effectiveTenantId(), sourceId, mode, SyncConstants.TRIGGER_MANUAL, null, null);
    }

    /** 触发一次同步，方向取身份源自己的配置。 */
    public Long startSync(Long tenantId, Long sourceId, String mode, String triggerType, String operator) {
        return startSync(tenantId, sourceId, mode, triggerType, operator, null);
    }

    /**
     * 触发一次同步。
     *
     * @param tenantId    租户，隔离条件显式带上
     * @param sourceId    身份源
     * @param mode        FULL / INCREMENTAL；为空则取身份源的 sync_mode。出站阶段一律 FULL，
     *                    推送没有增量水位语义，每次推送 IAM 侧当前快照
     * @param triggerType MANUAL / SCHEDULE / WEBHOOK
     * @param operator    触发人，写入 {@code triggered_by}
     * @param direction   INBOUND / OUTBOUND / BIDIRECTIONAL；为空则按身份源配置的方向执行
     * @return 第一个阶段的 {@code nxi_sync_job.id}；{@code BIDIRECTIONAL} 会在入站阶段
     *         结束后由引擎自己补一条出站任务，调用方拿不到它的 ID
     */
    public Long startSync(Long tenantId, Long sourceId, String mode, String triggerType, String operator,
                          String direction) {
        IdSourceEntity source = requireSource(tenantId, sourceId);
        if (!SyncConstants.SOURCE_ACTIVE.equalsIgnoreCase(orDefault(source.getStatus(), SyncConstants.SOURCE_ACTIVE))) {
            throw new BizException(ErrorCode.OPERATION_NOT_ALLOWED, "身份源已停用，无法同步");
        }
        IdentitySourceConnector connector = connectorRegistry.require(source.getType());
        List<String> phases = resolvePhases(source, connector, direction);
        String firstPhase = phases.get(0);
        boolean outboundOnly = SyncConstants.DIRECTION_OUTBOUND.equals(firstPhase);
        String resolvedMode = outboundOnly ? SyncConstants.MODE_FULL : resolveMode(source, connector, mode);
        String actor = orDefault(operator, TenantContext.username());

        String token = syncLock.tryLock(sourceId, LOCK_TTL);
        if (token == null) {
            throw new BizException(ErrorCode.CONFLICT, "该身份源正在同步中，请稍后再试");
        }
        // 锁已由当前节点持有，仍为 RUNNING 的历史行必然已失联。定时（SyncScheduler）与 webhook
        // 触发不经过 SyncJobService 的前置收敛，这里是它们唯一的收敛入口。
        // 收敛失败不阻止同步：失联行只影响展示与删除拦截。
        try {
            reconcileStaleJobs(tenantId, sourceId);
        } catch (RuntimeException e) {
            log.warn("收敛失联同步任务失败 tenantId={} sourceId={}: {}", tenantId, sourceId, safeReason(e));
        }
        SyncJobEntity job;
        try {
            job = insertJob(source, firstPhase, resolvedMode, triggerType, actor);
        } catch (RuntimeException e) {
            syncLock.release(sourceId, token);
            throw e;
        }
        Long jobId = job.getId();
        syncLock.clearCancelled(jobId);
        publishAndAudit(source, jobId, IdentityEvents.SYNC_STARTED, "sync.started",
                AuditResult.SUCCESS, resolvedMode, job_trigger(triggerType), null, null);
        try {
            syncJobRunner.run(jobId, sourceId, token, phases.size() > 1);
        } catch (RuntimeException e) {
            syncLock.release(sourceId, token);
            failJob(jobId, "任务提交失败: " + safeReason(e));
            throw e;
        }
        return jobId;
    }

    /**
     * 把超过 {@link SyncConstants#JOB_STALE_TOLERANCE} 仍处于 RUNNING 的任务改判为 FAILED。
     *
     * <p>{@code kill -9}、OOM Killer、容器强制回收都不执行 {@code finally}：Redis 锁 30 分钟后过期，
     * 任务行仍停在 RUNNING，身份源详情的 {@code syncing} 恒为真并永久拦住删除操作。</p>
     *
     * <p>调用时机必须保证 RUNNING 行已无存活执行线程，否则会误判正在跑的长任务：
     * {@link #startSync} 在抢到锁之后调用；{@code SyncJobService} 在触发前调用，
     * 需先用 {@link SyncLock#isLocked} 排除锁仍存活的情况。</p>
     *
     * @return 被收敛的第一个任务 ID，没有则返回 {@code null}
     */
    public Long reconcileStaleJobs(Long tenantId, Long sourceId) {
        if (tenantId == null || sourceId == null) {
            return null;
        }
        LocalDateTime cutoff = LocalDateTime.now().minus(SyncConstants.JOB_STALE_TOLERANCE);
        List<SyncJobEntity> stale = syncJobMapper.selectList(new LambdaQueryWrapper<SyncJobEntity>()
                .eq(SyncJobEntity::getTenantId, tenantId)
                .eq(SyncJobEntity::getIdSourceId, sourceId)
                .eq(SyncJobEntity::getStatus, SyncConstants.JOB_RUNNING)
                .lt(SyncJobEntity::getStartedAt, cutoff)
                .orderByAsc(SyncJobEntity::getId));
        Long first = null;
        for (SyncJobEntity staleJob : stale) {
            LocalDateTime now = LocalDateTime.now();
            Long durationMs = staleJob.getStartedAt() == null ? null
                    : Duration.between(staleJob.getStartedAt(), now).toMillis();
            int affected = syncJobMapper.update(null, new LambdaUpdateWrapper<SyncJobEntity>()
                    .eq(SyncJobEntity::getId, staleJob.getId())
                    .eq(SyncJobEntity::getTenantId, tenantId)
                    .eq(SyncJobEntity::getStatus, SyncConstants.JOB_RUNNING)
                    .set(SyncJobEntity::getStatus, SyncConstants.JOB_FAILED)
                    .set(SyncJobEntity::getFinishedAt, now)
                    .set(SyncJobEntity::getDurationMs, durationMs)
                    .set(SyncJobEntity::getErrorMessage, truncate(
                            "任务状态失联：执行进程已退出（超过 " + SyncConstants.JOB_STALE_TOLERANCE.toMinutes()
                                    + " 分钟未结束且同步锁已过期），系统自动标记为失败", REASON_MAX)));
            if (affected == 0) {
                // 扫描与更新之间执行线程自己收尾了（或被取消）：终态已定，不能覆盖
                continue;
            }
            log.warn("[sync] 收敛失联的同步任务 tenantId={} jobId={} sourceId={} startedAt={}",
                    tenantId, staleJob.getId(), sourceId, staleJob.getStartedAt());
            if (first == null) {
                first = staleJob.getId();
            }
        }
        return first;
    }

    /**
     * 把「身份源配置的方向 × 本次请求的方向」解析成要执行的阶段序列。
     *
     * <p>请求方向为空即按配置执行（定时触发与旧调用方走这条路径）。请求方向与配置冲突时拒绝，
     * 不取交集：配置是管理员对该源的长期授权，单次请求不得放大它——把单向入站的源当出站推送，
     * 会把 IAM 数据写进未授权接收写入的系统。</p>
     */
    private List<String> resolvePhases(IdSourceEntity source, IdentitySourceConnector connector, String requested) {
        String configured = orDefault(source.getDirection(), SyncConstants.DIRECTION_INBOUND)
                .trim().toUpperCase(Locale.ROOT);
        if (!SyncConstants.DIRECTION_INBOUND.equals(configured)
                && !SyncConstants.DIRECTION_OUTBOUND.equals(configured)
                && !SyncConstants.DIRECTION_BIDIRECTIONAL.equals(configured)) {
            throw new BizException(ErrorCode.OPERATION_NOT_ALLOWED,
                    "身份源 " + source.getCode() + " 的方向值无法识别: " + source.getDirection()
                            + "，只允许 INBOUND / OUTBOUND / BIDIRECTIONAL");
        }
        String wanted = requested == null || requested.isBlank() ? configured
                : requested.trim().toUpperCase(Locale.ROOT);
        return switch (wanted) {
            case SyncConstants.DIRECTION_INBOUND -> {
                if (SyncConstants.DIRECTION_OUTBOUND.equals(configured)) {
                    throw new BizException(ErrorCode.OPERATION_NOT_ALLOWED,
                            "该身份源配置为单向输出（OUTBOUND），不支持入站拉取；"
                                    + "请把方向改成 BIDIRECTIONAL，或不指定 direction");
                }
                yield List.of(SyncConstants.DIRECTION_INBOUND);
            }
            case SyncConstants.DIRECTION_OUTBOUND -> {
                if (SyncConstants.DIRECTION_INBOUND.equals(configured)) {
                    throw new BizException(ErrorCode.OPERATION_NOT_ALLOWED,
                            "该身份源配置为单向入站（INBOUND），不支持反向推送；"
                                    + "请把方向改成 OUTBOUND 或 BIDIRECTIONAL 并开启反向推送");
                }
                requirePushCapability(source, connector);
                yield List.of(SyncConstants.DIRECTION_OUTBOUND);
            }
            case SyncConstants.DIRECTION_BIDIRECTIONAL -> {
                if (!SyncConstants.DIRECTION_BIDIRECTIONAL.equals(configured)) {
                    throw new BizException(ErrorCode.OPERATION_NOT_ALLOWED,
                            "该身份源配置为 " + configured + "，一次触发不能同时做入站与出站；"
                                    + "请把方向改成 BIDIRECTIONAL，或分别请求 direction=INBOUND / OUTBOUND");
                }
                requirePushCapability(source, connector);
                yield List.of(SyncConstants.DIRECTION_INBOUND, SyncConstants.DIRECTION_OUTBOUND);
            }
            default -> throw new BizException(ErrorCode.BAD_REQUEST,
                    "同步方向只允许 INBOUND / OUTBOUND / BIDIRECTIONAL，当前值: " + requested);
        };
    }

    /**
     * 出站阶段的前置条件。
     *
     * <p>{@code reversePushEnabled} 是写入外部系统的显式开关，与方向分开保存：方向表示该源可双向流动，
     * 开关表示当前允许写。缺这道判定时，只配方向未填推送目标的源会在运行期由连接器抛「配置不合法」。</p>
     */
    private void requirePushCapability(IdSourceEntity source, IdentitySourceConnector connector) {
        if (!connector.capabilities().push()) {
            throw new BizException(ErrorCode.OPERATION_NOT_ALLOWED,
                    source.getType() + " 连接器不支持反向推送，无法执行出站同步");
        }
        if (!isTrue(source.getReversePushEnabled(), false)) {
            throw new BizException(ErrorCode.OPERATION_NOT_ALLOWED,
                    "该身份源没有开启反向推送，出站同步无法执行；"
                            + "请在身份源配置里打开「反向推送」并填写推送目标");
        }
    }

    /** 建一条 RUNNING 状态的任务行，七个计数列一律从 0 起。 */
    private SyncJobEntity insertJob(IdSourceEntity source, String direction, String mode,
                                    String triggerType, String actor) {
        SyncJobEntity job = SyncJobEntity.builder()
                .tenantId(source.getTenantId())
                .idSourceId(source.getId())
                .direction(direction)
                .mode(mode)
                .triggerType(orDefault(triggerType, SyncConstants.TRIGGER_MANUAL))
                .status(SyncConstants.JOB_RUNNING)
                .totalCount(0)
                .createdCount(0)
                .updatedCount(0)
                .disabledCount(0)
                .deletedCount(0)
                .skippedCount(0)
                .failedCount(0)
                .startedAt(LocalDateTime.now())
                .triggeredBy(truncate(actor, OPERATOR_MAX))
                .build();
        syncJobMapper.insert(job);
        return job;
    }

    /**
     * 取消一个仍在运行的任务。
     *
     * <p>两步：
     * <ol>
     *   <li>把 {@code nxi_sync_job.status} 直接改判为 {@code CANCELLED}。只写 Redis 信号时，
     *       worker 已不在（进程回收、任务提交失败、或飞书 {@code pullFull} 内部数千次 HTTP
     *       尚未回到页边界）就没有消费者，任务会一直停在「执行中」；</li>
     *   <li>再写 Redis 取消信号，存活的 worker 在下一个页边界退出并停止写入。</li>
     * </ol>
     *
     * <p>条件带 {@code status = RUNNING}：worker 可能已先写入 SUCCESS/FAILED，终态不可覆盖。</p>
     */
    public void cancel(Long tenantId, Long jobId) {
        SyncJobEntity job = requireJob(tenantId, jobId);
        if (!SyncConstants.JOB_RUNNING.equalsIgnoreCase(job.getStatus())) {
            throw new BizException(ErrorCode.OPERATION_NOT_ALLOWED, "任务已结束，无法取消");
        }
        LocalDateTime now = LocalDateTime.now();
        Long durationMs = job.getStartedAt() == null ? null : Duration.between(job.getStartedAt(), now).toMillis();
        int affected = syncJobMapper.update(null, new LambdaUpdateWrapper<SyncJobEntity>()
                .eq(SyncJobEntity::getId, jobId)
                .eq(SyncJobEntity::getTenantId, tenantId)
                .eq(SyncJobEntity::getStatus, SyncConstants.JOB_RUNNING)
                .set(SyncJobEntity::getStatus, SyncConstants.JOB_CANCELLED)
                .set(SyncJobEntity::getFinishedAt, now)
                .set(SyncJobEntity::getDurationMs, durationMs)
                .set(SyncJobEntity::getErrorMessage, "管理员取消：已停止继续拉取/推送，正在等待执行线程在下一个页边界退出"));
        if (affected == 0) {
            throw new BizException(ErrorCode.OPERATION_NOT_ALLOWED, "任务已结束，无法取消");
        }
        syncLock.markCancelled(jobId, CANCEL_TTL);
        log.info("同步任务已置为取消 jobId={} sourceId={}", jobId, job.getIdSourceId());
    }

    /**
     * 试跑：完整执行拉取 + 字段映射 + 匹配键解析，不写任何业务数据，用于校验字段映射配置。
     */
    public DryRunResult dryRun(Long tenantId, Long sourceId) {
        IdSourceEntity source = requireSource(tenantId, sourceId);
        IdentitySourceConnector connector = connectorRegistry.require(source.getType());
        SourceConfig cfg = toSourceConfig(source);
        String mode = resolveMode(source, connector, null);
        SyncRunContext ctx = newContext(null, source, cfg, orDefault(TenantContext.username(), "dry-run"));
        ctx.setDryRun(true);
        ctx.setDeletionDetection(false);

        // 试跑与实跑共用同一把源级锁：连接器会话按 sourceId 存活（LDAP cookie / DB 结果集），
        // 不持锁会与运行中的任务共用同一条分页会话，双方翻页都会错乱。锁被占用即 CONFLICT。
        String lockToken = syncLock.tryLock(sourceId, LOCK_TTL);
        if (lockToken == null) {
            throw new BizException(ErrorCode.CONFLICT, "该身份源正在同步中，请稍后再试");
        }
        try {
            Instant since = SyncConstants.MODE_INCREMENTAL.equals(mode) ? parseWatermark(cfg.getWatermark()) : null;
            PullCursor cursor = PullCursor.first(cfg.intVal("pageSize", 100));
            List<Map<String, Object>> samples = new ArrayList<>();
            List<String> warnings = new ArrayList<>();
            int maxPages = Math.max(1, cfg.intVal("dryRunPages", 3));
            for (int loop = 0; loop < maxPages; loop++) {
                PullResult result = since == null
                        ? connector.pullFull(cfg, cursor)
                        : connector.pullIncremental(cfg, since, cursor);
                ctx.getCounters().addTotal(result.getReadCount());
                if (connector.capabilities().org() && ctx.syncs(SyncConstants.OBJECT_ORG)) {
                    applyOrgs(ctx, result.safeOrgs());
                }
                // 必须排在 applyOrgs 之后、用户循环之前：合并要拿本轮落地的组织 ID 去校验关系行的组织侧，
                // 而合并结果又要被 applyUser 读到
                if (connector.capabilities().org() && ctx.syncs(SyncConstants.OBJECT_USER_ORG)) {
                    warnings.addAll(mergeUserOrgRelations(ctx, result));
                }
                if (connector.capabilities().authorization()
                        && (ctx.syncs(SyncConstants.OBJECT_PERMISSION)
                        || ctx.syncs(SyncConstants.OBJECT_ROLE)
                        || ctx.syncs(SyncConstants.OBJECT_ROLE_PERMISSION))) {
                    warnings.addAll(applyAuthorizations(ctx, result));
                }
                for (SourceUser user : result.safeUsers()) {
                    if (ctx.syncs(SyncConstants.OBJECT_USER)) {
                        ApplyOutcome outcome = applyUser(ctx, user);
                        if (outcome != null && samples.size() < DRY_RUN_SAMPLES) {
                            samples.add(sampleOf(user, outcome));
                        }
                        if (outcome != null && SyncConstants.ACTION_FAIL.equals(outcome.action())) {
                            warnings.add(user.label() + ": " + outcome.reason());
                        }
                    } else if (ctx.syncs(SyncConstants.OBJECT_USER_ORG)) {
                        applyUserOrgMembershipOnly(ctx, user);
                    }
                }
                if (loop + 1 >= maxPages && result.isHasMore()) {
                    warnings.add("仅试跑了前 " + maxPages + " 页，源系统还有更多数据");
                }
                cursor = result.getCursor() == null ? cursor : result.getCursor();
                if (!result.isHasMore()) {
                    break;
                }
                syncLock.renew(sourceId, lockToken, LOCK_TTL);
            }
            SyncCounters counters = ctx.getCounters();
            return DryRunResult.builder()
                    .sourceId(sourceId)
                    .sourceType(source.getType())
                    .mode(mode)
                    .readCount(counters.getTotal())
                    .wouldCreate(counters.getCreated())
                    .wouldUpdate(counters.getUpdated())
                    .wouldSkip(counters.getSkipped())
                    .wouldFail(counters.getFailed())
                    .orgCount(ctx.getOrgIdByExternalId().size())
                    .roleCount(ctx.getRoleIdByExternalId().size())
                    .permissionCount(ctx.getPermissionIdByExternalId().size())
                    .warnings(warnings)
                    .samples(samples)
                    .build();
        } finally {
            syncLock.release(sourceId, lockToken);
        }
    }

    // ============================== 异步执行体 ==============================

    /**
     * 由 {@link SyncJobRunner} 在 {@code syncExecutor} 线程上调用。
     * 无论成功失败，最后都要用 Lua 比对释放同步锁。
     *
     * <p>{@code sourceId} 由调用方传入而非从任务行读取：任务行缺失时仍能释放 Redis 锁，
     * 否则早退会把锁留到 30 分钟 TTL 到期，期间所有重试都得到 CONFLICT。</p>
     *
     * @param thenOutbound 入站阶段结束后是否接着跑出站阶段（{@code BIDIRECTIONAL} 一次触发）。
     *                     出站阶段自己建任务行、自己收尾，因此它的失败不会回写已经定稿的入站任务。
     */
    public void executeJob(Long jobId, Long sourceId, String lockToken, boolean thenOutbound) {
        SyncJobEntity job = syncJobMapper.selectById(jobId);
        if (job == null) {
            // 行不存在就没有状态可写，但锁是一定要放的（同理：不能把取消信号留在这里）
            log.warn("同步任务不存在，释放同步锁 jobId={} sourceId={}", jobId, sourceId);
            syncLock.release(sourceId, lockToken);
            syncLock.clearCancelled(jobId);
            return;
        }
        Long jobSourceId = job.getIdSourceId();
        try {
            TenantContext.runAs(job.getTenantId(), false, () -> {
                if (SyncConstants.DIRECTION_OUTBOUND.equalsIgnoreCase(job.getDirection())) {
                    runOutbound(job, lockToken);
                } else {
                    runInbound(job, lockToken);
                    if (thenOutbound) {
                        runOutboundPhase(job, lockToken);
                    }
                }
                return null;
            });
        } catch (RuntimeException | Error e) {
            log.error("同步任务异常终止 jobId={} sourceId={}: {}", jobId, jobSourceId, safeReason(e), e);
            failJob(jobId, safeReason(e));
            IdSourceEntity source = findSource(job.getTenantId(), jobSourceId);
            if (source != null) {
                publishAndAudit(source, jobId, IdentityEvents.SYNC_FAILED, "sync.failed", AuditResult.FAILURE,
                        job.getMode(), job.getTriggerType(), safeReason(e), null);
            }
        } finally {
            syncLock.release(jobSourceId, lockToken);
            syncLock.clearCancelled(jobId);
        }
    }

    private void runInbound(SyncJobEntity job, String lockToken) {
        Long tenantId = job.getTenantId();
        Long sourceId = job.getIdSourceId();
        IdSourceEntity source = requireSource(tenantId, sourceId);
        IdentitySourceConnector connector = connectorRegistry.require(source.getType());
        SourceConfig cfg = toSourceConfig(source);
        SyncRunContext ctx = newContext(job, source, cfg, orDefault(job.getTriggeredBy(), "system"));

        boolean incremental = SyncConstants.MODE_INCREMENTAL.equalsIgnoreCase(job.getMode());
        Instant since = incremental ? parseWatermark(cfg.getWatermark()) : null;
        if (incremental && since == null) {
            log.info("身份源 {} 无增量水位，本次退化为全量同步", sourceId);
            incremental = false;
        }
        ctx.setDeletionDetection(!incremental && ctx.syncs(SyncConstants.OBJECT_USER));
        ctx.setIncremental(incremental);

        long startedAt = System.currentTimeMillis();
        PullCursor cursor = PullCursor.first(cfg.intVal("pageSize", 100));
        String watermark = cfg.getWatermark();
        boolean cancelled = false;
        // 源侧是否真的枚举完毕：未读完的轮次（取消、翻页超限、中途异常、maxRecords 截断）既不能做
        // 「不存在」判定，也不能推进增量水位——水位承诺「此前的人已全部读过」，半路水位会让下一轮
        // 增量跳过未读到的那批人，直到他们下次被修改才有机会同步。
        boolean completed = false;
        // 任一轮命中 maxRecords 截断即置位：连接器仍报 hasMore=false 收尾翻页，但源侧未读完，
        // 用户与组织的删除检测都必须跳过，否则会停用仍在源里的用户 / 整棵组织树。
        boolean truncated = false;
        String fatal = null;

        try {
            for (int loop = 0; loop < MAX_PAGE_LOOPS; loop++) {
                if (syncLock.isCancelled(job.getId())) {
                    cancelled = true;
                    break;
                }
                PullResult result = incremental
                        ? connector.pullIncremental(cfg, since, cursor)
                        : connector.pullFull(cfg, cursor);
                ctx.getCounters().addTotal(result.getReadCount());
                truncated |= result.isTruncated();
                if (result.getWatermark() != null && !result.getWatermark().isBlank()) {
                    watermark = result.getWatermark();
                }
                if (connector.capabilities().org() && ctx.syncs(SyncConstants.OBJECT_ORG)) {
                    applyOrgs(ctx, result.safeOrgs());
                }
                // 同 dryRun：排在组织之后、用户之前。实跑时告警已由它自己落成一条汇总明细
                if (connector.capabilities().org() && ctx.syncs(SyncConstants.OBJECT_USER_ORG)) {
                    mergeUserOrgRelations(ctx, result);
                }
                if (connector.capabilities().authorization()
                        && (ctx.syncs(SyncConstants.OBJECT_PERMISSION)
                        || ctx.syncs(SyncConstants.OBJECT_ROLE)
                        || ctx.syncs(SyncConstants.OBJECT_ROLE_PERMISSION))) {
                    // 实跑时警告已由 applyAuthorizations 落成一条汇总明细，这里不需要再接返回值
                    applyAuthorizations(ctx, result);
                }
                for (SourceUser user : result.safeUsers()) {
                    if (ctx.syncs(SyncConstants.OBJECT_USER)) {
                        applyUser(ctx, user);
                    } else if (ctx.syncs(SyncConstants.OBJECT_USER_ORG)) {
                        // 只勾了 USER_ORG：不碰用户其余列，只把归属挂到已存在的用户上
                        applyUserOrgMembershipOnly(ctx, user);
                    }
                }
                persistProgress(job, ctx);
                cursor = result.getCursor() == null ? cursor : result.getCursor();
                if (!result.isHasMore()) {
                    completed = true;
                    break;
                }
                syncLock.renew(sourceId, lockToken, LOCK_TTL);
                if (loop + 1 >= MAX_PAGE_LOOPS) {
                    log.warn("身份源 {} 翻页超过 {} 轮上限，提前结束", sourceId, MAX_PAGE_LOOPS);
                }
            }
            if (truncated && completed && !cancelled) {
                log.warn("身份源 {} 本轮命中 maxRecords 截断，源侧未枚举完，跳过用户与组织删除检测并暂不推进水位", sourceId);
            }
            if (!cancelled && completed && !truncated && ctx.isDeletionDetection()) {
                handleDeletions(ctx);
            }
            // 组织删除检测：与用户侧同样要求源侧枚举完整（翻页超限、取消、maxRecords 截断都会留下
            // 半份枚举，据此判定「不存在」会停用仍在源里的用户 / 整棵组织树），但判据不共用：
            // 用户侧的「全量且勾了 USER」已折在 ctx.isDeletionDetection() 里，
            // 组织侧要额外确认连接器能拉组织、本站勾了 ORG。
            if (!cancelled && completed && !truncated && !ctx.isIncremental()
                    && connector.capabilities().org() && ctx.syncs(SyncConstants.OBJECT_ORG)) {
                handleOrgDeletions(ctx);
            }
        } catch (RuntimeException e) {
            fatal = safeReason(e);
            boolean connectorFatal = e instanceof com.nexusiam.sync.connector.ConnectorException ce && ce.isFatal();
            log.error("同步任务失败 jobId={} sourceId={} fatal={}: {}", job.getId(), sourceId, connectorFatal, fatal);
            if (!connectorFatal) {
                // 非致命错误也终止本轮，但保留已完成的计数与水位
                log.warn("非致命错误导致本轮同步提前结束 jobId={}", job.getId());
            }
        }

        String status;
        if (cancelled) {
            status = SyncConstants.JOB_CANCELLED;
        } else if (fatal != null) {
            status = SyncConstants.JOB_FAILED;
        } else if (ctx.getCounters().hasFailures()) {
            status = SyncConstants.JOB_PARTIAL;
        } else {
            status = SyncConstants.JOB_SUCCESS;
        }
        finishJob(job, source, ctx, status, fatal, completed && !truncated ? watermark : null,
                System.currentTimeMillis() - startedAt, false);
    }

    /**
     * {@code BIDIRECTIONAL} 的第二阶段：在入站阶段已持有的那把锁里接着跑一条出站任务。
     *
     * <p>不另起 {@code syncLock.tryLock}——锁按 sourceId 加，第二次申请必然与自己冲突。
     * 也不重新提交到 {@code syncExecutor}，否则出站阶段会与入站阶段的锁释放竞争。</p>
     *
     * <p>本方法<b>不向外抛异常</b>：入站任务此刻已由 {@link #finishJob} 定稿，异常若冒到
     * {@link #executeJob} 的 catch，会对入站任务再写一次 {@code FAILED}，把成功的拉取标成失败。</p>
     */
    private void runOutboundPhase(SyncJobEntity inboundJob, String lockToken) {
        Long sourceId = inboundJob.getIdSourceId();
        if (syncLock.isCancelled(inboundJob.getId())) {
            log.info("入站阶段已被取消，出站推送不再执行 inboundJobId={} sourceId={}",
                    inboundJob.getId(), sourceId);
            return;
        }
        IdSourceEntity source = findSource(inboundJob.getTenantId(), sourceId);
        if (source == null) {
            log.warn("入站阶段结束后身份源已不存在，跳过出站推送 sourceId={}", sourceId);
            return;
        }
        SyncJobEntity outboundJob;
        try {
            // 出站没有增量水位语义：每次推送 IAM 侧当前快照，一律记 FULL
            outboundJob = insertJob(source, SyncConstants.DIRECTION_OUTBOUND, SyncConstants.MODE_FULL,
                    inboundJob.getTriggerType(), inboundJob.getTriggeredBy());
        } catch (RuntimeException e) {
            log.error("创建出站同步任务失败 sourceId={}: {}", sourceId, safeReason(e), e);
            return;
        }
        Long outboundJobId = outboundJob.getId();
        syncLock.clearCancelled(outboundJobId);
        publishAndAudit(source, outboundJobId, IdentityEvents.SYNC_STARTED, "sync.started",
                AuditResult.SUCCESS, SyncConstants.MODE_FULL, job_trigger(inboundJob.getTriggerType()), null, null);
        try {
            runOutbound(outboundJob, lockToken);
        } catch (RuntimeException | Error e) {
            log.error("出站同步任务异常终止 jobId={} sourceId={}: {}",
                    outboundJobId, sourceId, safeReason(e), e);
            failJob(outboundJobId, safeReason(e));
            publishAndAudit(source, outboundJobId, IdentityEvents.SYNC_FAILED, "sync.failed", AuditResult.FAILURE,
                    SyncConstants.MODE_FULL, job_trigger(inboundJob.getTriggerType()), safeReason(e), null);
        } finally {
            syncLock.clearCancelled(outboundJobId);
        }
    }

    /**
     * 用户之外的出站阶段执行顺序。
     *
     * <p>先主体后关系：目标表可能带外键，关系行引用的用户/组织/角色/权限点必须先存在。
     * 组织排在用户之前（{@link #runOutbound} 里单独处理），因为用户组织关系同时引用两侧。</p>
     */
    private static final List<String> OUTBOUND_OBJECT_ORDER_AFTER_USER = List.of(
            SyncConstants.OBJECT_USER_ORG, SyncConstants.OBJECT_ROLE,
            SyncConstants.OBJECT_PERMISSION, SyncConstants.OBJECT_ROLE_PERMISSION);

    /**
     * 出站推送：把 IAM 侧的六类对象写回外部系统。
     *
     * <p>阶段集合由 {@link IdentitySourceConnector#pushableObjectTypes} 决定，它回答
     * 「<b>这份配置</b>能不能写这一类」：只配了用户表时其余五类整个跳过，
     * 而不是执行后因找不到表名把任务判成 FAILED。</p>
     *
     * <p>计数口径（与入站共用同一组列，语义按方向解释，六类对象合并统计）：</p>
     * <ul>
     *   <li>{@code total_count} = 本轮尝试推送的对象总数；</li>
     *   <li>{@code updated_count} = 推送成功数。出站不在 IAM 侧建行，所以成功一律记 updated；</li>
     *   <li>{@code failed_count} / {@code skipped_count} = 与入站同义；</li>
     *   <li>{@code created_count} / {@code deleted_count} / {@code disabled_count} 恒为 0：
     *       IAM 侧没有增删改，填值会被误读为「推送删了 N 个用户」。</li>
     * </ul>
     *
     * <p>对象类型不进计数列（DDL 未按类型分列），列表只显示合计；构成见同步明细的 {@code object_type}。</p>
     *
     * <p>不做删除检测、不推水位：{@link #finishJob} 的 watermark 传 {@code null}，
     * {@code persistWatermark} 对空值直接返回，出站阶段不会动入站的增量水位。</p>
     */
    private void runOutbound(SyncJobEntity job, String lockToken) {
        Long tenantId = job.getTenantId();
        Long sourceId = job.getIdSourceId();
        IdSourceEntity source = requireSource(tenantId, sourceId);
        IdentitySourceConnector connector = connectorRegistry.require(source.getType());
        // 触发时的校验可能已过期（管理员改了方向、换了类型、关了开关），重查一遍：
        // 「什么都不推」的 SUCCESS 会掩盖配置错误，必须判 FAILED
        requirePushCapability(source, connector);
        SourceConfig cfg = toSourceConfig(source);
        SyncRunContext ctx = newContext(job, source, cfg, orDefault(job.getTriggeredBy(), "system"));
        ctx.setDeletionDetection(false);
        Set<String> pushable = new LinkedHashSet<>(connector.pushableObjectTypes(cfg));
        // 出站阶段同样受数据分类过滤：取「这份配置可写」与「本轮勾选」的交集。
        // 分类为空 = 全跑，交集即可写集本身。
        pushable.removeIf(objectType -> !ctx.syncs(objectType));

        long startedAt = System.currentTimeMillis();
        boolean cancelled = false;
        String fatal = null;
        try {
            OutboundUserSelector.Selection selection = outboundUserSelector.select(source, cfg);
            log.info("出站推送开始 jobId={} sourceId={} scope={} 命中用户 {} 个 可写对象={}",
                    job.getId(), sourceId, selection.scope(), selection.size(), pushable);
            if (selection.truncated()) {
                ctx.getCounters().incSkipped();
                // 真实命中数由 OutboundUserSelector 记在 warn 日志里；Selection 只带截断后的数量
                writeLog(ctx, SyncConstants.ACTION_SKIP, SyncConstants.OBJECT_USER, null, null, null,
                        "推送范围 " + selection.scope() + " 命中的用户数超过单次上限 " + selection.size()
                                + "，本次只推送了前面这部分，请缩小范围或调大 reversePushConfig.maxUsers", null);
            }
            int batchSize = Math.min(MAX_PUSH_BATCH_SIZE,
                    Math.max(1, cfg.pushInt("batchSize", DEFAULT_PUSH_BATCH_SIZE)));
            List<Long> userIds = selection.userIds();

            if (pushable.contains(SyncConstants.OBJECT_ORG)) {
                cancelled = pushObjectPhase(ctx, job, lockToken, connector, cfg, source,
                        SyncConstants.OBJECT_ORG, null, batchSize);
            }
            if (!cancelled && pushable.contains(SyncConstants.OBJECT_USER)) {
                for (int from = 0; from < userIds.size(); from += batchSize) {
                    if (syncLock.isCancelled(job.getId())) {
                        cancelled = true;
                        break;
                    }
                    List<Long> chunk = userIds.subList(from, Math.min(from + batchSize, userIds.size()));
                    List<OutboundUser> batch = outboundUserAssembler.assemble(source, chunk);
                    ctx.getCounters().addTotal(batch.size());
                    if (!batch.isEmpty()) {
                        applyPushFailures(ctx, batch, connector.pushUsers(cfg, batch));
                    }
                    persistProgress(job, ctx);
                    syncLock.renew(sourceId, lockToken, LOCK_TTL);
                }
            }
            for (String objectType : OUTBOUND_OBJECT_ORDER_AFTER_USER) {
                if (cancelled || !pushable.contains(objectType)) {
                    continue;
                }
                cancelled = pushObjectPhase(ctx, job, lockToken, connector, cfg, source,
                        objectType, userIds, batchSize);
            }
        } catch (RuntimeException e) {
            fatal = safeReason(e);
            log.error("出站同步任务失败 jobId={} sourceId={}: {}", job.getId(), sourceId, fatal);
        }

        String status;
        if (cancelled) {
            status = SyncConstants.JOB_CANCELLED;
        } else if (fatal != null) {
            status = SyncConstants.JOB_FAILED;
        } else if (ctx.getCounters().hasFailures()) {
            status = SyncConstants.JOB_PARTIAL;
        } else {
            status = SyncConstants.JOB_SUCCESS;
        }
        finishJob(job, source, ctx, status, fatal, null, System.currentTimeMillis() - startedAt,
                SyncConstants.DIRECTION_BIDIRECTIONAL.equalsIgnoreCase(source.getDirection()));
    }

    /**
     * 一类非用户对象的出站阶段：装配 → 按批下发 → 计数与明细。
     *
     * @param userIds 用户推送范围命中的用户 ID，只有 USER_ORG 用得上：关系行必须跟着用户范围走，
     *                否则一个只推了部分用户的身份源会把全租户的部门归属写进客户方的表
     * @return 是否被取消；取消后调用方不再跑后续阶段
     */
    private boolean pushObjectPhase(SyncRunContext ctx, SyncJobEntity job, String lockToken,
                                    IdentitySourceConnector connector, SourceConfig cfg,
                                    IdSourceEntity source, String objectType, List<Long> userIds,
                                    int batchSize) {
        OutboundObjectAssembler.Assembled assembled =
                outboundObjectAssembler.assemble(source, cfg, objectType, userIds);
        String label = OutboundFields.labelOf(objectType);
        if (assembled.truncated()) {
            ctx.getCounters().incSkipped();
            // 真实命中数由装配器记在 warn 里，Assembled 只带截断后的数量
            writeLog(ctx, SyncConstants.ACTION_SKIP, objectType, null, null, label,
                    label + "的行数超过单次上限 " + assembled.size()
                            + "，本次只推送了前面这部分，请缩小范围或调大 reversePushConfig.maxObjects", null);
        }
        if (assembled.skipped() > 0) {
            ctx.getCounters().addSkipped(assembled.skipped());
            writeLog(ctx, SyncConstants.ACTION_SKIP, objectType, null, null, label,
                    label + "有 " + assembled.skipped() + " 行的两端解析不出对应对象"
                            + "（已删除，或不属于本身份源的应用命名空间），已跳过", null);
        }
        log.info("出站推送 {} 阶段 jobId={} sourceId={} 装配 {} 条（截断={}，跳过={}）",
                label, job.getId(), source.getId(), assembled.size(), assembled.truncated(),
                assembled.skipped());

        List<OutboundObject> objects = assembled.objects();
        for (int from = 0; from < objects.size(); from += batchSize) {
            if (syncLock.isCancelled(job.getId())) {
                return true;
            }
            List<OutboundObject> batch = objects.subList(from, Math.min(from + batchSize, objects.size()));
            ctx.getCounters().addTotal(batch.size());
            applyObjectPushFailures(ctx, objectType, batch, connector.pushObjects(cfg, objectType, batch));
            persistProgress(job, ctx);
            syncLock.renew(source.getId(), lockToken, LOCK_TTL);
        }
        return false;
    }

    /**
     * 一批推送结果落到计数与明细：不在失败表里的即成功。键是批次下标，见 SPI 契约。
     *
     * <p>失败行同时入 {@code nxi_sync_push_delivery} 重试台账，否则下游临时故障后没有路径重推这一行。
     * <b>致命错误走不到这里</b>：SPI 对 fatal 的 {@code ConnectorException} 直接重抛，整批在调用点中断，
     * 因此这里只会收到单行级失败。连接失败、凭据失效不可通过重试恢复，入队只会让调度器反复请求同一个坏端点。</p>
     */
    private void applyObjectPushFailures(SyncRunContext ctx, String objectType,
                                         List<OutboundObject> batch, Map<Integer, String> failures) {
        for (int i = 0; i < batch.size(); i++) {
            String reason = failures.get(i);
            if (reason == null) {
                ctx.getCounters().incUpdated();
                continue;
            }
            ctx.getCounters().incFailed();
            OutboundObject object = batch.get(i);
            Object externalId = object.value("externalId");
            writeLog(ctx, SyncConstants.ACTION_FAIL, objectType, null,
                    externalId == null ? null : String.valueOf(externalId),
                    OutboundFields.displayName(object), reason, null);
            syncPushRetryService.enqueueObject(ctx, objectType, object, reason);
        }
    }

    /**
     * 一批推送结果落到计数与明细：不在失败表里的即成功。失败行入重试台账，理由同
     * {@link #applyObjectPushFailures}：只收到单行级失败，致命错误在调用点已中断整批。
     */
    private void applyPushFailures(SyncRunContext ctx, List<OutboundUser> batch, Map<Long, String> failures) {
        for (OutboundUser user : batch) {
            String reason = failures.get(user.getUserId());
            if (reason == null) {
                ctx.getCounters().incUpdated();
                continue;
            }
            ctx.getCounters().incFailed();
            writeLog(ctx, SyncConstants.ACTION_FAIL, SyncConstants.OBJECT_USER, user.getUserId(),
                    user.getExternalId(), orDefault(user.getDisplayName(), user.getUsername()), reason, null);
            syncPushRetryService.enqueueUser(ctx, user, reason);
        }
    }

    // ============================== 组织 ==============================

    /** 先按父子关系拓扑排序，保证父组织先落库、子组织能拿到父 ID。 */
    void applyOrgs(SyncRunContext ctx, List<SourceOrg> orgs) {
        if (orgs == null || orgs.isEmpty()) {
            return;
        }
        for (SourceOrg org : topoSort(orgs)) {
            applyOrg(ctx, org);
        }
    }

    private void applyOrg(SyncRunContext ctx, SourceOrg org) {
        String externalId = org.getExternalId();
        // 打点在写库之前：upsert 失败的组织仍算「本轮见过」，否则临时写库失败会在收尾时
        // 被判成「源侧已删除」，下一轮全量把它停用
        ctx.markOrgSeen(externalId);
        if (externalId == null || externalId.isBlank()) {
            ctx.getCounters().incSkipped();
            writeLog(ctx, SyncConstants.ACTION_SKIP, SyncConstants.OBJECT_ORG, null, null,
                    org.getName(), "组织缺少外部标识", null);
            return;
        }
        Long parentId = orgParentId(ctx, org);
        String code = orDefault(org.getCode(), externalId);
        OrgUpsertRequest request = OrgUpsertRequest.builder()
                .tenantId(ctx.getTenantId())
                .code(truncate(code, CODE_MAX))
                .name(truncate(orDefault(org.getName(), code), ORG_NAME_MAX))
                .parentId(parentId)
                .type(truncate(org.getType(), ORG_TYPE_MAX))
                .sortNo(org.getSortNo())
                .phone(truncate(org.getPhone(), ORG_PHONE_MAX))
                .email(truncate(org.getEmail(), ORG_EMAIL_MAX))
                .idSourceId(ctx.getSourceId())
                .externalId(truncate(externalId, EXTERNAL_ID_MAX))
                .operator(ctx.getOperator())
                .build();
        if (ctx.isDryRun()) {
            ctx.getOrgIdByExternalId().computeIfAbsent(externalId,
                    key -> -(long) (ctx.getOrgIdByExternalId().size() + 1));
            ctx.getOrgNameByExternalId().put(externalId, org.getName());
            ctx.getOrgExternalIdByCode().putIfAbsent(code, externalId);
            return;
        }
        try {
            SyncContext.begin(ctx.getSourceId(), ctx.getJobId(), SyncConstants.DIRECTION_INBOUND);
            Long orgId = userWritePort.createOrUpdateOrg(request);
            if (orgId != null) {
                ctx.getOrgIdByExternalId().put(externalId, orgId);
                ctx.getOrgNameByExternalId().put(externalId, org.getName());
                ctx.getOrgExternalIdByCode().putIfAbsent(code, externalId);
                // DDL 未提供组织专属计数列，组织 upsert 统一计入 updated_count
                ctx.getCounters().incOrgUpdated();
            }
        } catch (RuntimeException e) {
            ctx.getCounters().incFailed();
            writeLog(ctx, SyncConstants.ACTION_FAIL, SyncConstants.OBJECT_ORG, null, externalId,
                    org.getName(), safeReason(e), null);
            log.warn("同步组织失败 sourceId={} externalId={}: {}", ctx.getSourceId(), externalId, safeReason(e));
        } finally {
            SyncContext.end();
        }
    }

    /**
     * 一个源组织在 IAM 里的父组织。
     *
     * <p>兜底顺序：显式父级（本轮已落地的组织） → {@code targetOrgId} → 租户根组织。</p>
     *
     * <p>最后一档不可省：源系统的顶级组织（如飞书根部门 {@code "0"} 下的第一层部门）若传 {@code null}，
     * {@code OrgService.upsertFromSource} 会归成 {@code parent_id = 0}，同步出的部门与引导创建的
     * 根组织（{@code code = ROOT}）平级，形成两棵组织树。挂到根组织下才与
     * {@code SourceConfig.targetOrgId} 的口径一致（空 = 租户根组织）。</p>
     *
     * <p>两个兜底都为空（租户无根组织）时返回 {@code null}，由 {@code OrgService} 用自己的默认值。
     * 父级标识在本轮解析不出时也回落到这一档：已落地的部门归到根组织，而不是变成顶级组织。</p>
     */
    private Long orgParentId(SyncRunContext ctx, SourceOrg org) {
        String parentExternalId = org.getParentExternalId();
        boolean topLevel = parentExternalId == null || parentExternalId.isBlank();
        return orgParentId(ctx.getTargetOrgId(), ctx.getRootOrgId(), topLevel,
                topLevel ? null : ctx.orgIdOf(parentExternalId));
    }

    /**
     * 父级兜底的纯函数形式，供单测直接驱动。
     *
     * @param topLevel            源组织自己就是顶级（没有 {@code parentExternalId}）
     * @param resolvedParentId    {@code parentExternalId} 在本轮已落地组织里的解析结果，解不出为 {@code null}
     */
    static Long orgParentId(Long targetOrgId, Long rootOrgId, boolean topLevel, Long resolvedParentId) {
        if (!topLevel && resolvedParentId != null) {
            return resolvedParentId;
        }
        return targetOrgId != null ? targetOrgId : rootOrgId;
    }

    /** Kahn 拓扑排序；父子成环时按原始顺序补齐并告警，父链接退化为 target_org_id。 */
    List<SourceOrg> topoSort(List<SourceOrg> orgs) {
        Map<String, SourceOrg> byId = new LinkedHashMap<>();
        for (SourceOrg org : orgs) {
            if (org != null && org.getExternalId() != null && !org.getExternalId().isBlank()) {
                byId.putIfAbsent(org.getExternalId().trim(), org);
            }
        }
        Map<String, Integer> indegree = new LinkedHashMap<>();
        Map<String, List<String>> children = new LinkedHashMap<>();
        byId.keySet().forEach(id -> {
            indegree.put(id, 0);
            children.put(id, new ArrayList<>());
        });
        byId.forEach((id, org) -> {
            String parent = org.getParentExternalId() == null ? null : org.getParentExternalId().trim();
            if (parent != null && !parent.equals(id) && byId.containsKey(parent)) {
                indegree.merge(id, 1, Integer::sum);
                children.get(parent).add(id);
            }
        });
        Deque<String> ready = new ArrayDeque<>();
        indegree.forEach((id, degree) -> {
            if (degree == 0) {
                ready.add(id);
            }
        });
        List<SourceOrg> sorted = new ArrayList<>(byId.size());
        Set<String> emitted = new LinkedHashSet<>();
        while (!ready.isEmpty()) {
            String id = ready.poll();
            if (emitted.add(id)) {
                sorted.add(byId.get(id));
            }
            for (String child : children.get(id)) {
                if (indegree.merge(child, -1, Integer::sum) <= 0) {
                    ready.add(child);
                }
            }
        }
        if (sorted.size() < byId.size()) {
            log.warn("组织层级存在环，{} 个节点按原始顺序补齐", byId.size() - sorted.size());
            byId.forEach((id, org) -> {
                if (emitted.add(id)) {
                    sorted.add(org);
                }
            });
        }
        return sorted;
    }

    // ============================== 授权主数据 ==============================

    /**
     * 落地角色、权限点与角色权限关系，返回本轮需要报告的告警文本。
     *
     * <p>顺序是<b>权限点 → 角色 → 关系</b>：关系两端都要先解析成 IAM 主键，角色与权限点之间没有依赖。
     * 整体放在组织之后、用户之前，让「用户挂部门」与「用户挂角色」在同一轮里都拿得到刚落地的 ID。</p>
     *
     * <p>关系的替换粒度是<b>本轮落地的每一个角色</b>，而不是本轮出现过的每一条关系：上游收回某角色的
     * 全部权限时关系查询里一行都没有，只按出现过的角色替换会永久保留已收回的授权。
     * 因此当且仅当连接器读过关系查询（{@link PullResult#isRolePermissionsRead()}）时，
     * 才把无关系的角色一并清空；没配关系查询则一条绑定都不动。</p>
     */
    List<String> applyAuthorizations(SyncRunContext ctx, PullResult result) {
        List<SourcePermission> permissions = result.safePermissions();
        List<SourceRole> roles = result.safeRoles();
        List<SourceRolePermission> relations = result.safeRolePermissions();
        if (permissions.isEmpty() && roles.isEmpty() && relations.isEmpty() && !result.isRolePermissionsRead()) {
            return List.of();
        }
        for (SourcePermission permission : permissions) {
            if (ctx.syncs(SyncConstants.OBJECT_PERMISSION)) {
                applyPermission(ctx, permission);
            }
        }
        for (SourceRole role : roles) {
            if (ctx.syncs(SyncConstants.OBJECT_ROLE)) {
                applyRole(ctx, role);
            }
        }
        List<String> warnings = ctx.syncs(SyncConstants.OBJECT_ROLE_PERMISSION)
                ? applyRolePermissions(ctx, relations, result.isRolePermissionsRead())
                : List.of();
        if (!ctx.isDryRun() && !warnings.isEmpty()) {
            // 试跑时这些文本由 dryRun 收进报告的 warnings；实跑无报告对象，落一条汇总明细，
            // 否则「读得出但落不下去」只留在应用日志里，控制台上不可见。
            writeLog(ctx, SyncConstants.ACTION_SKIP, SyncConstants.OBJECT_ROLE_PERMISSION, null, null,
                    "角色权限关系汇总", String.join("；", warnings), null);
        }
        return warnings;
    }

    private void applyPermission(SyncRunContext ctx, SourcePermission permission) {
        String externalId = permission.getExternalId();
        if (externalId == null || externalId.isBlank()) {
            ctx.getCounters().incSkipped();
            writeLog(ctx, SyncConstants.ACTION_SKIP, SyncConstants.OBJECT_PERMISSION, null, null,
                    permission.label(), "权限点缺少外部标识", null);
            return;
        }
        PermissionUpsertRequest request = PermissionUpsertRequest.builder()
                .tenantId(ctx.getTenantId())
                .appId(ctx.getTargetAppId())
                // 编码刻意不截断：截短会得到另一个权限码。超长与非法字符由
                // PermissionService.upsertFromSource 的正则拒绝，该正则的长度上界即列宽。
                .code(permission.getCode())
                .name(truncate(orDefault(permission.getName(), permission.getCode()), AUTHZ_NAME_MAX))
                .description(truncate(permission.getDescription(), AUTHZ_DESCRIPTION_MAX))
                .resourceType(truncate(permission.getResourceType(), AUTHZ_RESOURCE_TYPE_MAX))
                .resourcePattern(truncate(permission.getResourcePattern(), AUTHZ_RESOURCE_PATTERN_MAX))
                .action(truncate(permission.getAction(), AUTHZ_ACTION_MAX))
                .category(truncate(permission.getCategory(), AUTHZ_CATEGORY_MAX))
                .riskLevel(permission.getRiskLevel())
                .status(permission.getStatus())
                .idSourceId(ctx.getSourceId())
                .externalId(truncate(externalId, EXTERNAL_ID_MAX))
                .build();
        if (ctx.isDryRun()) {
            ctx.getPermissionIdByExternalId().computeIfAbsent(externalId,
                    key -> -(long) (ctx.getPermissionIdByExternalId().size() + 1));
            return;
        }
        try {
            SyncContext.begin(ctx.getSourceId(), ctx.getJobId(), SyncConstants.DIRECTION_INBOUND);
            Long id = authorizationWritePort.upsertPermission(request);
            if (id != null) {
                ctx.getPermissionIdByExternalId().put(externalId, id);
                ctx.getCounters().incAuthorizationUpdated();
            }
        } catch (RuntimeException e) {
            ctx.getCounters().incFailed();
            writeLog(ctx, SyncConstants.ACTION_FAIL, SyncConstants.OBJECT_PERMISSION, null, externalId,
                    permission.label(), safeReason(e), null);
            log.warn("同步权限点失败 sourceId={} code={}: {}", ctx.getSourceId(), permission.getCode(),
                    safeReason(e));
        } finally {
            SyncContext.end();
        }
    }

    private void applyRole(SyncRunContext ctx, SourceRole role) {
        String externalId = role.getExternalId();
        if (externalId == null || externalId.isBlank()) {
            ctx.getCounters().incSkipped();
            writeLog(ctx, SyncConstants.ACTION_SKIP, SyncConstants.OBJECT_ROLE, null, null,
                    role.label(), "角色缺少外部标识", null);
            return;
        }
        RoleUpsertRequest request = RoleUpsertRequest.builder()
                .tenantId(ctx.getTenantId())
                .appId(ctx.getTargetAppId())
                .code(role.getCode())
                .name(truncate(orDefault(role.getName(), role.getCode()), AUTHZ_NAME_MAX))
                .description(truncate(role.getDescription(), AUTHZ_DESCRIPTION_MAX))
                .type(role.getType())
                .riskLevel(role.getRiskLevel())
                .status(role.getStatus())
                .idSourceId(ctx.getSourceId())
                .externalId(truncate(externalId, EXTERNAL_ID_MAX))
                .build();
        if (ctx.isDryRun()) {
            ctx.getRoleIdByExternalId().computeIfAbsent(externalId,
                    key -> -(long) (ctx.getRoleIdByExternalId().size() + 1));
            return;
        }
        try {
            SyncContext.begin(ctx.getSourceId(), ctx.getJobId(), SyncConstants.DIRECTION_INBOUND);
            Long id = authorizationWritePort.upsertRole(request);
            if (id != null) {
                ctx.getRoleIdByExternalId().put(externalId, id);
                ctx.getCounters().incAuthorizationUpdated();
            }
        } catch (RuntimeException e) {
            ctx.getCounters().incFailed();
            writeLog(ctx, SyncConstants.ACTION_FAIL, SyncConstants.OBJECT_ROLE, null, externalId,
                    role.label(), safeReason(e), null);
            log.warn("同步角色失败 sourceId={} code={}: {}", ctx.getSourceId(), role.getCode(), safeReason(e));
        } finally {
            SyncContext.end();
        }
    }

    /**
     * 把关系行按角色分组后整组替换。返回需要报告的告警：两端解析不出的关系、被跳过的 DENY 关系。
     *
     * @param relationsRead 连接器本轮是否执行过关系查询。为假时一条绑定都不动，
     *                      否则「没配关系查询」会被当成「源里零关系」，把已同步角色清空成零权限。
     */
    private List<String> applyRolePermissions(SyncRunContext ctx, List<SourceRolePermission> relations,
                                              boolean relationsRead) {
        // roleId -> 本轮解析出的权限 ID。LinkedHashSet 让绑定顺序跟随源库行序，
        // 同一份数据重复同步不会改变 nxi_role_permission 的行顺序。
        Map<Long, Set<Long>> grouped = new LinkedHashMap<>();
        int unresolved = 0;
        int denied = 0;
        for (SourceRolePermission relation : relations) {
            Long roleId = ctx.roleIdOf(relation.getRoleExternalId());
            Long permissionId = ctx.permissionIdOf(relation.getPermissionExternalId());
            if (roleId == null || permissionId == null) {
                unresolved++;
                continue;
            }
            if (!SyncConstants.EFFECT_ALLOW.equalsIgnoreCase(relation.getEffect())) {
                denied++;
                continue;
            }
            grouped.computeIfAbsent(roleId, key -> new LinkedHashSet<>()).add(permissionId);
        }
        if (relationsRead && !ctx.isDryRun()) {
            // 本轮落地过、却一条关系都没解析出来的角色，也要显式替换成空集，否则上游收回的权限留在 IAM 侧
            ctx.getRoleIdByExternalId().values().forEach(roleId -> grouped.putIfAbsent(roleId, new LinkedHashSet<>()));
        }

        List<String> warnings = new ArrayList<>();
        if (unresolved > 0) {
            warnings.add("有 " + unresolved + " 条角色权限关系的两端解析不出 IAM 主键，已跳过；"
                    + "常见原因是 roleQuery / permissionQuery 未配置或列映射没对上 externalId");
        }
        if (denied > 0) {
            warnings.add("有 " + denied + " 条 DENY 关系被跳过：IAM 的权限码展开只取 ALLOW，"
                    + "落一条 DENY 只会在角色详情里显示成一个看得见却永不生效的绑定");
        }
        if (!warnings.isEmpty()) {
            log.warn("身份源 {} 的角色权限关系同步：{}", ctx.getSourceId(), String.join("；", warnings));
        }
        if (ctx.isDryRun() || grouped.isEmpty()) {
            return warnings;
        }
        grouped.forEach((roleId, permissionIds) -> {
            try {
                SyncContext.begin(ctx.getSourceId(), ctx.getJobId(), SyncConstants.DIRECTION_INBOUND);
                authorizationWritePort.replaceRolePermissions(ctx.getTenantId(), roleId, permissionIds);
                ctx.getCounters().incAuthorizationUpdated();
            } catch (RuntimeException e) {
                ctx.getCounters().incFailed();
                writeLog(ctx, SyncConstants.ACTION_FAIL, SyncConstants.OBJECT_ROLE_PERMISSION, roleId, null,
                        "角色 " + roleId + " 的权限绑定", safeReason(e), null);
                log.warn("同步角色权限关系失败 sourceId={} roleId={}: {}", ctx.getSourceId(), roleId, safeReason(e));
            } finally {
                SyncContext.end();
            }
        });
        return warnings;
    }

    // ============================== 用户组织关系 ==============================

    /**
     * 把独立关系表读到的用户-组织关系并到本轮用户上，返回需要报告的告警文本。
     *
     * <p>归并粒度是<b>逐个用户</b>：某用户在关系表里有行，就以关系表为准整体替换他的
     * {@code SourceUser.orgExternalIds}（用户行上的部门列）；没有行的用户保留自己行上的部门。
     * 两种表结构通常不并存（三表库的用户表无部门列，单表库无关系表）；并存时关系表粒度更细，
     * 能表达兼职与主部门，因此以它为准。</p>
     *
     * <p>主组织排到列表最前：{@link #applyUser} 取 {@code orgIds.get(0)} 作主组织，
     * 关系表的 {@code primaryFlag} 是主部门的唯一来源。
     * 一行都没标主组织时保持关系行的原始顺序，第一条即主组织。</p>
     *
     * <p>替换发生在 {@code FieldMapper} 之前，所以映射规则仍然能对合并后的结果做变换。</p>
     *
     * <p>解析不出的关系行<b>不逐行记 FAIL</b>，只汇总成一条带计数的告警，与
     * {@link #applyRolePermissions} 同一口径。增量轮次里用户侧对不上是常态：关系查询与组织查询全量读，
     * 用户查询被水位过滤，窗口外的用户本轮未被 SELECT，其关系行无处可并。
     * 因此配了关系表应先跑一次全量同步。</p>
     */
    List<String> mergeUserOrgRelations(SyncRunContext ctx, PullResult result) {
        List<SourceUserOrg> relations = result.safeUserOrgs();
        if (relations.isEmpty()) {
            return List.of();
        }
        Map<String, List<SourceUserOrg>> byUserKey = new LinkedHashMap<>();
        for (SourceUserOrg relation : relations) {
            byUserKey.computeIfAbsent(relation.userKey(), key -> new ArrayList<>()).add(relation);
        }
        Set<String> consumed = new LinkedHashSet<>();
        int mergedRows = 0;
        int mergedUsers = 0;
        int unresolvedOrgs = 0;
        for (SourceUser user : result.safeUsers()) {
            String key = userKeyOf(byUserKey, user);
            // consumed 防止两个源用户命中同一个键时把同一批关系行归并两遍、重复计数
            if (key == null || !consumed.add(key)) {
                continue;
            }
            List<SourceUserOrg> mine = byUserKey.get(key);
            mergedRows += mine.size();
            List<String> orgExternalIds = new ArrayList<>(mine.size());
            String primary = null;
            for (SourceUserOrg relation : mine) {
                String orgExternalId = orgExternalIdOf(ctx, relation);
                if (orgExternalId == null) {
                    unresolvedOrgs++;
                    continue;
                }
                if (!orgExternalIds.contains(orgExternalId)) {
                    orgExternalIds.add(orgExternalId);
                }
                if (primary == null && relation.isPrimary()) {
                    primary = orgExternalId;
                }
            }
            if (orgExternalIds.isEmpty()) {
                // 一个组织都解析不出时不动这个用户：空列表覆盖会在 SOURCE_WINS 下
                // 把人从所有部门里移出，属于用配置问题改数据
                continue;
            }
            if (primary != null) {
                orgExternalIds.remove(primary);
                orgExternalIds.add(0, primary);
            }
            user.setOrgExternalIds(orgExternalIds);
            mergedUsers++;
        }

        List<String> warnings = new ArrayList<>(2);
        int unmatchedRows = relations.size() - mergedRows;
        if (unmatchedRows > 0) {
            warnings.add("用户组织关系有 " + unmatchedRows + " 行找不到对应的本轮用户，已跳过"
                    + (ctx.isIncremental()
                            ? "（增量轮次里这是常态：关系表全量读、用户被水位过滤过，跑一次全量同步即可覆盖）"
                            : ""));
        }
        if (unresolvedOrgs > 0) {
            warnings.add("用户组织关系有 " + unresolvedOrgs + " 行的组织侧对不上本轮落地的组织，已跳过；"
                    + "请确认关系表的组织列与组织块映射的 externalId（或 code）取值一致");
        }
        if (mergedUsers > 0) {
            log.info("身份源 {} 本轮把 {} 行用户组织关系并入了 {} 个用户",
                    ctx.getSourceId(), mergedRows, mergedUsers);
        }
        if (!ctx.isDryRun() && !warnings.isEmpty()) {
            // 试跑时由 dryRun 收进报告的 warnings；实跑落一条汇总明细，
            // 否则「读得出但归并不上」只留在应用日志里，控制台上不可见
            writeLog(ctx, SyncConstants.ACTION_SKIP, SyncConstants.OBJECT_USER_ORG, null, null,
                    "用户组织关系汇总", String.join("；", warnings), null);
        }
        return warnings;
    }

    /**
     * 关系表用哪个键认这个用户：先外部标识，再用户名。
     *
     * <p>候选必须与 {@link SourceUserOrg#userKey()} 完全一致（方向相反：那边给出一行关系的键，
     * 这边列出一个用户可被识别的键）。不一致时关系行按用户名存、用户按外部标识查，双方都匹配不上。</p>
     */
    private String userKeyOf(Map<String, List<SourceUserOrg>> byUserKey, SourceUser user) {
        String externalId = trimToNull(user.getExternalId());
        if (externalId != null && byUserKey.containsKey(externalId)) {
            return externalId;
        }
        String username = trimToNull(user.getUsername());
        return username != null && byUserKey.containsKey(username) ? username : null;
    }

    /**
     * 关系行的组织侧翻译成本轮组织的外部标识；翻译不出返回 null。
     *
     * <p>先按外部标识匹配，再按组织编码翻译一次（{@link SyncRunContext#orgExternalIdOfCode}）——
     * 上游关系表常存组织编码而非组织 ID。两条都要求本轮真的落地了该组织：返回
     * {@link #resolveOrgIds} 解析不出的标识会把配置错误推迟到写入前，届时无法与「本轮没读到」区分。</p>
     */
    private String orgExternalIdOf(SyncRunContext ctx, SourceUserOrg relation) {
        String orgExternalId = trimToNull(relation.getOrgExternalId());
        if (orgExternalId != null && ctx.orgIdOf(orgExternalId) != null) {
            return orgExternalId;
        }
        String byCode = ctx.orgExternalIdOfCode(trimToNull(relation.getOrgCode()));
        return byCode != null && ctx.orgIdOf(byCode) != null ? byCode : null;
    }

    private String trimToNull(String value) {
        return value == null || value.isBlank() ? null : value.trim();
    }

    // ============================== 用户 ==============================

    /**
     * 处理一条源用户：字段映射 → 匹配键解析 → 冲突策略判定 → 写入 → 维护 nxi_user_link。
     * 单条失败只计数并写明细，不中断整轮同步。
     */
    ApplyOutcome applyUser(SyncRunContext ctx, SourceUser sourceUser) {
        MappedUser mapped = fieldMapper.map(sourceUser, ctx.safeFieldMapping());
        String externalId = mapped.getExternalId();
        String label = orDefault(mapped.getDisplayName(),
                orDefault(mapped.getUsername(), orDefault(externalId, sourceUser.label())));
        ctx.markSeen(externalId);

        if (externalId == null && mapped.getUsername() == null) {
            ctx.getCounters().incSkipped();
            String reason = "既无外部标识也无用户名，无法落库";
            writeLog(ctx, SyncConstants.ACTION_SKIP, SyncConstants.OBJECT_USER, null, null, label, reason, null);
            return new ApplyOutcome(SyncConstants.ACTION_SKIP, null, null, label, null, false, reason);
        }

        MatchKeyResolver.MatchResult match = matchKeyResolver.resolve(ctx.getTenantId(), ctx.getSourceId(),
                ctx.getSourceType(), mapped, ctx.safeMatchKeys());
        boolean matched = match.matched();
        // 用户行上的组织归属属于 USER_ORG 分类：没勾这一类时两个字段都传 null，
        // 写入口的 orgTouched 守卫（primaryOrgId != null || orgIds != null）会整块跳过，不动已有归属。
        boolean writeOrgs = ctx.syncs(SyncConstants.OBJECT_USER_ORG);
        List<Long> orgIds = writeOrgs ? resolveOrgIds(ctx, mapped.safeOrgExternalIds()) : List.of();
        Long primaryOrgId = !writeOrgs ? null
                : orgIds.isEmpty()
                ? fallbackPrimaryOrgId(ctx.isIncremental(), ctx.getTargetOrgId())
                : orgIds.get(0);

        if (matched && ctx.iamWins()) {
            ctx.getCounters().incSkipped();
            String reason = "IAM_WINS：保留 IAM 侧数据（命中方式 " + match.getMatchedBy() + "）";
            writeLog(ctx, SyncConstants.ACTION_SKIP, SyncConstants.OBJECT_USER, match.getUserId(),
                    externalId, label, reason, null);
            return new ApplyOutcome(SyncConstants.ACTION_SKIP, match.getUserId(), externalId, label,
                    match.getMatchedBy(), true, reason);
        }
        if (!matched && !ctx.isAutoCreateUser()) {
            ctx.getCounters().incSkipped();
            String reason = "未命中已有用户且未开启自动建号（auto_create_user=0）";
            writeLog(ctx, SyncConstants.ACTION_SKIP, SyncConstants.OBJECT_USER, null, externalId, label, reason, null);
            return new ApplyOutcome(SyncConstants.ACTION_SKIP, null, externalId, label, null, false, reason);
        }

        UserUpsertRequest request = UserUpsertRequest.builder()
                .tenantId(ctx.getTenantId())
                .username(mapped.getUsername())
                .email(mapped.getEmail())
                .mobile(mapped.getMobile())
                .nickname(mapped.getNickname())
                .displayName(mapped.getDisplayName())
                .realName(mapped.getRealName())
                // 头像列宽 512，绑定表那份也按 512 截；不截会让长 URL 导致整条用户写入失败。
                .avatar(truncate(mapped.getAvatar(), 512))
                .employeeNo(mapped.getEmployeeNo())
                .jobTitle(mapped.getJobTitle())
                .hireDate(mapped.getHireDate())
                .primaryOrgId(primaryOrgId)
                .orgIds(orgIds.isEmpty() ? null : orgIds)
                .status(mapped.getStatus())
                .userType(mapped.getUserType())
                .locale(mapped.getLocale())
                .attributes(mapped.safeAttributes().isEmpty() ? null : mapped.safeAttributes())
                .idSourceId(ctx.getSourceId())
                .externalId(truncate(externalId, EXTERNAL_ID_MAX))
                // 归属行按来源分域：本轮只覆盖本身份源建立的行，
                // 不得删除另一路身份源或管理员手工维护的部门归属
                .membershipOrigin(UserWritePort.originOfSource(ctx.getSourceId()))
                // 唯一刻意不 truncate 的映射字段：uuid 只在创建时写一次，之后不可变更。
                // 截断会把长度不合规的源值变成与上游对不上的永久标识，因此让该用户在同步明细里失败。
                .uuid(mapped.getUuid())
                .operator(ctx.getOperator())
                .conflictStrategy(ctx.strategyOrDefault())
                .mergeFields(ctx.fieldMerge() ? ctx.safeMergeFields() : null)
                // 映射规则声明过的字段：只有这些字段在源值为空时代表「源侧已删除」，本地列要清空。
                // 未配映射规则时为空集合，写入口一律按「源没提」处理，不清空。
                .governedFields(mapped.safeMappedTargets())
                .existingUserId(matched ? match.getUserId() : null)
                .build();

        if (ctx.isDryRun()) {
            if (matched) {
                ctx.getCounters().incUpdated();
            } else {
                ctx.getCounters().incCreated();
            }
            return new ApplyOutcome(matched ? SyncConstants.ACTION_UPDATE : SyncConstants.ACTION_CREATE,
                    match.getUserId(), externalId, label, match.getMatchedBy(), matched, null);
        }

        try {
            SyncContext.begin(ctx.getSourceId(), ctx.getJobId(), SyncConstants.DIRECTION_INBOUND);
            Long userId = userWritePort.createOrUpdateUser(request);
            upsertUserLink(ctx, userId, mapped);
            if (matched) {
                ctx.getCounters().incUpdated();
            } else {
                ctx.getCounters().incCreated();
            }
            String action = matched ? SyncConstants.ACTION_UPDATE : SyncConstants.ACTION_CREATE;
            writeLog(ctx, action, SyncConstants.OBJECT_USER, userId, externalId, label,
                    matched ? "命中方式 " + match.getMatchedBy() + "，策略 " + ctx.strategyOrDefault()
                            : "新建用户，策略 " + ctx.strategyOrDefault(),
                    diffOf(mapped, ctx.strategyOrDefault()));
            return new ApplyOutcome(action, userId, externalId, label, match.getMatchedBy(), matched, null);
        } catch (RuntimeException e) {
            ctx.getCounters().incFailed();
            String reason = safeReason(e);
            writeLog(ctx, SyncConstants.ACTION_FAIL, SyncConstants.OBJECT_USER, match.getUserId(),
                    externalId, label, reason, null);
            log.warn("同步用户失败 sourceId={} externalId={}: {}", ctx.getSourceId(), externalId, reason);
            return new ApplyOutcome(SyncConstants.ACTION_FAIL, match.getUserId(), externalId, label,
                    match.getMatchedBy(), matched, reason);
        } finally {
            SyncContext.end();
        }
    }

    /**
     * 只勾了 USER_ORG（没勾 USER）时的窄写入：只重写已存在用户的组织归属，
     * 不建号、不改资料、不碰用户表其余列。
     *
     * <p>找不到已存在用户时记 SKIP 而不建号：建号属于 USER 分类，本轮未授权。
     * 一个组织都解析不出时同样不写：空集覆盖会把人从所有部门里移出。只勾 USER_ORG 不勾 ORG 时
     * 本轮不落地新组织，内存映射里只有本轮拉到的组织，解析不出即跳过。</p>
     *
     * <p>写入走 {@code origin=SYNC:{idSourceId}} 这一域：只覆盖本身份源建立的归属行，
     * 管理员手工加的、以及另一路身份源建的部门归属原样保留。</p>
     */
    private void applyUserOrgMembershipOnly(SyncRunContext ctx, SourceUser sourceUser) {
        MappedUser mapped = fieldMapper.map(sourceUser, ctx.safeFieldMapping());
        String externalId = mapped.getExternalId();
        String label = orDefault(mapped.getDisplayName(),
                orDefault(mapped.getUsername(), orDefault(externalId, sourceUser.label())));
        MatchKeyResolver.MatchResult match = matchKeyResolver.resolve(ctx.getTenantId(), ctx.getSourceId(),
                ctx.getSourceType(), mapped, ctx.safeMatchKeys());
        if (!match.matched() || match.getUserId() == null) {
            ctx.getCounters().incSkipped();
            writeLog(ctx, SyncConstants.ACTION_SKIP, SyncConstants.OBJECT_USER_ORG, null, externalId, label,
                    "只勾选了用户组织关系，用户本身未同步；未匹配到已存在用户，不建号", null);
            return;
        }
        List<Long> orgIds = resolveOrgIds(ctx, mapped.safeOrgExternalIds());
        if (orgIds.isEmpty()) {
            ctx.getCounters().incSkipped();
            writeLog(ctx, SyncConstants.ACTION_SKIP, SyncConstants.OBJECT_USER_ORG, match.getUserId(),
                    externalId, label, "本轮无可解析的组织（未同时勾选组织同步或部门未落地），未改动归属", null);
            return;
        }
        Long primaryOrgId = orgIds.get(0);
        if (ctx.isDryRun()) {
            ctx.getCounters().incUpdated();
            return;
        }
        try {
            SyncContext.begin(ctx.getSourceId(), ctx.getJobId(), SyncConstants.DIRECTION_INBOUND);
            boolean changed = userWritePort.bindOrgs(ctx.getTenantId(), match.getUserId(), orgIds, primaryOrgId,
                    UserWritePort.originOfSource(ctx.getSourceId()));
            // 必须发在 SyncContext 窗口内：这一档不调 upsertFromSource，事件由这里补。
            // 窗口外发布会绕过 OutboundPushService 的回声抑制，把刚拉进来的归属又推回源系统。
            // 只在归属真的变化时发：只勾 USER_ORG 的源每轮遍历全员，多数人的部门未变动。
            if (changed) {
                eventPublisher.publish(IdentityEvent.of(IdentityEvents.USER_UPDATED, ctx.getTenantId())
                        .with("userId", match.getUserId())
                        .with("orgIds", orgIds)
                        .with("source", "sync"));
            }
            ctx.getCounters().incUpdated();
            writeLog(ctx, SyncConstants.ACTION_UPDATE, SyncConstants.OBJECT_USER_ORG, match.getUserId(),
                    externalId, label, "只同步用户组织关系：已覆盖归属 " + orgIds.size() + " 个", null);
        } catch (RuntimeException e) {
            ctx.getCounters().incFailed();
            writeLog(ctx, SyncConstants.ACTION_FAIL, SyncConstants.OBJECT_USER_ORG, match.getUserId(),
                    externalId, label, safeReason(e), null);
            log.warn("同步用户组织关系失败 sourceId={} externalId={}: {}", ctx.getSourceId(), externalId,
                    safeReason(e));
        } finally {
            SyncContext.end();
        }
    }

    private List<Long> resolveOrgIds(SyncRunContext ctx, List<String> orgExternalIds) {
        List<Long> orgIds = new ArrayList<>();
        for (String externalId : orgExternalIds) {
            Long orgId = ctx.orgIdOf(externalId);
            if (orgId != null && orgId > 0 && !orgIds.contains(orgId)) {
                orgIds.add(orgId);
            }
        }
        return orgIds;
    }

    /**
     * 本轮一个组织都没解析出来时，主组织该写成什么。
     *
     * <p>增量轮次必须返回 {@code null}：{@link #resolveOrgIds} 只查本轮内存里的组织映射表，
     * 「空」的含义是<b>本轮没 SELECT 出该用户的部门</b>，不是「他没有部门」。回落到根组织会在
     * SOURCE_WINS 下把本轮未选中的用户全部移出原部门。</p>
     *
     * <p>{@code null} 让 {@code UserService.upsertFromSource} 的 {@code orgTouched} 守卫整块跳过
     * （它要求 {@code primaryOrgId != null || orgIds != null}），且 {@code primaryOrgId} 刻意不在
     * {@code CLEARABLE_USER_FIELDS} 里，因此既不绑定也不清空——遵循「null 即没提，不要动」。</p>
     *
     * <p>全量轮次保留根组织兜底：源已枚举每个部门，空即真的空。</p>
     */
    static Long fallbackPrimaryOrgId(boolean incremental, Long targetOrgId) {
        return incremental ? null : targetOrgId;
    }

    /** 维护「源外部标识 ↔ IAM 用户」绑定，它是 externalId 匹配键与删除检测的事实来源。 */
    private void upsertUserLink(SyncRunContext ctx, Long userId, MappedUser mapped) {
        String externalId = mapped.getExternalId();
        if (userId == null || externalId == null || externalId.isBlank()) {
            return;
        }
        String providerType = providerType(ctx);
        String openId = truncate(externalId, OPEN_ID_MAX);
        UserLinkEntity existing = userLinkMapper.selectOne(new LambdaQueryWrapper<UserLinkEntity>()
                .eq(UserLinkEntity::getTenantId, ctx.getTenantId())
                .eq(UserLinkEntity::getProviderKind, UserLinkEntity.KIND_ID_SOURCE)
                .eq(UserLinkEntity::getProviderType, providerType)
                .eq(UserLinkEntity::getProviderId, ctx.getSourceId())
                .eq(UserLinkEntity::getOpenId, openId)
                .last("LIMIT 1"));
        UserLinkEntity link = existing == null ? new UserLinkEntity() : existing;
        link.setTenantId(ctx.getTenantId());
        link.setUserId(userId);
        link.setProviderType(providerType);
        link.setProviderKind(UserLinkEntity.KIND_ID_SOURCE);
        link.setProviderId(ctx.getSourceId());
        link.setOpenId(openId);
        link.setDisplayName(truncate(mapped.getDisplayName(), 128));
        link.setEmail(truncate(mapped.getEmail(), 128));
        link.setAvatar(truncate(mapped.getAvatar(), 512));
        link.setRawProfile(JsonUtils.toJson(linkProfile(mapped)));
        if (existing == null) {
            link.setBindMode("AUTO");
            link.setStatus(SyncConstants.SOURCE_ACTIVE);
            userLinkMapper.insert(link);
        } else {
            link.setStatus(SyncConstants.SOURCE_ACTIVE);
            userLinkMapper.updateById(link);
        }
    }

    /** 绑定表里只放展示所需的少量字段，不落源系统全量属性。 */
    private Map<String, Object> linkProfile(MappedUser mapped) {
        Map<String, Object> profile = new LinkedHashMap<>();
        putIfPresent(profile, "externalId", mapped.getExternalId());
        putIfPresent(profile, "username", mapped.getUsername());
        putIfPresent(profile, "displayName", mapped.getDisplayName());
        putIfPresent(profile, "email", mapped.getEmail());
        putIfPresent(profile, "mobile", mapped.getMobile());
        putIfPresent(profile, "employeeNo", mapped.getEmployeeNo());
        putIfPresent(profile, "jobTitle", mapped.getJobTitle());
        putIfPresent(profile, "status", mapped.getStatus());
        if (!mapped.safeOrgExternalIds().isEmpty()) {
            profile.put("orgExternalIds", mapped.safeOrgExternalIds());
        }
        return profile;
    }

    private Map<String, Object> diffOf(MappedUser mapped, String strategy) {
        Map<String, Object> after = new LinkedHashMap<>();
        putIfPresent(after, "username", mapped.getUsername());
        putIfPresent(after, "email", mapped.getEmail());
        putIfPresent(after, "mobile", mapped.getMobile());
        putIfPresent(after, "displayName", mapped.getDisplayName());
        putIfPresent(after, "employeeNo", mapped.getEmployeeNo());
        putIfPresent(after, "jobTitle", mapped.getJobTitle());
        putIfPresent(after, "status", mapped.getStatus());
        if (!mapped.safeOrgExternalIds().isEmpty()) {
            after.put("orgExternalIds", mapped.safeOrgExternalIds());
        }
        Map<String, Object> diff = new LinkedHashMap<>();
        diff.put("strategy", strategy);
        diff.put("mappedFields", mapped.getMappedFieldCount());
        diff.put("after", after);
        return diff;
    }

    // ============================== 删除检测 ==============================

    /**
     * 全量同步结束后，凡是绑定表里存在、但本轮源系统没出现的用户，即为「源侧已消失」。
     * 处置优先级：{@code auto_delete_user} 软删 → {@code auto_disable_user} 停用 → 都关则仅打标跳过。
     *
     * <p>谓词必须带 {@code provider_kind = ID_SOURCE}：{@code nxi_user_link} 由同步面与联邦面共用，
     * {@code provider_id} 在两侧各自的表里会重号。少了这一维，仅通过上游扫码登录的用户会因联邦绑定的
     * {@code (provider_type, provider_id)} 与本源相同、且源侧本轮没有他，被全量收尾停用、软删，
     * 登录方式也被 {@code removeLink} 移除。</p>
     */
    void handleDeletions(SyncRunContext ctx) {
        String providerType = providerType(ctx);
        long lastId = 0;
        int missing = 0;
        // 键集翻页而非 offset：处置会删掉绑定行，offset 翻页时后续页整体前移，会跳过一批本该处置的绑定。
        // 以「上一页最大 id」为下界、按 id 升序取固定批量，删除只落在已翻过的区间，后面的行不会漏掉。
        for (int loop = 0; loop < MAX_PAGE_LOOPS; loop++) {
            List<UserLinkEntity> records = userLinkMapper.selectList(
                    new LambdaQueryWrapper<UserLinkEntity>()
                            .eq(UserLinkEntity::getTenantId, ctx.getTenantId())
                            .eq(UserLinkEntity::getProviderKind, UserLinkEntity.KIND_ID_SOURCE)
                            .eq(UserLinkEntity::getProviderType, providerType)
                            .eq(UserLinkEntity::getProviderId, ctx.getSourceId())
                            .gt(UserLinkEntity::getId, lastId)
                            .orderByAsc(UserLinkEntity::getId)
                            .last("LIMIT " + LINK_PAGE_SIZE));
            if (records == null || records.isEmpty()) {
                break;
            }
            for (UserLinkEntity link : records) {
                lastId = link.getId();
                if (ctx.seen(link.getOpenId())) {
                    continue;
                }
                missing++;
                handleMissing(ctx, link);
            }
            if (records.size() < LINK_PAGE_SIZE) {
                break;
            }
        }
        if (missing > 0) {
            log.info("身份源 {} 全量同步发现 {} 条源侧已消失的绑定", ctx.getSourceId(), missing);
        }
    }

    private void handleMissing(SyncRunContext ctx, UserLinkEntity link) {
        Long userId = link.getUserId();
        String externalId = link.getOpenId();
        String label = orDefault(link.getDisplayName(), externalId);
        if (userId == null) {
            return;
        }
        Optional<UserPrincipal> principal = userDirectoryPort.findById(ctx.getTenantId(), userId);
        if (principal.isEmpty()) {
            ctx.getCounters().incDeleted();
            removeLink(link);
            writeLog(ctx, SyncConstants.ACTION_DELETE, SyncConstants.OBJECT_USER, userId, externalId, label,
                    "用户已不存在，清理身份源绑定", null);
            return;
        }
        String status = principal.get().getStatus();
        if ("OFFBOARDED".equalsIgnoreCase(status)) {
            ctx.getCounters().incSkipped();
            writeLog(ctx, SyncConstants.ACTION_SKIP, SyncConstants.OBJECT_USER, userId, externalId, label,
                    "用户已离职（OFFBOARDED），不再重复处置", null);
            return;
        }
        try {
            SyncContext.begin(ctx.getSourceId(), ctx.getJobId(), SyncConstants.DIRECTION_INBOUND);
            userWritePort.markMissingInSource(ctx.getTenantId(), userId, ctx.getSourceId());
            if (ctx.isAutoDeleteUser()) {
                userWritePort.softDelete(ctx.getTenantId(), userId,
                        "身份源中已不存在，按 auto_delete_user 策略删除", ctx.getOperator());
                ctx.getCounters().incDeleted();
                removeLink(link);
                writeLog(ctx, SyncConstants.ACTION_DELETE, SyncConstants.OBJECT_USER, userId, externalId, label,
                        "源系统已不存在该用户，auto_delete_user=1，已软删", null);
            } else if (ctx.isAutoDisableUser()) {
                userWritePort.changeStatus(ctx.getTenantId(), userId, "SUSPENDED",
                        "身份源中已不存在，按 auto_disable_user 策略停用", ctx.getOperator());
                ctx.getCounters().incDisabled();
                writeLog(ctx, SyncConstants.ACTION_DISABLE, SyncConstants.OBJECT_USER, userId, externalId, label,
                        "源系统已不存在该用户，auto_disable_user=1，已停用", null);
            } else {
                ctx.getCounters().incSkipped();
                writeLog(ctx, SyncConstants.ACTION_SKIP, SyncConstants.OBJECT_USER, userId, externalId, label,
                        "源系统已不存在该用户，但 auto_delete_user / auto_disable_user 均未开启，仅打标", null);
            }
        } catch (RuntimeException e) {
            ctx.getCounters().incFailed();
            writeLog(ctx, SyncConstants.ACTION_FAIL, SyncConstants.OBJECT_USER, userId, externalId, label,
                    safeReason(e), null);
            log.warn("处置源侧消失用户失败 sourceId={} userId={}: {}", ctx.getSourceId(), userId, safeReason(e));
        } finally {
            SyncContext.end();
        }
    }

    private void removeLink(UserLinkEntity link) {
        try {
            userLinkMapper.deleteById(link.getId());
        } catch (RuntimeException e) {
            log.warn("清理身份源绑定失败 linkId={}: {}", link.getId(), e.getMessage());
        }
    }

    /**
     * 全量同步收尾的组织删除检测：本源落地过、而本轮没出现的组织，打标并尽可能停用。
     *
     * <p>与用户侧 {@link #handleDeletions} 处置不同：用户停用/软删，组织只停用不删除——
     * 删部门要同时满足「无子组织」与「无在职成员」，上游删部门时通常都不满足。停用后
     * {@code OrgService.findIdByExternal} 不再命中它，上游登录不会把新用户接进源侧已消失的部门。</p>
     *
     * <p>读空一律不处理：连接器声明了拉组织能力、本站勾了 ORG，而本轮零组织，属于配置错误
     * （查询写错、权限不足、分页参数有问题），不是上游删空；按后者处理会停用整个组织树。</p>
     */
    void handleOrgDeletions(SyncRunContext ctx) {
        if (ctx.getSeenOrgExternalIds().isEmpty()) {
            log.warn("身份源 {} 本轮未读到任何组织，跳过组织删除检测（读空不等于全部消失）", ctx.getSourceId());
            writeLog(ctx, SyncConstants.ACTION_SKIP, SyncConstants.OBJECT_ORG, null, null,
                    "组织删除检测", "本轮未读到任何组织，按配置异常处理，未停用任何组织", null);
            return;
        }
        List<UserWritePort.OrgMissingOutcome> outcomes;
        try {
            outcomes = userWritePort.sweepMissingOrgs(
                    ctx.getTenantId(), ctx.getSourceId(), ctx.getSeenOrgExternalIds(),
                    ctx.getTargetOrgId(), ctx.getOperator());
        } catch (RuntimeException e) {
            // 收尾清理不把已完成的同步判成失败：数据已写完，这一步只停用上游删除的部门，失败可重跑。
            // 但必须留一条明细，否则只有应用日志里的一行 warn。
            ctx.getCounters().incFailed();
            writeLog(ctx, SyncConstants.ACTION_FAIL, SyncConstants.OBJECT_ORG, null, null,
                    "组织删除检测", safeReason(e), null);
            log.warn("组织删除检测失败 sourceId={}: {}", ctx.getSourceId(), safeReason(e));
            return;
        }
        if (outcomes.isEmpty()) {
            return;
        }
        int disabled = 0;
        for (UserWritePort.OrgMissingOutcome outcome : outcomes) {
            if (outcome.disabled()) {
                disabled++;
                ctx.getCounters().incDisabled();
                writeLog(ctx, SyncConstants.ACTION_DISABLE, SyncConstants.OBJECT_ORG, outcome.orgId(),
                        outcome.externalId(), outcome.name(), outcome.reason(), null);
            } else {
                // 明细里的 SKIP 表示需要人工收尾：组织在上游已删除，
                // 但仍有子组织或在职成员，本次不改它的状态
                ctx.getCounters().incSkipped();
                writeLog(ctx, SyncConstants.ACTION_SKIP, SyncConstants.OBJECT_ORG, outcome.orgId(),
                        outcome.externalId(), outcome.name(), outcome.reason(), null);
            }
        }
        log.info("身份源 {} 全量同步发现 {} 个源侧已消失的组织，其中停用 {} 个",
                ctx.getSourceId(), outcomes.size(), disabled);
    }

    // ============================== 收尾 ==============================

    private void persistProgress(SyncJobEntity job, SyncRunContext ctx) {
        if (ctx.isDryRun()) {
            return;
        }
        try {
            SyncCounters counters = ctx.getCounters();
            SyncJobEntity update = new SyncJobEntity();
            update.setId(job.getId());
            update.setTotalCount(counters.getTotal());
            update.setCreatedCount(counters.getCreated());
            update.setUpdatedCount(counters.getUpdated());
            update.setDisabledCount(counters.getDisabled());
            update.setDeletedCount(counters.getDeleted());
            update.setSkippedCount(counters.getSkipped());
            update.setFailedCount(counters.getFailed());
            syncJobMapper.updateById(update);
        } catch (RuntimeException e) {
            log.debug("刷新同步进度失败 jobId={}: {}", job.getId(), e.getMessage());
        }
    }

    /**
     * 收尾：写回计数与状态、更新身份源的最后同步时间、发布事件与审计。
     *
     * @param watermark 增量水位；出站阶段传 {@code null}，{@link #persistWatermark} 对空值直接返回
     * @param chained   是否为 {@code BIDIRECTIONAL} 的第二阶段。此时 {@code last_sync_status}
     *                  只允许往坏了改，否则「拉取失败 + 推送成功」会把身份源显示成 SUCCESS，掩盖失败的一半
     */
    private void finishJob(SyncJobEntity job, IdSourceEntity source, SyncRunContext ctx,
                           String status, String errorMessage, String watermark, long durationMs,
                           boolean chained) {
        SyncCounters counters = ctx.getCounters();
        LocalDateTime finishedAt = LocalDateTime.now();
        // 条件更新：{@code cancel} 可能已先把状态落成 CANCELLED，那是管理员显式下达的终态，
        // 不能被本轮收尾的 SUCCESS/FAILED 覆盖。ne 不匹配 NULL，但 status 在 insertJob 里即为 RUNNING。
        int affected = syncJobMapper.update(null, new LambdaUpdateWrapper<SyncJobEntity>()
                .eq(SyncJobEntity::getId, job.getId())
                .ne(SyncJobEntity::getStatus, SyncConstants.JOB_CANCELLED)
                .set(SyncJobEntity::getStatus, status)
                .set(SyncJobEntity::getTotalCount, counters.getTotal())
                .set(SyncJobEntity::getCreatedCount, counters.getCreated())
                .set(SyncJobEntity::getUpdatedCount, counters.getUpdated())
                .set(SyncJobEntity::getDisabledCount, counters.getDisabled())
                .set(SyncJobEntity::getDeletedCount, counters.getDeleted())
                .set(SyncJobEntity::getSkippedCount, counters.getSkipped())
                .set(SyncJobEntity::getFailedCount, counters.getFailed())
                .set(SyncJobEntity::getFinishedAt, finishedAt)
                .set(SyncJobEntity::getDurationMs, durationMs)
                .set(SyncJobEntity::getErrorMessage, truncate(errorMessage, 8192)));
        boolean alreadyCancelled = affected == 0;
        if (alreadyCancelled) {
            // 已被取消：只补计数与实际耗时，不把状态盖回去
            syncJobMapper.update(null, new LambdaUpdateWrapper<SyncJobEntity>()
                    .eq(SyncJobEntity::getId, job.getId())
                    .set(SyncJobEntity::getTotalCount, counters.getTotal())
                    .set(SyncJobEntity::getCreatedCount, counters.getCreated())
                    .set(SyncJobEntity::getUpdatedCount, counters.getUpdated())
                    .set(SyncJobEntity::getDisabledCount, counters.getDisabled())
                    .set(SyncJobEntity::getDeletedCount, counters.getDeleted())
                    .set(SyncJobEntity::getSkippedCount, counters.getSkipped())
                    .set(SyncJobEntity::getFailedCount, counters.getFailed())
                    .set(SyncJobEntity::getFinishedAt, finishedAt)
                    .set(SyncJobEntity::getDurationMs, durationMs));
            log.info("同步任务已被取消，保留 CANCELLED 终态 jobId={} 实际收尾状态={}", job.getId(), status);
        }
        String effectiveStatus = alreadyCancelled ? SyncConstants.JOB_CANCELLED : status;

        IdSourceEntity sourceUpdate = new IdSourceEntity();
        sourceUpdate.setId(source.getId());
        sourceUpdate.setLastSyncAt(finishedAt);
        sourceUpdate.setLastSyncStatus(effectiveStatus);
        if (chained) {
            String previous = source.getLastSyncStatus();
            if (previous != null && severityOf(previous) > severityOf(effectiveStatus)) {
                sourceUpdate.setLastSyncStatus(previous);
            }
        }
        idSourceMapper.updateById(sourceUpdate);
        persistWatermark(source, watermark);

        job.setStatus(effectiveStatus);
        AuditResult result = SyncConstants.JOB_SUCCESS.equals(effectiveStatus)
                || SyncConstants.JOB_PARTIAL.equals(effectiveStatus)
                ? AuditResult.SUCCESS
                : AuditResult.FAILURE;
        String eventType = SyncConstants.JOB_FAILED.equals(effectiveStatus)
                ? IdentityEvents.SYNC_FAILED : IdentityEvents.SYNC_COMPLETED;
        publishAndAudit(source, job.getId(), eventType,
                SyncConstants.JOB_FAILED.equals(effectiveStatus) ? "sync.failed" : "sync.completed",
                result, job.getMode(), job.getTriggerType(), errorMessage, counters);
        log.info("同步任务结束 jobId={} sourceId={} direction={} status={} total={} created={} updated={} "
                        + "disabled={} deleted={} skipped={} failed={} durationMs={}",
                job.getId(), source.getId(), job.getDirection(), effectiveStatus, counters.getTotal(),
                counters.getCreated(), counters.getUpdated(), counters.getDisabled(), counters.getDeleted(),
                counters.getSkipped(), counters.getFailed(), durationMs);
    }

    /** 任务状态的严重程度，双向同步第二阶段只允许把身份源的状态往高改。 */
    private static int severityOf(String status) {
        if (SyncConstants.JOB_FAILED.equals(status)) {
            return 3;
        }
        if (SyncConstants.JOB_CANCELLED.equals(status)) {
            return 2;
        }
        if (SyncConstants.JOB_PARTIAL.equals(status)) {
            return 1;
        }
        return 0;
    }

    /**
     * 把任务改判为 FAILED。
     *
     * <p>同样带 {@code status <> CANCELLED}：被管理员取消的任务即便随后抛异常，终态仍停在 CANCELLED，
     * 以区分「谁结束了它」。</p>
     */
    private void failJob(Long jobId, String errorMessage) {
        try {
            syncJobMapper.update(null, new LambdaUpdateWrapper<SyncJobEntity>()
                    .eq(SyncJobEntity::getId, jobId)
                    .ne(SyncJobEntity::getStatus, SyncConstants.JOB_CANCELLED)
                    .set(SyncJobEntity::getStatus, SyncConstants.JOB_FAILED)
                    .set(SyncJobEntity::getFinishedAt, LocalDateTime.now())
                    .set(SyncJobEntity::getErrorMessage, truncate(errorMessage, 8192)));
        } catch (RuntimeException e) {
            log.warn("回写同步任务失败状态出错 jobId={}: {}", jobId, e.getMessage());
        }
    }

    /** 水位写回 config JSON；只增改 watermark 两个键，凭据字段保持密文原样。 */
    private void persistWatermark(IdSourceEntity source, String watermark) {
        if (watermark == null || watermark.isBlank()) {
            return;
        }
        try {
            Map<String, Object> config = JsonUtils.toMap(source.getConfig());
            config.put(SyncConstants.CONFIG_WATERMARK, watermark);
            config.put(SyncConstants.CONFIG_WATERMARK_AT, LocalDateTime.now().toString());
            IdSourceEntity update = new IdSourceEntity();
            update.setId(source.getId());
            update.setConfig(JsonUtils.toJson(config));
            idSourceMapper.updateById(update);
        } catch (RuntimeException e) {
            log.warn("写入增量水位失败 sourceId={}: {}", source.getId(), e.getMessage());
        }
    }

    private void publishAndAudit(IdSourceEntity source, Long jobId, String eventType, String auditEventType,
                                 AuditResult result, String mode, String triggerType,
                                 String errorMessage, SyncCounters counters) {
        try {
            IdentityEvent event = IdentityEvent.of(eventType, source.getTenantId())
                    .with("sourceId", source.getId())
                    .with("sourceCode", source.getCode())
                    .with("sourceType", source.getType())
                    .with("jobId", jobId)
                    .with("mode", mode)
                    .with("triggerType", triggerType)
                    .with("status", result == AuditResult.SUCCESS ? SyncConstants.JOB_SUCCESS
                            : SyncConstants.JOB_FAILED);
            if (counters != null) {
                event.with("totalCount", counters.getTotal())
                        .with("createdCount", counters.getCreated())
                        .with("updatedCount", counters.getUpdated())
                        .with("disabledCount", counters.getDisabled())
                        .with("deletedCount", counters.getDeleted())
                        .with("skippedCount", counters.getSkipped())
                        .with("failedCount", counters.getFailed());
            }
            if (errorMessage != null) {
                event.with("error", truncate(errorMessage, REASON_MAX));
            }
            eventPublisher.publish(event);
        } catch (RuntimeException e) {
            log.warn("发布同步事件失败 sourceId={}: {}", source.getId(), e.getMessage());
        }
        try {
            AuditEvent audit = AuditEvent.builder()
                    .tenantId(source.getTenantId())
                    .category(AuditCategory.SYNC)
                    .eventType(auditEventType)
                    .action(auditEventType)
                    .result(result)
                    .targetType("ID_SOURCE")
                    .targetId(String.valueOf(source.getId()))
                    .targetName(source.getName())
                    .build();
            audit.addDetail("sourceCode", source.getCode());
            audit.addDetail("sourceType", source.getType());
            audit.addDetail("jobId", jobId);
            audit.addDetail("mode", mode);
            audit.addDetail("triggerType", triggerType);
            if (counters != null) {
                audit.addDetail("totalCount", counters.getTotal());
                audit.addDetail("createdCount", counters.getCreated());
                audit.addDetail("updatedCount", counters.getUpdated());
                audit.addDetail("disabledCount", counters.getDisabled());
                audit.addDetail("deletedCount", counters.getDeleted());
                audit.addDetail("skippedCount", counters.getSkipped());
                audit.addDetail("failedCount", counters.getFailed());
            }
            if (errorMessage != null) {
                audit.setErrorMessage(truncate(errorMessage, 1024));
            }
            auditService.record(audit);
        } catch (RuntimeException e) {
            log.warn("写入同步审计失败 sourceId={}: {}", source.getId(), e.getMessage());
        }
    }

    // ============================== 配置装配 ==============================

    /**
     * 组装连接器可见的配置：JSON 反序列化 + 凭据解密。
     * 解密后的明文只在连接期存在于内存，不落日志、不进审计明细、不返回前端。
     */
    public SourceConfig toSourceConfig(IdSourceEntity source) {
        Map<String, Object> config = decryptTree(JsonUtils.toMap(source.getConfig()));
        Map<String, Object> fieldMapping = JsonUtils.toMap(source.getFieldMapping());
        Map<String, Object> reversePushConfig = decryptTree(JsonUtils.toMap(source.getReversePushConfig()));
        Object watermark = config.get(SyncConstants.CONFIG_WATERMARK);
        return SourceConfig.builder()
                .sourceId(source.getId())
                .tenantId(source.getTenantId())
                .code(source.getCode())
                .name(source.getName())
                .type(source.getType())
                .direction(source.getDirection())
                .syncMode(source.getSyncMode())
                .conflictStrategy(source.getConflictStrategy())
                .mergeFields(readStringList(source.getMergeFields()))
                .matchKeys(readMatchKeys(config))
                .targetOrgId(source.getTargetOrgId())
                .targetAppId(source.getTargetAppId())
                .autoCreateUser(isTrue(source.getAutoCreateUser(), true))
                .autoDisableUser(isTrue(source.getAutoDisableUser(), true))
                .autoDeleteUser(isTrue(source.getAutoDeleteUser(), false))
                .reversePushEnabled(isTrue(source.getReversePushEnabled(), false))
                .config(config)
                .fieldMapping(fieldMapping)
                .reversePushConfig(reversePushConfig)
                .watermark(watermark == null ? null : String.valueOf(watermark))
                .build();
    }

    private List<String> readMatchKeys(Map<String, Object> config) {
        Object value = config.get(SyncConstants.CONFIG_MATCH_KEYS);
        if (value instanceof List<?> list) {
            List<String> keys = new ArrayList<>();
            for (Object item : list) {
                if (item != null && !String.valueOf(item).isBlank()) {
                    keys.add(String.valueOf(item).trim());
                }
            }
            return keys.isEmpty() ? SyncConstants.DEFAULT_MATCH_KEYS : keys;
        }
        if (value instanceof String text && !text.isBlank()) {
            List<String> keys = new ArrayList<>();
            for (String part : text.split(",")) {
                if (!part.isBlank()) {
                    keys.add(part.trim());
                }
            }
            return keys.isEmpty() ? SyncConstants.DEFAULT_MATCH_KEYS : keys;
        }
        return SyncConstants.DEFAULT_MATCH_KEYS;
    }

    private Map<String, Object> decryptTree(Map<String, Object> raw) {
        Map<String, Object> result = new LinkedHashMap<>();
        raw.forEach((key, value) -> result.put(key, decryptValue(value)));
        return result;
    }

    @SuppressWarnings("unchecked")
    private Object decryptValue(Object value) {
        if (value instanceof Map<?, ?> map) {
            Map<String, Object> nested = new LinkedHashMap<>();
            ((Map<String, Object>) map).forEach((key, item) -> nested.put(key, decryptValue(item)));
            return nested;
        }
        if (value instanceof List<?> list) {
            List<Object> items = new ArrayList<>(list.size());
            for (Object item : list) {
                items.add(decryptValue(item));
            }
            return items;
        }
        if (value instanceof String text && dataCryptoService.isEncrypted(text)) {
            try {
                return dataCryptoService.decrypt(text);
            } catch (RuntimeException e) {
                // 绝不把密文或异常文本带出去
                throw new BizException(ErrorCode.ID_SOURCE_CONNECT_FAILED, "身份源凭据解密失败，请重新保存凭据");
            }
        }
        return value;
    }

    private List<String> readStringList(String json) {
        List<String> result = new ArrayList<>();
        if (json == null || json.isBlank()) {
            return result;
        }
        Object parsed = JsonUtils.parse(json, Object.class);
        if (parsed instanceof List<?> list) {
            for (Object item : list) {
                if (item != null && !String.valueOf(item).isBlank()) {
                    result.add(String.valueOf(item).trim());
                }
            }
            return result;
        }
        if (parsed instanceof Map<?, ?> map) {
            // {"email": true, "mobile": false} 形式：只取值为真的键
            for (Map.Entry<?, ?> entry : map.entrySet()) {
                if (entry.getKey() == null) {
                    continue;
                }
                String value = String.valueOf(entry.getValue());
                if (Boolean.parseBoolean(value)) {
                    result.add(String.valueOf(entry.getKey()).trim());
                }
            }
            return result;
        }
        if (parsed instanceof String text) {
            for (String part : text.split(",")) {
                if (!part.isBlank()) {
                    result.add(part.trim());
                }
            }
        }
        return result;
    }

    /** {@code data_types} 逗号串 → 大写集合；空串/NULL 回空集，语义是「不按分类过滤、全跑」。 */
    private Set<String> readDataTypeSet(String raw) {
        Set<String> result = new LinkedHashSet<>();
        if (raw == null || raw.isBlank()) {
            return result;
        }
        for (String part : raw.split(",")) {
            if (!part.isBlank()) {
                result.add(part.trim().toUpperCase(Locale.ROOT));
            }
        }
        return result;
    }

    private SyncRunContext newContext(SyncJobEntity job, IdSourceEntity source, SourceConfig cfg, String operator) {
        return SyncRunContext.builder()
                .tenantId(source.getTenantId())
                .sourceId(source.getId())
                .jobId(job == null ? null : job.getId())
                .sourceType(source.getType() == null ? null : source.getType().toUpperCase(Locale.ROOT))
                .dataTypes(readDataTypeSet(source.getDataTypes()))
                .conflictStrategy(source.getConflictStrategy())
                .mergeFields(cfg.getMergeFields())
                .matchKeys(cfg.getMatchKeys())
                .fieldMapping(cfg.safeFieldMapping())
                .autoCreateUser(cfg.isAutoCreateUser())
                .autoDisableUser(cfg.isAutoDisableUser())
                .autoDeleteUser(cfg.isAutoDeleteUser())
                .targetOrgId(source.getTargetOrgId())
                .rootOrgId(userWritePort.findRootOrgId(source.getTenantId()))
                .targetAppId(source.getTargetAppId())
                .operator(operator)
                .logAllActions(cfg.boolVal("logAllActions", false))
                .build();
    }

    private String resolveMode(IdSourceEntity source, IdentitySourceConnector connector, String requested) {
        String desired = requested != null && !requested.isBlank()
                ? requested.trim().toUpperCase(Locale.ROOT)
                : orDefault(source.getSyncMode(), SyncConstants.MODE_FULL).toUpperCase(Locale.ROOT);
        if (SyncConstants.MODE_REALTIME.equals(desired)) {
            desired = SyncConstants.MODE_INCREMENTAL;
        }
        if (!SyncConstants.MODE_INCREMENTAL.equals(desired) || !connector.capabilities().incremental()) {
            return SyncConstants.MODE_FULL;
        }
        String watermark = readWatermark(source);
        return watermark == null || watermark.isBlank() ? SyncConstants.MODE_FULL : SyncConstants.MODE_INCREMENTAL;
    }

    private String readWatermark(IdSourceEntity source) {
        Object value = JsonUtils.toMap(source.getConfig()).get(SyncConstants.CONFIG_WATERMARK);
        return value == null ? null : String.valueOf(value);
    }

    private Instant parseWatermark(String watermark) {
        if (watermark == null || watermark.isBlank()) {
            return null;
        }
        String value = watermark.trim();
        try {
            return Instant.parse(value);
        } catch (DateTimeParseException ignored) {
            // 兼容 "2024-05-01 10:00:00" 与带偏移量的写法
        }
        try {
            return OffsetDateTime.parse(value).toInstant();
        } catch (DateTimeParseException ignored) {
            // 继续尝试无时区格式
        }
        try {
            return LocalDateTime.parse(value.replace(' ', 'T')).toInstant(OffsetDateTime.now().getOffset());
        } catch (DateTimeParseException ignored) {
            log.warn("无法解析增量水位 {}，本次按全量同步处理", value);
            return null;
        }
    }

    // ============================== 明细日志 ==============================

    private void writeLog(SyncRunContext ctx, String action, String objectType, Long objectId,
                          String externalId, String objectName, String reason, Object diff) {
        if (ctx.isDryRun() || ctx.getJobId() == null) {
            return;
        }
        if (!shouldLog(ctx, action)) {
            return;
        }
        try {
            syncLogMapper.insert(SyncLogEntity.builder()
                    .tenantId(ctx.getTenantId())
                    .syncJobId(ctx.getJobId())
                    .idSourceId(ctx.getSourceId())
                    .action(action)
                    .objectType(objectType)
                    .objectId(objectId)
                    .externalId(truncate(externalId, EXTERNAL_ID_MAX))
                    .objectName(truncate(objectName, SYNC_LOG_NAME_MAX))
                    .reason(truncate(redact(reason), REASON_MAX))
                    .diff(diff == null ? null : JsonUtils.toJson(diff))
                    .build());
        } catch (RuntimeException e) {
            log.warn("写入同步明细失败 jobId={} action={}: {}", ctx.getJobId(), action, e.getMessage());
        }
    }

    /**
     * CREATE / UPDATE 默认不逐条落明细（一次全量可能几十万行），
     * SKIP / FAIL / DISABLE / DELETE 一律落库，用于追溯停用/删除的原因。
     * 需要全量明细时把 {@code config.logAllActions} 设为 true。
     */
    private boolean shouldLog(SyncRunContext ctx, String action) {
        if (ctx.isLogAllActions()) {
            return true;
        }
        return !SyncConstants.ACTION_CREATE.equals(action) && !SyncConstants.ACTION_UPDATE.equals(action);
    }

    // ============================== 通用工具 ==============================

    private IdSourceEntity requireSource(Long tenantId, Long sourceId) {
        IdSourceEntity source = findSource(tenantId, sourceId);
        if (source == null) {
            throw new BizException(ErrorCode.NOT_FOUND, "身份源不存在: " + sourceId);
        }
        return source;
    }

    private IdSourceEntity findSource(Long tenantId, Long sourceId) {
        if (tenantId == null || sourceId == null) {
            return null;
        }
        return idSourceMapper.selectOne(new LambdaQueryWrapper<IdSourceEntity>()
                .eq(IdSourceEntity::getTenantId, tenantId)
                .eq(IdSourceEntity::getId, sourceId)
                .last("LIMIT 1"));
    }

    private SyncJobEntity requireJob(Long tenantId, Long jobId) {
        SyncJobEntity job = syncJobMapper.selectOne(new LambdaQueryWrapper<SyncJobEntity>()
                .eq(SyncJobEntity::getTenantId, tenantId)
                .eq(SyncJobEntity::getId, jobId)
                .last("LIMIT 1"));
        if (job == null) {
            throw new BizException(ErrorCode.NOT_FOUND, "同步任务不存在: " + jobId);
        }
        return job;
    }

    private String providerType(SyncRunContext ctx) {
        return ctx.getSourceType() == null || ctx.getSourceType().isBlank()
                ? SyncConstants.TYPE_LDAP
                : ctx.getSourceType().toUpperCase(Locale.ROOT);
    }

    private Map<String, Object> sampleOf(SourceUser user, ApplyOutcome outcome) {
        Map<String, Object> sample = new LinkedHashMap<>();
        Map<String, Object> from = new LinkedHashMap<>();
        putIfPresent(from, "externalId", user.getExternalId());
        putIfPresent(from, "username", user.getUsername());
        putIfPresent(from, "displayName", user.getDisplayName());
        putIfPresent(from, "email", user.getEmail());
        putIfPresent(from, "mobile", user.getMobile());
        putIfPresent(from, "status", user.getStatus());
        if (!user.safeOrgExternalIds().isEmpty()) {
            from.put("orgExternalIds", user.safeOrgExternalIds());
        }
        sample.put("source", from);
        sample.put("action", outcome.action());
        sample.put("matched", outcome.matched());
        putIfPresent(sample, "matchedBy", outcome.matchedBy());
        if (outcome.userId() != null) {
            sample.put("userId", outcome.userId());
        }
        putIfPresent(sample, "reason", outcome.reason());
        return sample;
    }

    /** 异常文本统一脱敏：既走连接器的 URL 令牌打码，再兜一层通用凭据打码。 */
    private String safeReason(Throwable throwable) {
        if (throwable == null) {
            return "unknown";
        }
        return redact(HttpConnectorSupport.safeMessage(throwable));
    }

    static String redact(String text) {
        if (text == null || text.isBlank()) {
            return text;
        }
        return SENSITIVE_IN_TEXT.matcher(text).replaceAll("$1$2***");
    }

    private String job_trigger(String triggerType) {
        return orDefault(triggerType, SyncConstants.TRIGGER_MANUAL);
    }

    private void putIfPresent(Map<String, Object> target, String key, String value) {
        if (value != null && !value.isBlank()) {
            target.put(key, value);
        }
    }

    private boolean isTrue(Integer value, boolean defaultValue) {
        return value == null ? defaultValue : value != 0;
    }

    private String orDefault(String value, String defaultValue) {
        return value == null || value.isBlank() ? defaultValue : value;
    }

    private <T> T orDefault(T value, T defaultValue) {
        return value == null ? defaultValue : value;
    }

    private String truncate(String value, int max) {
        if (value == null) {
            return null;
        }
        String text = value.trim();
        return text.length() <= max ? text : text.substring(0, max);
    }
}
