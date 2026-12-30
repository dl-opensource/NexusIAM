package com.nexusiam.governance.service;

import com.baomidou.mybatisplus.core.conditions.query.LambdaQueryWrapper;
import com.baomidou.mybatisplus.core.metadata.IPage;
import com.baomidou.mybatisplus.extension.plugins.pagination.Page;
import com.nexusiam.audit.AuditCategory;
import com.nexusiam.authz.dto.AppGrantSaveRequest;
import com.nexusiam.authz.entity.RoleEntity;
import com.nexusiam.authz.service.AppGrantService;
import com.nexusiam.authz.service.RoleService;
import com.nexusiam.authz.service.SubjectRoleService;
import com.nexusiam.authz.support.SubjectTypes;
import com.nexusiam.common.api.BizException;
import com.nexusiam.common.api.ErrorCode;
import com.nexusiam.common.api.PageResult;
import com.nexusiam.common.event.IdentityEvent;
import com.nexusiam.common.event.IdentityEventPublisher;
import com.nexusiam.common.event.IdentityEvents;
import com.nexusiam.common.security.SecurityUtils;
import com.nexusiam.common.tenant.TenantContext;
import com.nexusiam.common.util.CsvUtils;
import com.nexusiam.governance.dto.AccessReviewQuery;
import com.nexusiam.governance.dto.AccessReviewSaveRequest;
import com.nexusiam.governance.dto.GovGrantSnapshot;
import com.nexusiam.governance.dto.ReviewItemDecisionRequest;
import com.nexusiam.governance.dto.ReviewItemQuery;
import com.nexusiam.governance.entity.GovAccessReviewEntity;
import com.nexusiam.governance.entity.GovAccessReviewItemEntity;
import com.nexusiam.governance.mapper.GovAccessReviewItemMapper;
import com.nexusiam.governance.mapper.GovAccessReviewMapper;
import com.nexusiam.governance.mapper.GovDirectoryMapper;
import com.nexusiam.governance.support.GovAudit;
import com.nexusiam.governance.support.GovConstants;
import com.nexusiam.governance.support.GovNotice;
import com.nexusiam.governance.support.GovTenants;
import com.nexusiam.governance.vo.AccessReviewItemVO;
import com.nexusiam.governance.vo.AccessReviewReportVO;
import com.nexusiam.governance.vo.AccessReviewVO;
import com.nexusiam.session.impl.RedisLockSupport;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.apache.commons.csv.CSVFormat;
import org.apache.commons.csv.CSVPrinter;
import org.springframework.scheduling.annotation.Scheduled;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import java.io.IOException;
import java.io.OutputStream;
import java.io.OutputStreamWriter;
import java.io.Writer;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.time.LocalDateTime;
import java.time.format.DateTimeFormatter;
import java.util.ArrayList;
import java.util.Collection;
import java.util.HashMap;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;

/**
 * 访问审查（权限复审）活动的编排：创建活动 → 生成授权快照 → 审查人逐条处置 → 收尾并输出报告。
 *
 * <p>几条贯穿全类的设计约束：</p>
 * <ul>
 *   <li><b>快照只读，落地只走授权模块。</b>读现有授权用 {@link GovDirectoryMapper} 的只读投影
 *       （{@code GovGrantSnapshot}），回收/收窄一律回到 {@link SubjectRoleService} 与
 *       {@link AppGrantService}：缓存失效、审计与领域事件都在授权模块里，绕过它的 UPDATE
 *       会让鉴权结果与库数据长期不一致。刻意不用 {@code AuthorizationQueryPort#revokeRole}：
 *       它没有 orgId 参数，而角色绑定的唯一键是 (主体, 角色, 组织范围)，
 *       缺 orgId 会把该主体在这个角色下的所有组织范围一并回收。</li>
 *   <li><b>计数是派生数据。</b>{@code total_items / reviewed_items / revoked_items} 每次变更后
 *       用 {@code selectDecisionGroup} 重算，不做 +/- 增量：处置可能失败或重复提交，
 *       增量计数错位后无法恢复，按明细重算则天然自愈。</li>
 *   <li><b>超时处置不在一个大事务里。</b>一次全租户快照可能有几万条明细，整体回滚会使活动
 *       持续停留在 IN_PROGRESS。逐条落库 + 末尾重算，失败的那条留给下一次扫描重试；
 *       只有全部处置完才置 COMPLETED。</li>
 * </ul>
 */
@Slf4j
@Service
@RequiredArgsConstructor
public class AccessReviewService {

    /** IN 子句与批量回查的分批大小，与 {@link GovDirectory} 保持一致。 */
    private static final int IN_BATCH = 800;

    /** 未显式指定时的单次快照上限，避免 TENANT 范围导致数据库过载。 */
    private static final int DEFAULT_SNAPSHOT_LIMIT = 20000;

    /** 超期扫描单次处理的活动数。 */
    private static final int OVERDUE_BATCH = 100;

    /** 报告里回收清单的上限；待处置清单按 {@code AccessReviewReportVO} 的约定限 200 条。 */
    private static final int REPORT_REVOKED_LIMIT = 2000;
    private static final int REPORT_PENDING_LIMIT = 200;

    /**
     * 导出的单批读取条数。
     *
     * <p>导出全量、不截断（合规交付物截断即失去意义），因此必须分页读：一次 TENANT 范围的审查
     * 可能有几万条明细，整包读进内存会耗尽堆，而导出不是紧急任务。</p>
     */
    private static final int EXPORT_BATCH = 500;

    /**
     * 导出表头。用中文列名而非实体字段名：这份文件供人阅读、归档与递交外审，不回读导入。
     */
    private static final String[] EXPORT_COLUMNS = {
            "明细ID", "主体类型", "主体名称", "主体ID", "授权类型", "授权内容",
            "组织范围ID", "应用内角色", "授权到期时间", "授权此刻是否生效",
            "审查人", "处置结论", "处置意见", "处置时间", "已落地", "快照时间"
    };

    /** 导出文件里的时间列。不用 ISO 格式：这是给审计方看的表格，不是接口报文。 */
    private static final DateTimeFormatter EXPORT_TIME = DateTimeFormatter.ofPattern("yyyy-MM-dd HH:mm:ss");

    private static final DateTimeFormatter CODE_DATE = DateTimeFormatter.ofPattern("yyyyMMdd");

    /** 审查活动编码前缀，与 {@code AccessReviewSaveRequest} 里承诺的 AR-yyyyMMdd-序号 一致。 */
    private static final String CODE_PREFIX = "AR-";

    private static final String LOCK_OVERDUE_SWEEP = "governance:access-review-overdue-sweep";

    /**
     * 开销最大的定时任务：单轮最多 {@code OVERDUE_BATCH} 个活动，每个活动要把全部未决策明细
     * 按默认动作处置（fail-closed 时逐条真实回收授权），并同步发通知。
     * TTL 取 30 分钟：异常终止的节点多占用一段锁时间优于两个节点同时回收同一批授权。
     */
    private static final Duration LOCK_TTL = Duration.ofMinutes(30);

    private final GovAccessReviewMapper reviewMapper;
    private final GovAccessReviewItemMapper itemMapper;
    private final GovDirectoryMapper directoryMapper;
    private final GovDirectory directory;
    private final GovNotifier notifier;
    private final GovAudit govAudit;
    private final RoleService roleService;
    private final SubjectRoleService subjectRoleService;
    private final AppGrantService appGrantService;
    private final RedisLockSupport lockSupport;
    private final IdentityEventPublisher eventPublisher;

    // ============================== 活动查询 ==============================

    public PageResult<AccessReviewVO> page(Long tenantId, AccessReviewQuery query) {
        LambdaQueryWrapper<GovAccessReviewEntity> wrapper = new LambdaQueryWrapper<GovAccessReviewEntity>()
                .in(GovAccessReviewEntity::getTenantId, GovTenants.readScope(tenantId))
                .eq(notBlank(query.getStatus()), GovAccessReviewEntity::getStatus, upper(query.getStatus()))
                .eq(notBlank(query.getScopeType()), GovAccessReviewEntity::getScopeType, upper(query.getScopeType()))
                .eq(notBlank(query.getReviewerStrategy()), GovAccessReviewEntity::getReviewerStrategy,
                        upper(query.getReviewerStrategy()))
                .orderByDesc(GovAccessReviewEntity::getId);
        String keyword = query.getKeyword();
        if (keyword != null) {
            wrapper.and(w -> w.like(GovAccessReviewEntity::getName, keyword)
                    .or().like(GovAccessReviewEntity::getCode, keyword));
        }
        LocalDateTime now = LocalDateTime.now();
        if (Boolean.TRUE.equals(query.getOverdue())) {
            // 到期时刻是 started_at + duration_days 的计算列，只能在 SQL 里表达
            wrapper.eq(GovAccessReviewEntity::getStatus, GovConstants.REVIEW_IN_PROGRESS)
                    .isNotNull(GovAccessReviewEntity::getStartedAt)
                    .apply("DATE_ADD(started_at, INTERVAL duration_days DAY) <= {0}", now);
        } else if (Boolean.FALSE.equals(query.getOverdue())) {
            wrapper.and(w -> w.ne(GovAccessReviewEntity::getStatus, GovConstants.REVIEW_IN_PROGRESS)
                    .or().isNull(GovAccessReviewEntity::getStartedAt)
                    .or().apply("DATE_ADD(started_at, INTERVAL duration_days DAY) > {0}", now));
        }
        if (query.getCompletionBelow() != null) {
            int percent = Math.max(0, Math.min(100, query.getCompletionBelow()));
            wrapper.apply("total_items > 0 AND reviewed_items * 100 < {0} * total_items", percent);
        }
        IPage<GovAccessReviewEntity> page = reviewMapper.selectPage(
                Page.of(query.getPageNum(), query.getPageSize()), wrapper);
        List<AccessReviewVO> records = page.getRecords().stream()
                .map(entity -> toVO(tenantId, entity))
                .toList();
        return PageResult.of(records, page.getTotal(), page.getCurrent(), page.getSize());
    }

    public AccessReviewVO get(Long tenantId, Long id) {
        return toVO(tenantId, requireReview(tenantId, id));
    }

    public GovAccessReviewEntity requireReview(Long tenantId, Long id) {
        GovAccessReviewEntity entity = id == null ? null : reviewMapper.selectOne(
                new LambdaQueryWrapper<GovAccessReviewEntity>()
                        .eq(GovAccessReviewEntity::getId, id)
                        .in(GovAccessReviewEntity::getTenantId, GovTenants.readScope(tenantId))
                        .last("LIMIT 1"));
        if (entity == null) {
            throw new BizException(ErrorCode.NOT_FOUND, "访问审查活动不存在: " + id);
        }
        return entity;
    }

    /** 写路径：平台下发的活动（tenant_id = 0）只有平台管理员或租户旁路上下文可改。 */
    private GovAccessReviewEntity requireOwnedReview(Long tenantId, Long id) {
        GovAccessReviewEntity entity = requireReview(tenantId, id);
        if (!GovTenants.canMutate(entity.getTenantId(), tenantId)) {
            throw new BizException(ErrorCode.TENANT_FORBIDDEN, "该审查活动由平台下发，租户不可变更");
        }
        return entity;
    }

    // ============================== 活动维护 ==============================

    @Transactional(rollbackFor = Exception.class)
    public Long create(Long tenantId, AccessReviewSaveRequest request, String operator) {
        long tenant = GovTenants.nullToPlatform(tenantId);
        validateScope(tenant, request);
        String code = notBlank(request.getCode()) ? request.getCode().trim() : nextCode(tenant);
        if (reviewMapper.selectByCode(tenant, code) != null) {
            throw new BizException(ErrorCode.CONFLICT, "审查活动编码已存在: " + code);
        }
        GovAccessReviewEntity entity = GovAccessReviewEntity.builder()
                .tenantId(tenant)
                .code(code)
                .name(request.getName().trim())
                .scopeType(upper(request.getScopeType()))
                .scopeIds(joinIds(request.getScopeIds()))
                .reviewerStrategy(upperOr(request.getReviewerStrategy(), GovConstants.REVIEWER_ORG_LEADER))
                .reviewerIds(joinIds(request.getReviewerIds()))
                .durationDays(request.getDurationDays() == null ? 7 : request.getDurationDays())
                .autoRevokeOnTimeout(Boolean.TRUE.equals(request.getAutoRevokeOnTimeout()) ? 1 : 0)
                .status(GovConstants.REVIEW_DRAFT)
                .totalItems(0)
                .reviewedItems(0)
                .revokedItems(0)
                .createdBy(operator)
                .build();
        reviewMapper.insert(entity);
        govAudit.record(tenant, AuditCategory.COMPLIANCE, "access_review.created", operator,
                "ACCESS_REVIEW", String.valueOf(entity.getId()), code, "ACCESS_REVIEW:" + entity.getId(),
                GovAudit.details("name", entity.getName(), "scopeType", entity.getScopeType(),
                        "scopeIds", entity.getScopeIds(), "reviewerStrategy", entity.getReviewerStrategy(),
                        "durationDays", entity.getDurationDays(),
                        "autoRevokeOnTimeout", entity.getAutoRevokeOnTimeout()));
        if (!Boolean.FALSE.equals(request.getStartImmediately())) {
            generateItems(tenant, entity.getId(), request.getSnapshotLimit(), request.getDescription(), operator);
        }
        return entity.getId();
    }

    /**
     * 更新活动。
     *
     * <p>范围与审查人策略只允许在 DRAFT 阶段改：明细是快照时刻的事实，活动开始后改范围会让
     * 已审明细与活动声称的范围不一致，报告失去合规意义。窗口天数与超时动作任何时候可改，
     * 这是审查快超期时的补救手段。</p>
     */
    @Transactional(rollbackFor = Exception.class)
    public void update(Long tenantId, Long id, AccessReviewSaveRequest request, String operator) {
        GovAccessReviewEntity entity = requireOwnedReview(tenantId, id);
        boolean draft = GovConstants.REVIEW_DRAFT.equals(entity.getStatus());
        if (isFinal(entity.getStatus())) {
            throw new BizException(ErrorCode.OPERATION_NOT_ALLOWED, "已结束的活动不可修改，请新建一次审查");
        }
        validateScope(entity.getTenantId(), request);
        String code = notBlank(request.getCode()) ? request.getCode().trim() : entity.getCode();
        if (!code.equals(entity.getCode())) {
            GovAccessReviewEntity conflict = reviewMapper.selectByCode(entity.getTenantId(), code);
            if (conflict != null && !conflict.getId().equals(entity.getId())) {
                throw new BizException(ErrorCode.CONFLICT, "审查活动编码已存在: " + code);
            }
            entity.setCode(code);
        }
        if (!draft) {
            String scopeType = upper(request.getScopeType());
            String scopeIds = joinIds(request.getScopeIds());
            String strategy = upperOr(request.getReviewerStrategy(), entity.getReviewerStrategy());
            String reviewerIds = joinIds(request.getReviewerIds());
            if (!scopeType.equals(entity.getScopeType()) || !nullToEmpty(scopeIds).equals(nullToEmpty(entity.getScopeIds()))
                    || !strategy.equals(entity.getReviewerStrategy())
                    || !nullToEmpty(reviewerIds).equals(nullToEmpty(entity.getReviewerIds()))) {
                throw new BizException(ErrorCode.OPERATION_NOT_ALLOWED,
                        "活动已开始拍快照，审查范围与审查人策略不可再修改；如需调整请新建活动");
            }
        } else {
            entity.setScopeType(upper(request.getScopeType()));
            entity.setScopeIds(joinIds(request.getScopeIds()));
            entity.setReviewerStrategy(upperOr(request.getReviewerStrategy(), GovConstants.REVIEWER_ORG_LEADER));
            entity.setReviewerIds(joinIds(request.getReviewerIds()));
        }
        entity.setName(request.getName().trim());
        entity.setDurationDays(request.getDurationDays() == null ? entity.getDurationDays() : request.getDurationDays());
        entity.setAutoRevokeOnTimeout(Boolean.TRUE.equals(request.getAutoRevokeOnTimeout()) ? 1 : 0);
        reviewMapper.updateById(entity);
        govAudit.record(entity.getTenantId(), AuditCategory.COMPLIANCE, "access_review.updated", operator,
                "ACCESS_REVIEW", String.valueOf(entity.getId()), entity.getCode(),
                "ACCESS_REVIEW:" + entity.getId(),
                GovAudit.details("name", entity.getName(), "durationDays", entity.getDurationDays(),
                        "autoRevokeOnTimeout", entity.getAutoRevokeOnTimeout()));
    }

    /**
     * 删除活动。已经产生过决策的活动拒绝删除：明细是复审的合规留痕，删掉活动会让报告无法复现，
     * 正确做法是 {@link #cancel} 作废。未产生决策时连同明细一起清掉，避免留下孤儿快照。
     */
    @Transactional(rollbackFor = Exception.class)
    public void delete(Long tenantId, Long id, String operator) {
        GovAccessReviewEntity entity = requireOwnedReview(tenantId, id);
        int reviewed = entity.getReviewedItems() == null ? 0 : entity.getReviewedItems();
        if (reviewed > 0) {
            throw new BizException(ErrorCode.OPERATION_NOT_ALLOWED,
                    "该活动已有 " + reviewed + " 条处置记录，属于合规留痕不可删除，请改为作废");
        }
        itemMapper.delete(new LambdaQueryWrapper<GovAccessReviewItemEntity>()
                .eq(GovAccessReviewItemEntity::getTenantId, entity.getTenantId())
                .eq(GovAccessReviewItemEntity::getReviewId, entity.getId()));
        reviewMapper.deleteById(entity.getId());
        govAudit.record(entity.getTenantId(), AuditCategory.COMPLIANCE, "access_review.deleted", operator,
                "ACCESS_REVIEW", String.valueOf(entity.getId()), entity.getCode(),
                "ACCESS_REVIEW:" + entity.getId(), GovAudit.details("status", entity.getStatus()));
    }

    /** 作废活动：在途明细保持原样（不再可处置），报告仍可回看已做出的决策。 */
    @Transactional(rollbackFor = Exception.class)
    public void cancel(Long tenantId, Long id, String reason, String operator) {
        GovAccessReviewEntity entity = requireOwnedReview(tenantId, id);
        if (isFinal(entity.getStatus())) {
            throw new BizException(ErrorCode.OPERATION_NOT_ALLOWED, "活动已结束，无需作废");
        }
        entity.setStatus(GovConstants.REVIEW_CANCELLED);
        entity.setFinishedAt(LocalDateTime.now());
        reviewMapper.updateById(entity);
        govAudit.record(entity.getTenantId(), AuditCategory.COMPLIANCE, "access_review.cancelled", operator,
                "ACCESS_REVIEW", String.valueOf(entity.getId()), entity.getCode(),
                "ACCESS_REVIEW:" + entity.getId(), GovAudit.details("reason", reason));
    }

    // ============================== 快照生成 ==============================

    /**
     * 拍下当前授权生成审查明细，并把活动推进到 IN_PROGRESS。
     *
     * <p>可重复调用：已存在的 (授权类型, 授权行主键) 不重复建明细、不覆盖已有决策，
     * 只补上快照之后新出现的授权，使审查期间新授予的权限能被第二轮生成纳入。</p>
     *
     * @return 本次新建的明细数
     */
    @Transactional(rollbackFor = Exception.class)
    public int generateItems(Long tenantId, Long id, Integer snapshotLimit, String description, String operator) {
        GovAccessReviewEntity review = requireOwnedReview(tenantId, id);
        if (isFinal(review.getStatus())) {
            throw new BizException(ErrorCode.OPERATION_NOT_ALLOWED, "已结束的活动不能再生成审查明细");
        }
        int limit = snapshotLimit == null || snapshotLimit <= 0 ? DEFAULT_SNAPSHOT_LIMIT : snapshotLimit;
        LocalDateTime now = LocalDateTime.now();
        List<GovGrantSnapshot> snapshots = collectSnapshots(review.getTenantId(), review, limit, now);
        Set<String> existing = existingGrantKeys(review);
        List<GovGrantSnapshot> fresh = snapshots.stream()
                .filter(row -> !existing.contains(grantKey(grantTypeOf(row), row.getId())))
                .toList();
        if (GovConstants.REVIEW_DRAFT.equals(review.getStatus())) {
            review.setStatus(GovConstants.REVIEW_IN_PROGRESS);
            review.setStartedAt(now);
        }
        int created = 0;
        if (!fresh.isEmpty()) {
            ReviewerAssignment assignment = new ReviewerAssignment(review, now);
            SnapshotNames names = new SnapshotNames(review.getTenantId(), fresh);
            for (GovGrantSnapshot row : fresh) {
                itemMapper.insert(GovAccessReviewItemEntity.builder()
                        .tenantId(review.getTenantId())
                        .reviewId(review.getId())
                        .subjectType(SubjectTypes.normalize(row.getSubjectType()))
                        .subjectId(row.getSubjectId())
                        .subjectName(names.subjectNameOf(row))
                        .grantType(grantTypeOf(row))
                        .grantId(row.getId())
                        .grantName(names.grantNameOf(row))
                        .reviewerId(assignment.reviewerOf(row))
                        .decision(GovConstants.DECISION_PENDING)
                        .applied(0)
                        .build());
                created++;
            }
        }
        reviewMapper.updateById(review);
        recalc(review, now);
        notifyReviewers(review, description);
        govAudit.record(review.getTenantId(), AuditCategory.COMPLIANCE, "access_review.started", operator,
                "ACCESS_REVIEW", String.valueOf(review.getId()), review.getCode(),
                "ACCESS_REVIEW:" + review.getId(),
                GovAudit.details("scopeType", review.getScopeType(), "scopeIds", review.getScopeIds(),
                        "snapshotCandidates", snapshots.size(), "created", created,
                        "skippedExisting", snapshots.size() - fresh.size(), "limit", limit));

        eventPublisher.publish(IdentityEvent.of(IdentityEvents.ACCESS_REVIEW_STARTED, review.getTenantId())
                .with("reviewId", review.getId())
                .with("code", review.getCode())
                .with("scopeType", review.getScopeType())
                .with("created", created));
        log.info("访问审查快照完成 review={} tenant={} candidates={} created={}",
                review.getId(), review.getTenantId(), snapshots.size(), created);
        return created;
    }

    /** 按活动范围收集待审查的授权行，多次查询的结果按 (授权类型, 主键) 去重合并。 */
    private List<GovGrantSnapshot> collectSnapshots(Long tenantId, GovAccessReviewEntity review,
                                                    int limit, LocalDateTime now) {
        Map<String, GovGrantSnapshot> merged = new LinkedHashMap<>();
        List<Long> scopeIds = parseIds(review.getScopeIds());
        switch (review.getScopeType() == null ? GovConstants.SCOPE_TENANT : review.getScopeType()) {
            case GovConstants.SCOPE_ROLE -> {
                if (scopeIds.isEmpty()) {
                    throw new BizException(ErrorCode.BAD_REQUEST, "ROLE 范围必须指定至少一个角色");
                }
                addRows(merged, GovConstants.GRANT_ROLE, directoryMapper.selectReviewableRoleBindings(
                        tenantId, scopeIds, null, null, null, now, limit));
            }
            case GovConstants.SCOPE_APP -> {
                if (scopeIds.isEmpty()) {
                    throw new BizException(ErrorCode.BAD_REQUEST, "APP 范围必须指定至少一个应用");
                }
                addRows(merged, GovConstants.GRANT_APP, directoryMapper.selectReviewableAppGrants(
                        tenantId, scopeIds, null, null, now, limit));
            }
            case GovConstants.SCOPE_ORG -> {
                if (scopeIds.isEmpty()) {
                    throw new BizException(ErrorCode.BAD_REQUEST, "ORG 范围必须指定至少一个组织");
                }
                Set<Long> orgIds = new LinkedHashSet<>();
                for (Long orgId : scopeIds) {
                    orgIds.addAll(directory.subtreeOrgIds(tenantId, orgId));
                }
                // 组织作为「生效范围」的角色绑定
                for (List<Long> batch : GovDirectory.partition(orgIds, IN_BATCH)) {
                    addRows(merged, GovConstants.GRANT_ROLE, directoryMapper.selectReviewableRoleBindings(
                            tenantId, null, batch, null, null, now, limit));
                }
                // 组织自身作为主体持有的授权
                addSubjectRows(merged, tenantId, SubjectTypes.ORG, orgIds, now, limit);
                // 组织下用户持有的授权
                addSubjectRows(merged, tenantId, SubjectTypes.USER,
                        new LinkedHashSet<>(directory.userIdsInOrgs(tenantId, orgIds)), now, limit);
            }
            default -> {
                addRows(merged, GovConstants.GRANT_ROLE, directoryMapper.selectReviewableRoleBindings(
                        tenantId, null, null, null, null, now, limit));
                addRows(merged, GovConstants.GRANT_APP, directoryMapper.selectReviewableAppGrants(
                        tenantId, null, null, null, now, limit));
            }
        }
        List<GovGrantSnapshot> all = new ArrayList<>(merged.values());
        if (all.size() > limit) {
            // 范围过滤是多条 SQL 分别 LIMIT 后合并的，总量仍可能超限；截断并留痕，
            // 提示把范围拆细，避免一次快照写入几十万条明细
            log.warn("访问审查快照超出上限，已截断 review={} tenant={} size={} limit={}",
                    review.getId(), tenantId, all.size(), limit);
            return all.subList(0, limit);
        }
        return all;
    }

    private void addSubjectRows(Map<String, GovGrantSnapshot> merged, Long tenantId, String subjectType,
                                Collection<Long> subjectIds, LocalDateTime now, int limit) {
        for (List<Long> batch : GovDirectory.partition(subjectIds, IN_BATCH)) {
            addRows(merged, GovConstants.GRANT_ROLE, directoryMapper.selectReviewableRoleBindings(
                    tenantId, null, null, subjectType, batch, now, limit));
            if (!SubjectTypes.APP_GRANT_TYPES.contains(subjectType)) {
                continue;
            }
            addRows(merged, GovConstants.GRANT_APP, directoryMapper.selectReviewableAppGrants(
                    tenantId, null, subjectType, batch, now, limit));
        }
    }

    private void addRows(Map<String, GovGrantSnapshot> merged, String grantType, List<GovGrantSnapshot> rows) {
        if (rows == null) {
            return;
        }
        for (GovGrantSnapshot row : rows) {
            if (row == null || row.getId() == null || row.getSubjectId() == null) {
                continue;
            }
            merged.putIfAbsent(grantKey(grantType, row.getId()), row);
        }
    }

    private Set<String> existingGrantKeys(GovAccessReviewEntity review) {
        Set<String> keys = new LinkedHashSet<>();
        List<GovAccessReviewItemEntity> items = itemMapper.selectList(
                new LambdaQueryWrapper<GovAccessReviewItemEntity>()
                        .select(GovAccessReviewItemEntity::getGrantType, GovAccessReviewItemEntity::getGrantId)
                        .eq(GovAccessReviewItemEntity::getTenantId, review.getTenantId())
                        .eq(GovAccessReviewItemEntity::getReviewId, review.getId()));
        for (GovAccessReviewItemEntity item : items) {
            keys.add(grantKey(item.getGrantType(), item.getGrantId()));
        }
        return keys;
    }

    private static String grantKey(String grantType, Long grantId) {
        return grantType + ":" + grantId;
    }

    /** 角色绑定记为 ROLE，应用授权记为 APP，与 {@code GovGrantSnapshot} 的来源表一一对应。 */
    private static String grantTypeOf(GovGrantSnapshot row) {
        return row.getAppId() != null ? GovConstants.GRANT_APP : GovConstants.GRANT_ROLE;
    }

    /**
     * 一次快照的展示名批量解析结果。
     *
     * <p>明细上的 {@code subject_name / grant_name} 是合规留痕，活动结束后即使对象被删也要能还原
     * 当时谁持有什么。逐条解析会退化成 N+1，因此按主体类型分组、按角色/应用/组织各一次 IN 查询
     * 批量取回。解析不到的降级为 {@code 类型:ID}，不留空。</p>
     */
    private final class SnapshotNames {

        private final Map<String, Map<Long, String>> subjectNames = new HashMap<>();
        private final Map<Long, String> roleNames;
        private final Map<Long, String> appNames;
        private final Map<Long, String> orgNames;

        private SnapshotNames(Long tenantId, List<GovGrantSnapshot> rows) {
            Map<String, Set<Long>> idsBySubjectType = new LinkedHashMap<>();
            Set<Long> roleIds = new LinkedHashSet<>();
            Set<Long> appIds = new LinkedHashSet<>();
            Set<Long> orgIds = new LinkedHashSet<>();
            for (GovGrantSnapshot row : rows) {
                idsBySubjectType.computeIfAbsent(SubjectTypes.normalize(row.getSubjectType()),
                        type -> new LinkedHashSet<>()).add(row.getSubjectId());
                if (row.getAppId() != null) {
                    appIds.add(row.getAppId());
                } else {
                    if (row.getRoleId() != null) {
                        roleIds.add(row.getRoleId());
                    }
                    if (row.getOrgId() != null) {
                        orgIds.add(row.getOrgId());
                    }
                }
            }
            idsBySubjectType.forEach((type, ids) -> subjectNames.put(type, directory.subjectNames(tenantId, type, ids)));
            this.roleNames = directory.roleNames(tenantId, roleIds);
            this.appNames = directory.appNames(appIds);
            this.orgNames = directory.orgNames(orgIds);
        }

        private String subjectNameOf(GovGrantSnapshot row) {
            String subjectType = SubjectTypes.normalize(row.getSubjectType());
            Map<Long, String> names = subjectNames.getOrDefault(subjectType, Map.of());
            String name = names.get(row.getSubjectId());
            return truncate(name == null || name.isBlank()
                    ? subjectType + ":" + row.getSubjectId() : name, 128);
        }

        private String grantNameOf(GovGrantSnapshot row) {
            if (row.getAppId() != null) {
                String appName = nameOr(appNames, row.getAppId(), "APP");
                return truncate(row.getAppRole() == null || row.getAppRole().isBlank()
                        ? appName : appName + "/" + row.getAppRole(), 128);
            }
            String roleName = nameOr(roleNames, row.getRoleId(), "ROLE");
            if (row.getOrgId() == null) {
                return truncate(roleName, 128);
            }
            // 组织范围是角色绑定唯一键的一部分，必须进快照名，否则同名不同范围的两条明细无法区分
            return truncate(roleName + "@" + nameOr(orgNames, row.getOrgId(), "ORG"), 128);
        }

        private String nameOr(Map<Long, String> names, Long id, String type) {
            if (id == null) {
                return type + ":?";
            }
            String name = names.get(id);
            return name == null || name.isBlank() ? type + ":" + id : name;
        }
    }

    // ============================== 明细查询 ==============================

    public PageResult<AccessReviewItemVO> items(Long tenantId, Long reviewId, ReviewItemQuery query) {
        GovAccessReviewEntity review = requireReview(tenantId, reviewId);
        LambdaQueryWrapper<GovAccessReviewItemEntity> wrapper = baseItemWrapper(review.getTenantId(), reviewId, query);
        if (Boolean.TRUE.equals(query.getOnlyMine())) {
            wrapper.eq(GovAccessReviewItemEntity::getReviewerId, requireCurrentUserId());
        }
        IPage<GovAccessReviewItemEntity> page = itemMapper.selectPage(
                Page.of(query.getPageNum(), query.getPageSize()), wrapper);
        List<AccessReviewItemVO> records = enrich(tenantId, page.getRecords());
        return PageResult.of(records, page.getTotal(), page.getCurrent(), page.getSize());
    }

    public AccessReviewItemVO item(Long tenantId, Long itemId) {
        GovAccessReviewItemEntity entity = requireItem(tenantId, itemId);
        return enrich(tenantId, List.of(entity)).get(0);
    }

    /**
     * 审查人自己的待处置队列。
     *
     * <p>{@code decision} 留空即只看 PENDING，这是审查人门户的默认视图；
     * 查看已处置历史需显式传 KEEP/REVOKE/MODIFY。</p>
     */
    public PageResult<AccessReviewItemVO> myItems(Long tenantId, Long reviewerId, ReviewItemQuery query) {
        LambdaQueryWrapper<GovAccessReviewItemEntity> wrapper = new LambdaQueryWrapper<GovAccessReviewItemEntity>()
                .in(GovAccessReviewItemEntity::getTenantId, GovTenants.readScope(tenantId))
                .eq(GovAccessReviewItemEntity::getReviewerId, reviewerId)
                .eq(notBlank(query.getGrantType()), GovAccessReviewItemEntity::getGrantType, upper(query.getGrantType()))
                .eq(notBlank(query.getSubjectType()), GovAccessReviewItemEntity::getSubjectType,
                        upper(query.getSubjectType()))
                .eq(query.getSubjectId() != null, GovAccessReviewItemEntity::getSubjectId, query.getSubjectId())
                .orderByAsc(GovAccessReviewItemEntity::getId);
        if (notBlank(query.getDecision())) {
            wrapper.eq(GovAccessReviewItemEntity::getDecision, upper(query.getDecision()));
        } else {
            wrapper.eq(GovAccessReviewItemEntity::getDecision, GovConstants.DECISION_PENDING);
        }
        String keyword = query.getKeyword();
        if (keyword != null) {
            wrapper.and(w -> w.like(GovAccessReviewItemEntity::getSubjectName, keyword)
                    .or().like(GovAccessReviewItemEntity::getGrantName, keyword));
        }
        IPage<GovAccessReviewItemEntity> page = itemMapper.selectPage(
                Page.of(query.getPageNum(), query.getPageSize()), wrapper);
        List<AccessReviewItemVO> records = enrich(tenantId, page.getRecords());
        return PageResult.of(records, page.getTotal(), page.getCurrent(), page.getSize());
    }

    public long myPendingCount(Long tenantId, Long reviewerId) {
        Long count = itemMapper.selectCount(new LambdaQueryWrapper<GovAccessReviewItemEntity>()
                .in(GovAccessReviewItemEntity::getTenantId, GovTenants.readScope(tenantId))
                .eq(GovAccessReviewItemEntity::getReviewerId, reviewerId)
                .eq(GovAccessReviewItemEntity::getDecision, GovConstants.DECISION_PENDING));
        return count == null ? 0L : count;
    }

    private LambdaQueryWrapper<GovAccessReviewItemEntity> baseItemWrapper(Long tenantId, Long reviewId,
                                                                          ReviewItemQuery query) {
        LambdaQueryWrapper<GovAccessReviewItemEntity> wrapper = new LambdaQueryWrapper<GovAccessReviewItemEntity>()
                .eq(GovAccessReviewItemEntity::getTenantId, tenantId)
                .eq(GovAccessReviewItemEntity::getReviewId, reviewId)
                .eq(notBlank(query.getDecision()), GovAccessReviewItemEntity::getDecision, upper(query.getDecision()))
                .eq(notBlank(query.getGrantType()), GovAccessReviewItemEntity::getGrantType, upper(query.getGrantType()))
                .eq(notBlank(query.getSubjectType()), GovAccessReviewItemEntity::getSubjectType,
                        upper(query.getSubjectType()))
                .eq(query.getSubjectId() != null, GovAccessReviewItemEntity::getSubjectId, query.getSubjectId())
                .eq(query.getReviewerId() != null, GovAccessReviewItemEntity::getReviewerId, query.getReviewerId())
                .orderByAsc(GovAccessReviewItemEntity::getId);
        if (query.getApplied() != null) {
            wrapper.eq(GovAccessReviewItemEntity::getApplied, Boolean.TRUE.equals(query.getApplied()) ? 1 : 0);
        }
        String keyword = query.getKeyword();
        if (keyword != null) {
            wrapper.and(w -> w.like(GovAccessReviewItemEntity::getSubjectName, keyword)
                    .or().like(GovAccessReviewItemEntity::getGrantName, keyword));
        }
        return wrapper;
    }

    private GovAccessReviewItemEntity requireItem(Long tenantId, Long itemId) {
        GovAccessReviewItemEntity entity = requireExistingItem(itemId);
        if (!GovTenants.readScope(tenantId).contains(entity.getTenantId())) {
            throw new BizException(ErrorCode.NOT_FOUND, "审查明细不存在: " + itemId);
        }
        return entity;
    }

    /** 只按主键取，不套租户范围；校验方式由调用方决定。 */
    private GovAccessReviewItemEntity requireExistingItem(Long itemId) {
        GovAccessReviewItemEntity entity = itemId == null ? null : itemMapper.selectById(itemId);
        if (entity == null) {
            throw new BizException(ErrorCode.NOT_FOUND, "审查明细不存在: " + itemId);
        }
        return entity;
    }

    /**
     * 回填明细上不属于快照列的实时信息：组织范围、应用内角色、到期时间与「授权是否还在」。
     *
     * <p>快照之后授权可能已被其他流程收走（到期清扫、人工回收、另一场审查），审查人必须看到该状态，
     * 否则会对已不存在的授权执行回收并收到报错。全部按主键批量回查，避免逐条 N+1。</p>
     */
    private List<AccessReviewItemVO> enrich(Long tenantId, List<GovAccessReviewItemEntity> items) {
        if (items == null || items.isEmpty()) {
            return List.of();
        }
        Map<Long, GovGrantSnapshot> roleRows = loadGrantRows(items, GovConstants.GRANT_ROLE,
                ids -> directoryMapper.selectRoleBindingsByIds(ids));
        Map<Long, GovGrantSnapshot> appRows = loadGrantRows(items, GovConstants.GRANT_APP,
                ids -> directoryMapper.selectAppGrantsByIds(ids));
        Set<Long> reviewerIds = new LinkedHashSet<>();
        items.forEach(item -> {
            if (item.getReviewerId() != null) {
                reviewerIds.add(item.getReviewerId());
            }
        });
        Map<Long, String> reviewerNames = reviewerIds.isEmpty()
                ? Map.of() : directory.userNames(tenantId, reviewerIds);
        LocalDateTime now = LocalDateTime.now();
        List<AccessReviewItemVO> result = new ArrayList<>(items.size());
        for (GovAccessReviewItemEntity item : items) {
            AccessReviewItemVO vo = AccessReviewItemVO.from(item);
            vo.setReviewerName(item.getReviewerId() == null ? null : reviewerNames.get(item.getReviewerId()));
            GovGrantSnapshot live = GovConstants.GRANT_APP.equals(item.getGrantType())
                    ? appRows.get(item.getGrantId()) : roleRows.get(item.getGrantId());
            if (live == null) {
                vo.setGrantStillActive(false);
            } else {
                vo.setOrgId(live.getOrgId());
                vo.setAppRole(live.getAppRole());
                vo.setGrantExpireAt(live.getExpireAt());
                boolean expired = live.getExpireAt() != null && !live.getExpireAt().isAfter(now);
                boolean revoked = live.getStatus() != null && !SubjectRoleService.STATUS_ACTIVE.equals(live.getStatus());
                vo.setGrantStillActive(!expired && !revoked);
            }
            result.add(vo);
        }
        return result;
    }

    private Map<Long, GovGrantSnapshot> loadGrantRows(List<GovAccessReviewItemEntity> items, String grantType,
                                                      java.util.function.Function<Collection<Long>,
                                                              List<GovGrantSnapshot>> loader) {
        Set<Long> ids = new LinkedHashSet<>();
        for (GovAccessReviewItemEntity item : items) {
            if (grantType.equals(item.getGrantType()) && item.getGrantId() != null) {
                ids.add(item.getGrantId());
            }
        }
        Map<Long, GovGrantSnapshot> rows = new HashMap<>();
        for (List<Long> batch : GovDirectory.partition(ids, IN_BATCH)) {
            List<GovGrantSnapshot> loaded = loader.apply(batch);
            if (loaded != null) {
                loaded.forEach(row -> rows.put(row.getId(), row));
            }
        }
        return rows;
    }

    // ============================== 处置 ==============================

    /**
     * 审查人自助处置：按主键定位，再用明细自身的租户做归属校验。
     *
     * <p><b>不能用调用方的当前租户去查这条明细。</b>平台管理员切到租户 B 期间，"/my-items"
     * 按归属租户 A 列出待办，行内处置若按 B 查就会报「审查明细不存在」。</p>
     *
     * <p><b>也不能一律限定为归属租户。</b>同一端点承担兜底语义（未分配明细由租户管理员或持
     * {@code review:run} 的合规官处置），限定后平台管理员无法为目标租户收尾。</p>
     *
     * <p>因此先按 id 取实体、再校验归属：{@link SecurityUtils#requireHomeTenantOrAdmin} 对平台
     * 管理员豁免，管理能力保留；其余主体只能处置归属租户的明细。<b>跨租户一律当成不存在（404）
     * 而非 403</b>：在自增主键上回 403 等于确认该 id 在其他租户中存在。校验通过后一律用
     * <b>明细自己的租户</b>继续，调用方无法决定查哪个租户。</p>
     */
    @Transactional(rollbackFor = Exception.class)
    public AccessReviewItemVO decideAsReviewer(Long itemId, ReviewItemDecisionRequest request,
                                               Long actorId, String operator) {
        GovAccessReviewItemEntity item = requireExistingItem(itemId);
        SecurityUtils.requireHomeTenantOrAdmin(item.getTenantId());
        return decide(item.getTenantId(), itemId, request, actorId, operator);
    }

    /**
     * 审查人对一条明细做出处置。
     *
     * <p>REVOKE / MODIFY 在本方法内真正落到授权表：结论若只记在明细上，
     * 被判定应收走的权限仍然生效，报告不具备实际效力。</p>
     */
    @Transactional(rollbackFor = Exception.class)
    public AccessReviewItemVO decide(Long tenantId, Long itemId, ReviewItemDecisionRequest request,
                                     Long actorId, String operator) {
        GovAccessReviewItemEntity item = requireItem(tenantId, itemId);
        GovAccessReviewEntity review = requireReview(tenantId, item.getReviewId());
        if (!GovConstants.REVIEW_IN_PROGRESS.equals(review.getStatus())) {
            throw new BizException(ErrorCode.OPERATION_NOT_ALLOWED,
                    "审查活动当前状态为 " + review.getStatus() + "，只有进行中的活动可以处置明细");
        }
        requireReviewer(review, item, actorId, operator);
        String decision = upper(request.getDecision());
        LocalDateTime now = LocalDateTime.now();
        if (GovConstants.DECISION_MODIFY.equals(decision)) {
            if (request.getModifyExpireAt() == null) {
                throw new BizException(ErrorCode.BAD_REQUEST, "收窄保留必须给出新的到期时间");
            }
            if (!request.getModifyExpireAt().isAfter(now)) {
                throw new BizException(ErrorCode.BAD_REQUEST, "新的到期时间必须晚于当前时间，若要立即失效请选择回收");
            }
        }
        boolean alreadyDecided = !GovConstants.DECISION_PENDING.equals(item.getDecision());
        String comment = request.getComment() == null ? null : request.getComment().trim();
        boolean applied = applyDecision(review, item, decision, request, operator);
        item.setDecision(decision);
        item.setComment(truncate(comment, 512));
        item.setDecidedAt(now);
        item.setApplied(applied ? 1 : 0);
        itemMapper.updateById(item);
        recalc(review, now);
        govAudit.record(review.getTenantId(), AuditCategory.COMPLIANCE, "access_review.item_decided", operator,
                "ACCESS_REVIEW_ITEM", String.valueOf(item.getId()), item.getGrantName(),
                "ACCESS_REVIEW:" + review.getId(),
                GovAudit.details("reviewCode", review.getCode(), "decision", decision,
                        "grantType", item.getGrantType(), "grantId", item.getGrantId(),
                        "subjectType", item.getSubjectType(), "subjectId", item.getSubjectId(),
                        "applied", applied, "redecided", alreadyDecided, "comment", comment));
        if (GovConstants.DECISION_REVOKE.equals(decision) && applied) {
            notifySubject(review, item, actorId, operator);
        }
        return enrich(tenantId, List.of(item)).get(0);
    }

    /**
     * 处置权限校验：明细上固化的审查人本人。
     *
     * <p>两类兜底刻意保留：一是 {@code reviewer_id} 为空的明细（策略未解析出人，如组织无负责人），
     * 否则该明细无人能处置、活动无法收尾；二是持有 {@code review:run} 的合规官，
     * 用于审查人离职/休假时代为收尾。二者都写进审计明细。</p>
     */
    private void requireReviewer(GovAccessReviewEntity review, GovAccessReviewItemEntity item,
                                 Long actorId, String operator) {
        if (item.getReviewerId() != null && item.getReviewerId().equals(actorId)) {
            return;
        }
        boolean admin = SecurityUtils.isPlatformAdmin() || SecurityUtils.isTenantAdmin();
        boolean compliance = SecurityUtils.currentPrincipal()
                .map(principal -> principal.hasPermission("review:run"))
                .orElse(false);
        if (item.getReviewerId() == null && (admin || compliance)) {
            log.info("未分配审查人的明细由 {} 代为处置 item={} review={}", operator, item.getId(), review.getId());
            return;
        }
        if (admin || compliance) {
            log.info("明细改由非指派审查人 {} 处置 item={} reviewer={}", operator, item.getId(), item.getReviewerId());
            return;
        }
        govAudit.denied(review.getTenantId(), AuditCategory.COMPLIANCE, "access_review.item_decided", operator,
                "ACCESS_REVIEW_ITEM", String.valueOf(item.getId()), item.getGrantName(),
                "ACCESS_REVIEW:" + review.getId(),
                GovAudit.details("assignedReviewer", item.getReviewerId(), "actorId", actorId),
                ErrorCode.FORBIDDEN.name(), "当前登录人不是该明细的指派审查人");
        throw new BizException(ErrorCode.FORBIDDEN, "您不是该审查明细的指派审查人，无法处置");
    }

    /**
     * 把处置结论落到授权表。
     *
     * @return 是否已真正生效（KEEP 无副作用视为已生效；授权早已被别的流程收走同样视为已生效）
     */
    private boolean applyDecision(GovAccessReviewEntity review, GovAccessReviewItemEntity item, String decision,
                                  ReviewItemDecisionRequest request, String operator) {
        if (GovConstants.DECISION_KEEP.equals(decision)) {
            return true;
        }
        GovGrantSnapshot live = liveGrant(item);
        if (live == null) {
            // 快照之后授权已不存在：结论仍要记录（合规上需体现「审查判定该收，且已收」），
            // 但不对不存在的行报错，否则审查人会卡在这条明细上
            log.info("审查明细对应的授权已不存在，按已回收记账 item={} grantType={} grantId={}",
                    item.getId(), item.getGrantType(), item.getGrantId());
            return true;
        }
        if (!GovTenants.canMutate(live.getTenantId(), review.getTenantId())) {
            throw new BizException(ErrorCode.TENANT_FORBIDDEN, "该授权由平台下发，租户审查人无权回收，请联系平台管理员");
        }
        /*
         * 授权已不在生效中：与「行已不存在」同样处置 —— 记结论，但不再动授权表。
         *
         * selectRoleBindingsByIds 只过滤 deleted，REVOKED 的行仍可查到；而 MODIFY 走的
         * SubjectRoleService#grant 是 upsert，会把同一行的 status 无条件写回 ACTIVE，
         * 并清空 revoked_at / revoked_by / revoke_reason。这会使一次「收窄保留」把其他流程
         * （到期清扫、人工回收、另一场审查）已回收的权限重新生效，而报告上记的是「已收窄」。
         * 到期但仍标 ACTIVE 的行同理：enrich 给审查人看的 grantStillActive 已是 false，
         * 判定口径必须与之一致。
         */
        boolean expired = live.getExpireAt() != null && !live.getExpireAt().isAfter(LocalDateTime.now());
        boolean revoked = live.getStatus() != null && !SubjectRoleService.STATUS_ACTIVE.equals(live.getStatus());
        if (expired || revoked) {
            log.info("审查明细对应的授权已失效，按已回收记账 item={} grantId={} status={} expireAt={}",
                    item.getId(), live.getId(), live.getStatus(), live.getExpireAt());
            return true;
        }
        String reason = "访问审查 " + review.getCode() + " 判定"
                + (GovConstants.DECISION_REVOKE.equals(decision) ? "回收" : "收窄")
                + (notBlank(request.getComment()) ? "：" + request.getComment() : "");
        if (GovConstants.DECISION_REVOKE.equals(decision)) {
            return revokeGrant(review, live, truncate(reason, 255), operator);
        }
        return modifyGrant(review, live, request, truncate(reason, 255), operator);
    }

    private boolean revokeGrant(GovAccessReviewEntity review, GovGrantSnapshot live, String reason, String operator) {
        if (live.getAppId() != null) {
            appGrantService.revoke(review.getTenantId(), live.getId(), reason, operator);
            return true;
        }
        // orgId 必须带上：角色绑定的唯一键是 (主体, 角色, 组织范围)，传 null 会把该主体在这个角色下
        // 所有组织范围的绑定一并收走，超出审查结论的范围
        int rows = subjectRoleService.revoke(review.getTenantId(), live.getSubjectType(), live.getSubjectId(),
                live.getRoleId(), live.getOrgId(), reason, operator);
        if (rows == 0) {
            log.info("角色绑定已被其它流程回收，审查按已回收记账 binding={}", live.getId());
        }
        return true;
    }

    /**
     * 收窄保留：改写授权的到期时间（角色绑定还可改写组织生效范围）。
     *
     * <p>走 {@code grant} 的 upsert 路径而非直接 UPDATE，以保留授权模块的缓存失效、审计与事件。
     * 组织范围是唯一键的一部分，改范围等价于「新范围授权 + 旧范围回收」，两步都在本方法内完成。
     * 「收窄」必须是真收窄：到期时间只能提前、组织范围只能落在原范围之下，
     * 否则审查处置会变成绕过续期审批的延期，或把授权放大到别的组织。</p>
     */
    private boolean modifyGrant(GovAccessReviewEntity review, GovGrantSnapshot live,
                                ReviewItemDecisionRequest request, String reason, String operator) {
        LocalDateTime newExpireAt = request.getModifyExpireAt();
        // 原到期时间为空即永久授权，改成有限期本身就是收窄
        boolean timeNarrowed = live.getExpireAt() == null || newExpireAt.isBefore(live.getExpireAt());
        if (!timeNarrowed) {
            throw new BizException(ErrorCode.BAD_REQUEST, "收窄保留的新到期时间必须早于原到期时间 "
                    + live.getExpireAt() + "，延长有效期请走临时权限续期审批");
        }
        if (live.getAppId() != null) {
            AppGrantSaveRequest grant = new AppGrantSaveRequest();
            grant.setAppId(live.getAppId());
            grant.setSubjectType(live.getSubjectType());
            grant.setSubjectId(live.getSubjectId());
            grant.setAppRole(live.getAppRole());
            grant.setExpireAt(newExpireAt);
            appGrantService.grant(review.getTenantId(), grant, operator);
            return true;
        }
        Long targetOrgId = request.getModifyOrgId() == null ? live.getOrgId() : request.getModifyOrgId();
        boolean scopeNarrowed = orgWithinOriginalScope(review.getTenantId(), live.getOrgId(), targetOrgId);
        if (!scopeNarrowed) {
            throw new BizException(ErrorCode.BAD_REQUEST,
                    "收窄保留的组织范围必须属于本租户且落在原范围之内（原范围 "
                            + (live.getOrgId() == null ? "为全租户" : live.getOrgId()) + "）");
        }
        // grant_ticket_id 是落地工单对这条绑定的所有权凭据，抹掉它 revokeByTicket 就收不到任何行，
        // 一次「收窄」会把临时授权变成永久授权；SoD 只在真收窄时跳过，放大范围或延长有效期属于放权。
        subjectRoleService.grant(review.getTenantId(), live.getSubjectType(), live.getSubjectId(), live.getRoleId(),
                targetOrgId, GovConstants.SOURCE_MANUAL, null, newExpireAt, live.getGrantTicketId(), reason,
                operator, timeNarrowed && scopeNarrowed);
        if (request.getModifyOrgId() != null && !request.getModifyOrgId().equals(live.getOrgId())) {
            subjectRoleService.revoke(review.getTenantId(), live.getSubjectType(), live.getSubjectId(),
                    live.getRoleId(), live.getOrgId(), reason + "（组织范围已收窄至 " + request.getModifyOrgId() + "）",
                    operator);
        }
        return true;
    }

    /** 目标组织范围是否仍在本租户内、且不宽于原范围；原范围为空表示全租户。 */
    private boolean orgWithinOriginalScope(Long tenantId, Long originalOrgId, Long targetOrgId) {
        if (targetOrgId == null) {
            return originalOrgId == null;
        }
        if (originalOrgId == null) {
            return directory.orgExists(tenantId, targetOrgId);
        }
        return directory.subtreeOrgIds(tenantId, originalOrgId).contains(targetOrgId);
    }

    /** 明细对应授权行的当前状态；查不到即表示已被物理删除（应用授权）或逻辑删除。 */
    private GovGrantSnapshot liveGrant(GovAccessReviewItemEntity item) {
        if (item.getGrantId() == null) {
            return null;
        }
        List<Long> ids = List.of(item.getGrantId());
        List<GovGrantSnapshot> rows = GovConstants.GRANT_APP.equals(item.getGrantType())
                ? directoryMapper.selectAppGrantsByIds(ids)
                : directoryMapper.selectRoleBindingsByIds(ids);
        return rows == null || rows.isEmpty() ? null : rows.get(0);
    }

    // ============================== 收尾与超时处置 ==============================

    /** 正常收尾：把剩余未决策明细按活动配置的默认动作处置掉，然后置为 COMPLETED。 */
    public int close(Long tenantId, Long id, String operator) {
        GovAccessReviewEntity review = requireOwnedReview(tenantId, id);
        if (!GovConstants.REVIEW_IN_PROGRESS.equals(review.getStatus())) {
            throw new BizException(ErrorCode.OPERATION_NOT_ALLOWED,
                    "只有进行中的审查活动可以收尾，当前状态 " + review.getStatus());
        }
        return finalizeReview(review, operator, "access_review.closed", "审查活动收尾，系统按活动配置自动处置");
    }

    /**
     * 超期处置：审查窗口已结束仍未决策的明细，按活动配置的默认动作自动处置。
     *
     * <p>{@code auto_revoke_on_timeout = 1} 时按「回收」处理（fail-closed，安全默认）；
     * 未开启时按「保留」收尾，这是活动创建者显式选择的 fail-open，系统不得自行改为回收。</p>
     *
     * @return 本次自动处置的明细数
     */
    public int processOverdue(Long tenantId, Long id, String operator) {
        GovAccessReviewEntity review = requireOwnedReview(tenantId, id);
        if (!GovConstants.REVIEW_IN_PROGRESS.equals(review.getStatus())) {
            throw new BizException(ErrorCode.OPERATION_NOT_ALLOWED,
                    "只有进行中的审查活动需要超期处置，当前状态 " + review.getStatus());
        }
        LocalDateTime deadline = deadlineOf(review);
        if (deadline == null || deadline.isAfter(LocalDateTime.now())) {
            throw new BizException(ErrorCode.OPERATION_NOT_ALLOWED,
                    "审查窗口尚未结束，截止时刻 " + (deadline == null ? "未开始" : deadline.toString()));
        }
        return finalizeReview(review, operator, "access_review.timeout_processed",
                "审查窗口已于 " + deadline + " 结束，系统按活动配置自动处置");
    }

    /**
     * 超期活动扫描的调度外壳。{@code config/AsyncConfig} 已开启 {@code @EnableScheduling}，
     * 因此这里直接挂调度，与 {@code ApprovalTaskService#handleTimeouts} 的做法一致。
     *
     * <p><b>锁挂在调度外壳上，不挂进 {@link #sweepOverdueReviews()}。</b>后者同时是
     * {@code POST /overdue-sweep} 的实现，该接口承诺运维改完配置或修复回收失败原因后立刻补跑；
     * 把锁放进去，手动触发可能因其他节点持锁而静默返回 0、不执行任何处置。</p>
     */
    @Scheduled(fixedDelayString = "${nexusiam.governance.access-review.overdue-scan-ms:900000}",
            initialDelay = 120_000L)
    public void sweepOverdueReviewsScheduled() {
        boolean executed = lockSupport.runWithLock(LOCK_OVERDUE_SWEEP, LOCK_TTL, this::sweepOverdueReviews);
        if (!executed) {
            log.debug("其他节点正在处置超期访问审查活动，本次跳过");
        }
    }

    /**
     * 超期活动扫描：跨租户执行，每个活动在自身的租户上下文里处置，返回处置了明细的活动数。
     * 调度与运维手动补跑共用这一个入口，多节点互斥由调度外壳负责。
     */
    public int sweepOverdueReviews() {
        LocalDateTime now = LocalDateTime.now();
        List<GovAccessReviewEntity> overdue;
        try {
            overdue = reviewMapper.selectOverdue(now, OVERDUE_BATCH);
        } catch (Exception e) {
            log.error("扫描超期审查活动失败: {}", e.getMessage());
            return 0;
        }
        if (overdue == null || overdue.isEmpty()) {
            return 0;
        }
        int handled = 0;
        for (GovAccessReviewEntity stale : overdue) {
            try {
                // 调度线程没有 SecurityContext，授权回收里的租户校验与审计兜底都依赖 TenantContext
                Integer processed = TenantContext.runAs(stale.getTenantId(), true, true,
                        () -> finalizeIfOverdue(stale.getId(), GovConstants.SYSTEM_OPERATOR));
                if (processed != null && processed > 0) {
                    handled++;
                }
            } catch (Exception e) {
                log.error("处置超期审查活动失败 review={} tenant={}: {}",
                        stale.getId(), stale.getTenantId(), e.getMessage());
            }
        }
        log.info("访问审查超期处置完成 scanned={} handled={}", overdue.size(), handled);
        return handled;
    }

    /** 调度入口：重新加载活动并二次确认确实已超期，避免扫描与人工收尾之间的竞态重复处置。 */
    private int finalizeIfOverdue(Long reviewId, String operator) {
        GovAccessReviewEntity review = reviewMapper.selectById(reviewId);
        if (review == null || !GovConstants.REVIEW_IN_PROGRESS.equals(review.getStatus())) {
            return 0;
        }
        LocalDateTime deadline = deadlineOf(review);
        if (deadline == null || deadline.isAfter(LocalDateTime.now())) {
            return 0;
        }
        return finalizeReview(review, operator, "access_review.timeout_processed",
                "审查窗口已于 " + deadline + " 结束，系统按活动配置自动处置");
    }

    /**
     * 按默认动作处置全部未决策明细并重算计数。
     *
     * <p>刻意不加 {@code @Transactional}：一次处置可能涉及上万条授权回收，整体回滚会让活动一直卡在
     * IN_PROGRESS。逐条落库、单条失败只记审计，末尾按明细重算计数；仍有明细未处置完时不置 COMPLETED，
     * 留给下一次扫描或人工重试。</p>
     */
    private int finalizeReview(GovAccessReviewEntity review, String operator, String eventType, String note) {
        LocalDateTime now = LocalDateTime.now();
        boolean failClosed = review.getAutoRevokeOnTimeout() != null && review.getAutoRevokeOnTimeout() == 1;
        List<GovAccessReviewItemEntity> pending = itemMapper.selectList(
                new LambdaQueryWrapper<GovAccessReviewItemEntity>()
                        .eq(GovAccessReviewItemEntity::getTenantId, review.getTenantId())
                        .eq(GovAccessReviewItemEntity::getReviewId, review.getId())
                        .eq(GovAccessReviewItemEntity::getDecision, GovConstants.DECISION_PENDING)
                        .orderByAsc(GovAccessReviewItemEntity::getId));
        String decision = failClosed ? GovConstants.DECISION_REVOKE : GovConstants.DECISION_KEEP;
        int processed = 0;
        int failed = 0;
        for (GovAccessReviewItemEntity item : pending) {
            try {
                boolean applied = true;
                if (failClosed) {
                    ReviewItemDecisionRequest auto = new ReviewItemDecisionRequest();
                    auto.setDecision(GovConstants.DECISION_REVOKE);
                    applied = applyDecision(review, item, GovConstants.DECISION_REVOKE, auto, operator);
                }
                item.setDecision(decision);
                item.setComment(truncate(note, 512));
                item.setDecidedAt(now);
                item.setApplied(applied ? 1 : 0);
                itemMapper.updateById(item);
                processed++;
            } catch (Exception e) {
                failed++;
                log.error("审查明细自动处置失败 item={} review={}: {}", item.getId(), review.getId(), e.getMessage());
                govAudit.failure(review.getTenantId(), AuditCategory.COMPLIANCE, eventType, operator,
                        "ACCESS_REVIEW_ITEM", String.valueOf(item.getId()), item.getGrantName(),
                        "ACCESS_REVIEW:" + review.getId(),
                        GovAudit.details("reviewCode", review.getCode(), "decision", decision,
                                "grantType", item.getGrantType(), "grantId", item.getGrantId()),
                        e.getClass().getSimpleName(), e.getMessage());
            }
        }
        recalc(review, now);
        govAudit.record(review.getTenantId(), AuditCategory.COMPLIANCE, eventType, operator,
                "ACCESS_REVIEW", String.valueOf(review.getId()), review.getCode(),
                "ACCESS_REVIEW:" + review.getId(),
                GovAudit.details("defaultDecision", decision, "failClosed", failClosed,
                        "processed", processed, "failed", failed, "status", review.getStatus(),
                        "totalItems", review.getTotalItems(), "reviewedItems", review.getReviewedItems(),
                        "revokedItems", review.getRevokedItems()));
        if (failed > 0) {
            log.warn("审查活动收尾存在失败明细 review={} processed={} failed={} status={}",
                    review.getId(), processed, failed, review.getStatus());
        }
        return processed;
    }

    /**
     * 按明细重算冗余计数，并在全部处置完毕后自动收尾。
     *
     * <p>计数永远从 {@code selectDecisionGroup} 派生，不做增量维护：处置可能失败或重复提交，
     * 增量错位后无法恢复，重算则天然自愈。</p>
     */
    private void recalc(GovAccessReviewEntity review, LocalDateTime now) {
        Map<String, Long> groups = new LinkedHashMap<>();
        for (Map<String, Object> row : itemMapper.selectDecisionGroup(review.getId())) {
            groups.put(String.valueOf(row.get("decision")), longOf(row.get("cnt")));
        }
        int total = 0;
        for (Long count : groups.values()) {
            total += (int) Math.min(Integer.MAX_VALUE, count);
        }
        int pending = (int) Math.min(Integer.MAX_VALUE, groups.getOrDefault(GovConstants.DECISION_PENDING, 0L));
        int revoked = (int) Math.min(Integer.MAX_VALUE, groups.getOrDefault(GovConstants.DECISION_REVOKE, 0L));
        review.setTotalItems(total);
        review.setReviewedItems(total - pending);
        review.setRevokedItems(revoked);
        if (pending == 0 && GovConstants.REVIEW_IN_PROGRESS.equals(review.getStatus())) {
            review.setStatus(GovConstants.REVIEW_COMPLETED);
            review.setFinishedAt(now);
            // 审查完成是订阅方最关心的时刻，对接 SSO/权限回收的对端靠它触发后续动作。
            // 放在状态真正翻转处而非 close/processOverdue 里：明细被逐条决策完也会走到这里，
            // 那两个入口只是其中两条路径。
            eventPublisher.publish(IdentityEvent.of(IdentityEvents.ACCESS_REVIEW_COMPLETED, review.getTenantId())
                    .with("reviewId", review.getId())
                    .with("code", review.getCode())
                    .with("totalItems", total)
                    .with("revokedItems", revoked));
        }
        reviewMapper.updateById(review);
    }

    // ============================== 报告 ==============================

    public AccessReviewReportVO report(Long tenantId, Long id) {
        GovAccessReviewEntity review = requireReview(tenantId, id);
        LocalDateTime now = LocalDateTime.now();
        AccessReviewReportVO report = new AccessReviewReportVO();
        report.setReviewId(review.getId());
        report.setCode(review.getCode());
        report.setName(review.getName());
        report.setScopeType(review.getScopeType());
        report.setScopeNames(scopeNames(tenantId, review));
        report.setReviewerStrategy(review.getReviewerStrategy());
        report.setStatus(review.getStatus());
        report.setStartedAt(review.getStartedAt());
        report.setFinishedAt(review.getFinishedAt());
        report.setDurationDays(review.getDurationDays());
        report.setAutoRevokeOnTimeout(review.getAutoRevokeOnTimeout() != null && review.getAutoRevokeOnTimeout() == 1);
        report.setDeadline(deadlineOf(review));
        report.setOverdue(GovConstants.REVIEW_IN_PROGRESS.equals(review.getStatus())
                && report.getDeadline() != null && !report.getDeadline().isAfter(now));
        report.setGeneratedAt(now);

        Map<String, Long> groups = new LinkedHashMap<>();
        for (Map<String, Object> row : itemMapper.selectDecisionGroup(review.getId())) {
            groups.put(String.valueOf(row.get("decision")), longOf(row.get("cnt")));
        }
        int total = 0;
        for (Long count : groups.values()) {
            total += (int) Math.min(Integer.MAX_VALUE, count);
        }
        int pending = (int) Math.min(Integer.MAX_VALUE, groups.getOrDefault(GovConstants.DECISION_PENDING, 0L));
        int keep = (int) Math.min(Integer.MAX_VALUE, groups.getOrDefault(GovConstants.DECISION_KEEP, 0L));
        int revoke = (int) Math.min(Integer.MAX_VALUE, groups.getOrDefault(GovConstants.DECISION_REVOKE, 0L));
        int modify = (int) Math.min(Integer.MAX_VALUE, groups.getOrDefault(GovConstants.DECISION_MODIFY, 0L));
        int decided = total - pending;
        report.setTotalItems(total);
        report.setPendingItems(pending);
        report.setKeepItems(keep);
        report.setRevokeItems(revoke);
        report.setModifyItems(modify);
        report.setReviewedItems(decided);
        report.setCompletionPercent(total <= 0 ? 100.0d : round(decided * 100.0d / total));
        report.setRevokePercent(decided <= 0 ? null : round(revoke * 100.0d / decided));
        report.setAppliedItems((int) countApplied(review));

        List<Long> reviewerIds = reviewerIdsOf(review);
        Map<Long, String> reviewerNames = reviewerIds.isEmpty()
                ? Map.of() : directory.userNames(tenantId, reviewerIds);
        List<AccessReviewReportVO.ReviewerProgress> progress = new ArrayList<>();
        for (Map<String, Object> row : itemMapper.selectReviewerProgress(review.getId())) {
            Object rawReviewerId = row.get("reviewerId");
            Long reviewerId = rawReviewerId == null ? null : longOf(rawReviewerId);
            AccessReviewReportVO.ReviewerProgress item = new AccessReviewReportVO.ReviewerProgress();
            item.setReviewerId(reviewerId);
            item.setReviewerName(reviewerId == null ? "未分配" : reviewerNames.get(reviewerId));
            int reviewerTotal = (int) longOf(row.get("total"));
            int reviewerDecided = (int) longOf(row.get("decided"));
            item.setTotal(reviewerTotal);
            item.setDecided(reviewerDecided);
            item.setRevoked((int) longOf(row.get("revoked")));
            item.setPending(reviewerTotal - reviewerDecided);
            item.setCompletionPercent(reviewerTotal <= 0 ? 100.0d : round(reviewerDecided * 100.0d / reviewerTotal));
            progress.add(item);
        }
        report.setReviewerProgress(progress);

        List<AccessReviewReportVO.GrantTypeStat> stats = new ArrayList<>();
        for (Map<String, Object> row : itemMapper.selectGrantTypeGroup(review.getId())) {
            AccessReviewReportVO.GrantTypeStat stat = new AccessReviewReportVO.GrantTypeStat();
            stat.setGrantType(row.get("grantType") == null ? null : String.valueOf(row.get("grantType")));
            stat.setTotal((int) longOf(row.get("total")));
            stat.setRevoked((int) longOf(row.get("revoked")));
            stats.add(stat);
        }
        report.setGrantTypeStats(stats);

        report.setRevokedItemsDetail(enrich(tenantId, itemMapper.selectList(
                new LambdaQueryWrapper<GovAccessReviewItemEntity>()
                        .eq(GovAccessReviewItemEntity::getTenantId, review.getTenantId())
                        .eq(GovAccessReviewItemEntity::getReviewId, review.getId())
                        .in(GovAccessReviewItemEntity::getDecision,
                                List.of(GovConstants.DECISION_REVOKE, GovConstants.DECISION_MODIFY))
                        .orderByDesc(GovAccessReviewItemEntity::getDecidedAt)
                        .last("LIMIT " + REPORT_REVOKED_LIMIT))));
        report.setPendingItemsDetail(enrich(tenantId, itemMapper.selectList(
                new LambdaQueryWrapper<GovAccessReviewItemEntity>()
                        .eq(GovAccessReviewItemEntity::getTenantId, review.getTenantId())
                        .eq(GovAccessReviewItemEntity::getReviewId, review.getId())
                        .eq(GovAccessReviewItemEntity::getDecision, GovConstants.DECISION_PENDING)
                        .orderByAsc(GovAccessReviewItemEntity::getReviewerId)
                        .orderByAsc(GovAccessReviewItemEntity::getId)
                        .last("LIMIT " + REPORT_PENDING_LIMIT))));
        return report;
    }

    private long countApplied(GovAccessReviewEntity review) {
        Long count = itemMapper.selectCount(new LambdaQueryWrapper<GovAccessReviewItemEntity>()
                .eq(GovAccessReviewItemEntity::getTenantId, review.getTenantId())
                .eq(GovAccessReviewItemEntity::getReviewId, review.getId())
                .eq(GovAccessReviewItemEntity::getApplied, 1)
                .ne(GovAccessReviewItemEntity::getDecision, GovConstants.DECISION_PENDING));
        return count == null ? 0L : count;
    }

    // ============================== 报告导出 ==============================

    /**
     * 导出审查明细 CSV（全量、不截断）。
     *
     * <p><b>导出整场审查，不接受筛选。</b>报告是证据，筛过的名单事后无法自证完整；
     * 局部视角请用报告抽屉或明细列表。</p>
     *
     * <p>两个刻意的选择：①不套用报告抽屉的 2000 / 200 条上限，那两条是为页面渲染服务，
     * 导出截断即只是部分名单；②按 {@code EXPORT_BATCH} 分页读、边读边写，
     * 几万条明细也不必整包进内存。</p>
     *
     * <p>审计写在全部行写完之后：中途抛 IOException 时库里不会留下「导出成功、N 行」的记录，
     * 避免误导事后核查。</p>
     *
     * @param outputStream 响应流；本方法只 flush 不 close，流的生命周期归容器
     * @return 实际写出的明细行数
     */
    public int exportCsv(Long tenantId, Long reviewId, String operator, OutputStream outputStream) {
        GovAccessReviewEntity review = requireReview(tenantId, reviewId);
        long tenant = GovTenants.nullToPlatform(review.getTenantId());
        int rows = 0;
        CSVFormat format = CSVFormat.DEFAULT.builder().setHeader(EXPORT_COLUMNS).build();
        Writer writer = new OutputStreamWriter(outputStream, StandardCharsets.UTF_8);
        try {
            CSVPrinter printer = new CSVPrinter(writer, format);
            long pageNum = 1;
            while (true) {
                IPage<GovAccessReviewItemEntity> page = itemMapper.selectPage(Page.of(pageNum, EXPORT_BATCH),
                        new LambdaQueryWrapper<GovAccessReviewItemEntity>()
                                .eq(GovAccessReviewItemEntity::getTenantId, review.getTenantId())
                                .eq(GovAccessReviewItemEntity::getReviewId, review.getId())
                                .orderByAsc(GovAccessReviewItemEntity::getId));
                for (AccessReviewItemVO vo : enrich(tenant, page.getRecords())) {
                    printer.printRecord(exportRow(vo));
                    rows++;
                }
                if (page.getRecords().isEmpty() || pageNum >= page.getPages()) {
                    break;
                }
                pageNum++;
            }
            printer.flush();
        } catch (IOException e) {
            throw new BizException(ErrorCode.INTERNAL_ERROR, "导出审查报告失败: " + e.getMessage(), e);
        }
        govAudit.record(tenant, AuditCategory.COMPLIANCE, "access_review.exported", operator,
                "ACCESS_REVIEW", String.valueOf(review.getId()), review.getCode(),
                "ACCESS_REVIEW:" + review.getId(),
                GovAudit.details("format", "CSV", "rows", rows, "status", review.getStatus(),
                        "scopeType", review.getScopeType(), "totalItems", review.getTotalItems()));
        log.info("访问审查报告导出 review={} tenant={} rows={} operator={}",
                review.getId(), tenant, rows, operator);
        return rows;
    }

    private static List<Object> exportRow(AccessReviewItemVO vo) {
        List<Object> row = new ArrayList<>(EXPORT_COLUMNS.length);
        row.add(text(vo.getId()));
        row.add(text(vo.getSubjectType()));
        row.add(text(vo.getSubjectName()));
        row.add(text(vo.getSubjectId()));
        row.add(GovConstants.GRANT_APP.equals(vo.getGrantType()) ? "应用授权" : "角色绑定");
        row.add(text(vo.getGrantName()));
        row.add(text(vo.getOrgId()));
        row.add(text(vo.getAppRole()));
        row.add(time(vo.getGrantExpireAt()));
        // 快照之后授权可能已被到期清扫或另一场审查收走，这一列标明它当前是否仍生效
        row.add(Boolean.FALSE.equals(vo.getGrantStillActive()) ? "否（快照后已失效）" : "是");
        row.add(text(reviewerOf(vo)));
        row.add(text(vo.getDecisionLabel()));
        row.add(text(vo.getComment()));
        row.add(time(vo.getDecidedAt()));
        row.add(vo.isApplied() ? "是" : "否");
        row.add(time(vo.getCreatedAt()));
        return row;
    }

    /** 审查人被删后仍需看出当时分派给谁，故姓名缺失时回落到 ID，不留空。 */
    private static String reviewerOf(AccessReviewItemVO vo) {
        if (vo.getReviewerName() != null && !vo.getReviewerName().isBlank()) {
            return vo.getReviewerName();
        }
        return vo.getReviewerId() == null ? "未分配" : String.valueOf(vo.getReviewerId());
    }

    /** 导出单元格：先中和公式注入（用户显示名、审查意见都是外部可控文本），
     * 再交给 CSVPrinter 做引号与逗号转义。 */
    private static String text(Object value) {
        return value == null ? "" : CsvUtils.neutralize(String.valueOf(value));
    }

    private static String time(LocalDateTime value) {
        return value == null ? "" : value.format(EXPORT_TIME);
    }

    // ============================== 审查人分派 ==============================

    /**
     * 把审查人策略解析成每条明细上的 {@code reviewer_id}。
     *
     * <p>解析结果在建明细时固化，而非查询时再算：组织或应用负责人变更不应让在途审查失去归属，
     * 事后也才能回答当时该谁审。解析不到人时 reviewer_id 为空，由管理员或合规官兜底处置
     * （见 {@link #requireReviewer}）。</p>
     */
    private final class ReviewerAssignment {

        private final Long tenantId;
        private final String strategy;
        private final List<Long> fixed;
        private final LocalDateTime now;
        private final Map<Long, Optional<Long>> userLeaders = new HashMap<>();
        private final Map<Long, Optional<Long>> orgLeaders = new HashMap<>();
        private final Map<Long, Optional<Long>> appOwners = new HashMap<>();
        private final Map<Long, RoleEntity> roles = new HashMap<>();
        private int cursor;

        private ReviewerAssignment(GovAccessReviewEntity review, LocalDateTime now) {
            this.tenantId = review.getTenantId();
            this.strategy = review.getReviewerStrategy() == null
                    ? GovConstants.REVIEWER_ORG_LEADER : review.getReviewerStrategy();
            this.fixed = parseIds(review.getReviewerIds());
            this.now = now;
        }

        private Long reviewerOf(GovGrantSnapshot row) {
            Long resolved = switch (strategy) {
                case GovConstants.REVIEWER_FIXED_USER -> nextFixed();
                case GovConstants.REVIEWER_APP_OWNER -> row.getAppId() == null ? null : appOwnerOf(row.getAppId());
                case GovConstants.REVIEWER_ROLE_OWNER -> roleOwnerOf(row);
                default -> orgLeaderOf(row);
            };
            if (resolved != null) {
                return resolved;
            }
            // 策略解析不到人时依次兜底：固定审查人 → 绑定生效组织的负责人。
            // 都失败则留空交给管理员处置，不随机指派给与这条授权无关的人。
            Long fallback = fixed.isEmpty() ? null : fixed.get(0);
            if (fallback == null && row.getOrgId() != null) {
                fallback = orgLeaderUpwards(row.getOrgId());
            }
            return fallback;
        }

        private Long nextFixed() {
            if (fixed.isEmpty()) {
                return null;
            }
            // 多个固定审查人时轮转分派，避免全部明细压在第一个人身上
            Long reviewerId = fixed.get(Math.floorMod(cursor, fixed.size()));
            cursor++;
            return reviewerId;
        }

        private Long appOwnerOf(Long appId) {
            return appOwners.computeIfAbsent(appId,
                    id -> Optional.ofNullable(directory.appOwners(id, now).stream().findFirst().orElse(null)))
                    .orElse(null);
        }

        private Long roleOwnerOf(GovGrantSnapshot row) {
            if (row.getRoleId() == null) {
                return orgLeaderOf(row);
            }
            RoleEntity role = roles.computeIfAbsent(row.getRoleId(), id -> roleService
                    .rolesByIds(tenantId, List.of(id)).stream().findFirst().orElse(null));
            if (role == null || role.getScopeId() == null) {
                return orgLeaderOf(row);
            }
            Long owner = orgLeaderUpwards(role.getScopeId());
            return owner == null ? orgLeaderOf(row) : owner;
        }

        private Long orgLeaderOf(GovGrantSnapshot row) {
            String subjectType = SubjectTypes.normalize(row.getSubjectType());
            if (SubjectTypes.ORG.equals(subjectType)) {
                return orgLeaderUpwards(row.getSubjectId());
            }
            if (SubjectTypes.USER.equals(subjectType)) {
                Long leader = userLeaders.computeIfAbsent(row.getSubjectId(),
                        id -> directory.orgLeaderOfUser(tenantId, id)).orElse(null);
                if (leader != null) {
                    return leader;
                }
            }
            return row.getOrgId() == null ? null : orgLeaderUpwards(row.getOrgId());
        }

        private Long orgLeaderUpwards(Long orgId) {
            return orgLeaders.computeIfAbsent(orgId, id -> directory.orgLeaderUpwards(tenantId, id)).orElse(null);
        }
    }

    // ============================== 通知 ==============================

    /** 生成明细后按审查人分组通知，正文带上各自的待处置条数与截止时刻。 */
    private void notifyReviewers(GovAccessReviewEntity review, String description) {
        List<GovAccessReviewItemEntity> pending = itemMapper.selectList(
                new LambdaQueryWrapper<GovAccessReviewItemEntity>()
                        .select(GovAccessReviewItemEntity::getReviewerId)
                        .eq(GovAccessReviewItemEntity::getTenantId, review.getTenantId())
                        .eq(GovAccessReviewItemEntity::getReviewId, review.getId())
                        .eq(GovAccessReviewItemEntity::getDecision, GovConstants.DECISION_PENDING));
        Map<Long, Integer> perReviewer = new LinkedHashMap<>();
        for (GovAccessReviewItemEntity item : pending) {
            if (item.getReviewerId() != null) {
                perReviewer.merge(item.getReviewerId(), 1, Integer::sum);
            }
        }
        if (perReviewer.isEmpty()) {
            return;
        }
        LocalDateTime deadline = deadlineOf(review);
        Map<Long, String> names = directory.userNames(review.getTenantId(), perReviewer.keySet());
        String suffix = notBlank(description) ? " 说明：" + truncate(description.trim(), 200) : "";
        for (Map.Entry<Long, Integer> entry : perReviewer.entrySet()) {
            Long reviewerId = entry.getKey();
            notifier.send(review.getTenantId(), List.of(reviewerId), GovConstants.CHANNEL_INBOX, GovNotice.builder()
                    .scene("ACCESS_REVIEW")
                    .title("待您审查：" + review.getName())
                    .body("访问审查「" + review.getName() + "」（" + review.getCode() + "）已分配 "
                            + entry.getValue() + " 条授权明细给您，请在 "
                            + (deadline == null ? "审查窗口结束前" : deadline.toString()) + " 前完成处置，"
                            + "逾期未决策将按活动配置"
                            + (isFailClosed(review) ? "自动回收" : "自动保留") + "。" + suffix)
                    .level("WARN")
                    .linkUrl(GovConstants.LINK_ACCESS_REVIEWS + "/" + review.getId())
                    .bizType(GovConstants.BIZ_ACCESS_REVIEW)
                    .bizId(String.valueOf(review.getId()))
                    .recipientName(names.get(reviewerId))
                    .variables(Map.of(
                            "reviewName", review.getName(),
                            "reviewCode", review.getCode(),
                            "pendingItems", entry.getValue(),
                            "deadline", deadline == null ? "" : deadline.toString()))
                    .build());
        }
    }

    /** 授权被审查回收时告知本人；仅对 USER 主体、且不是本人自己收自己的权限时发送。 */
    private void notifySubject(GovAccessReviewEntity review, GovAccessReviewItemEntity item, Long actorId,
                               String operator) {
        if (!SubjectTypes.USER.equals(item.getSubjectType()) || item.getSubjectId() == null) {
            return;
        }
        if (item.getSubjectId().equals(actorId)) {
            // 自己收自己的权限，无需再通知一遍
            return;
        }
        String subjectName = directory.userName(review.getTenantId(), item.getSubjectId());
        notifier.send(review.getTenantId(), List.of(item.getSubjectId()), GovConstants.CHANNEL_INBOX,
                GovNotice.builder()
                        .scene("PERMISSION_CHANGE")
                        .title("权限已回收：" + nullToEmpty(item.getGrantName()))
                        .body("访问审查「" + review.getName() + "」判定回收您的 "
                                + (GovConstants.GRANT_APP.equals(item.getGrantType()) ? "应用授权" : "角色")
                                + "「" + nullToEmpty(item.getGrantName()) + "」，已即时生效。"
                                + (notBlank(item.getComment()) ? "处置意见：" + item.getComment() : "")
                                + " 如仍有业务需要，请重新发起临时权限申请。")
                        .level("WARN")
                        .linkUrl(GovConstants.LINK_TEMP_PERMISSIONS)
                        .bizType(GovConstants.BIZ_ACCESS_REVIEW)
                        .bizId(String.valueOf(review.getId()))
                        .recipientName(subjectName)
                        .variables(Map.of("reviewName", review.getName(),
                                "grantName", nullToEmpty(item.getGrantName()),
                                "operator", nullToEmpty(operator)))
                        .build());
    }

    // ============================== 视图组装 ==============================

    private AccessReviewVO toVO(Long tenantId, GovAccessReviewEntity entity) {
        AccessReviewVO vo = AccessReviewVO.from(entity);
        if (vo == null) {
            return null;
        }
        vo.setScopeNames(scopeNames(tenantId, entity));
        vo.setReviewerNames(resolveNames(parseIds(entity.getReviewerIds()),
                ids -> directory.userNames(tenantId, ids)));
        Long currentUserId = SecurityUtils.currentUserId();
        if (currentUserId != null) {
            Long count = itemMapper.selectCount(new LambdaQueryWrapper<GovAccessReviewItemEntity>()
                    .eq(GovAccessReviewItemEntity::getTenantId, entity.getTenantId())
                    .eq(GovAccessReviewItemEntity::getReviewId, entity.getId())
                    .eq(GovAccessReviewItemEntity::getReviewerId, currentUserId)
                    .eq(GovAccessReviewItemEntity::getDecision, GovConstants.DECISION_PENDING));
            vo.setMyPendingItems(count == null ? 0L : count);
        } else {
            vo.setMyPendingItems(0L);
        }
        return vo;
    }

    private List<String> scopeNames(Long tenantId, GovAccessReviewEntity entity) {
        List<Long> ids = parseIds(entity.getScopeIds());
        String scopeType = entity.getScopeType() == null ? GovConstants.SCOPE_TENANT : entity.getScopeType();
        if (ids.isEmpty()) {
            return GovConstants.SCOPE_TENANT.equals(scopeType) ? List.of("全租户") : List.of();
        }
        java.util.function.Function<Collection<Long>, Map<Long, String>> loader;
        switch (scopeType) {
            case GovConstants.SCOPE_ORG -> loader = directory::orgNames;
            case GovConstants.SCOPE_ROLE -> loader = scoped -> directory.roleNames(tenantId, scoped);
            case GovConstants.SCOPE_APP -> loader = directory::appNames;
            default -> loader = scoped -> Map.of();
        }
        return resolveNames(ids, loader);
    }

    /** 按 scopeIds / reviewerIds 的原顺序回填展示名，解析不到的降级为 ID 字面量，保证前后端下标对齐。 */
    private List<String> resolveNames(List<Long> ids,
                                      java.util.function.Function<Collection<Long>, Map<Long, String>> loader) {
        if (ids.isEmpty()) {
            return List.of();
        }
        Map<Long, String> names = loader.apply(ids);
        List<String> result = new ArrayList<>(ids.size());
        for (Long id : ids) {
            String name = names.get(id);
            result.add(name == null || name.isBlank() ? String.valueOf(id) : name);
        }
        return result;
    }

    private List<Long> reviewerIdsOf(GovAccessReviewEntity review) {
        Set<Long> ids = new LinkedHashSet<>(parseIds(review.getReviewerIds()));
        itemMapper.selectList(new LambdaQueryWrapper<GovAccessReviewItemEntity>()
                        .select(GovAccessReviewItemEntity::getReviewerId)
                        .eq(GovAccessReviewItemEntity::getTenantId, review.getTenantId())
                        .eq(GovAccessReviewItemEntity::getReviewId, review.getId()))
                .forEach(item -> {
                    if (item.getReviewerId() != null) {
                        ids.add(item.getReviewerId());
                    }
                });
        return new ArrayList<>(ids);
    }

    // ============================== 工具 ==============================

    /** 活动编码：AR-yyyyMMdd-序号，序号取当天已有活动数 + 1，撞唯一键时向后顺延。 */
    private String nextCode(Long tenantId) {
        String prefix = CODE_PREFIX + LocalDateTime.now().format(CODE_DATE) + "-";
        Long today = reviewMapper.selectCount(new LambdaQueryWrapper<GovAccessReviewEntity>()
                .eq(GovAccessReviewEntity::getTenantId, tenantId)
                .likeRight(GovAccessReviewEntity::getCode, prefix));
        long sequence = today == null ? 1L : today + 1L;
        for (int i = 0; i < 50; i++) {
            String candidate = prefix + String.format("%03d", sequence + i);
            if (reviewMapper.selectByCode(tenantId, candidate) == null) {
                return candidate;
            }
        }
        throw new BizException(ErrorCode.CONFLICT, "当天审查活动数量过多，请显式指定活动编码");
    }

    private void validateScope(Long tenantId, AccessReviewSaveRequest request) {
        String scopeType = upper(request.getScopeType());
        boolean tenantWide = GovConstants.SCOPE_TENANT.equals(scopeType);
        if (!tenantWide && (request.getScopeIds() == null || request.getScopeIds().isEmpty())) {
            throw new BizException(ErrorCode.BAD_REQUEST, "范围类型为 " + scopeType + " 时必须指定范围对象");
        }
        if (request.getScopeIds() != null && request.getScopeIds().size() > 200) {
            throw new BizException(ErrorCode.BAD_REQUEST, "单次审查的范围对象不能超过 200 个，请拆分成多个活动");
        }
        /*
         * 范围对象必须逐个校验归属。scopeNames() 里的 orgNames / appNames 刻意不带租户条件
         * （见 GovDirectory#orgExists），契约是「调用方先限定范围」。只校验数量与非空不够：
         * 租户管理员可填入外租户的组织 / 应用 id，GET 详情时再读回它们的名字，构成跨租户信息泄漏。
         * roleNames 带租户条件，org 与 app 不带。
         */
        if (!tenantWide && request.getScopeIds() != null) {
            for (Long scopeId : request.getScopeIds()) {
                if (scopeId == null) {
                    continue;
                }
                boolean exists = switch (scopeType) {
                    case GovConstants.SCOPE_ORG -> directory.orgExists(tenantId, scopeId);
                    case GovConstants.SCOPE_ROLE -> directory.roleExists(tenantId, scopeId);
                    case GovConstants.SCOPE_APP -> directory.appExists(tenantId, scopeId);
                    default -> true;
                };
                if (!exists) {
                    throw new BizException(ErrorCode.BAD_REQUEST,
                            "范围对象不存在或不属于本租户: " + scopeType + ":" + scopeId);
                }
            }
        }
        String strategy = upperOr(request.getReviewerStrategy(), GovConstants.REVIEWER_ORG_LEADER);
        if (GovConstants.REVIEWER_FIXED_USER.equals(strategy)
                && (request.getReviewerIds() == null || request.getReviewerIds().isEmpty())) {
            throw new BizException(ErrorCode.BAD_REQUEST, "审查人策略为 FIXED_USER 时必须指定审查人");
        }
        if (request.getReviewerIds() != null) {
            for (Long reviewerId : request.getReviewerIds()) {
                if (reviewerId != null && !directory.userExists(tenantId, reviewerId)) {
                    throw new BizException(ErrorCode.BAD_REQUEST, "审查人不存在: " + reviewerId);
                }
            }
        }
        if (request.getDurationDays() != null && request.getDurationDays() > 365) {
            throw new BizException(ErrorCode.BAD_REQUEST, "审查窗口最长 365 天");
        }
    }

    private static LocalDateTime deadlineOf(GovAccessReviewEntity review) {
        if (review.getStartedAt() == null) {
            return null;
        }
        int days = review.getDurationDays() == null ? 0 : review.getDurationDays();
        return review.getStartedAt().plusDays(days);
    }

    private static boolean isFailClosed(GovAccessReviewEntity review) {
        return review.getAutoRevokeOnTimeout() != null && review.getAutoRevokeOnTimeout() == 1;
    }

    private static boolean isFinal(String status) {
        return GovConstants.REVIEW_COMPLETED.equals(status) || GovConstants.REVIEW_CANCELLED.equals(status);
    }

    private Long requireCurrentUserId() {
        Long userId = SecurityUtils.currentUserId();
        if (userId == null) {
            throw new BizException(ErrorCode.UNAUTHENTICATED);
        }
        return userId;
    }

    /** 逗号分隔 ID 串 → 有序去重列表；容忍历史数据里的空格与空项。 */
    private static List<Long> parseIds(String csv) {
        if (csv == null || csv.isBlank()) {
            return List.of();
        }
        Set<Long> ids = new LinkedHashSet<>();
        for (String part : csv.split("[,;\\s]+")) {
            String token = part.trim();
            if (token.isEmpty()) {
                continue;
            }
            try {
                ids.add(Long.parseLong(token));
            } catch (NumberFormatException e) {
                log.warn("忽略非法的范围/审查人 ID: {}", token);
            }
        }
        return new ArrayList<>(ids);
    }

    private static String joinIds(List<Long> ids) {
        if (ids == null || ids.isEmpty()) {
            return null;
        }
        Set<Long> distinct = new LinkedHashSet<>();
        ids.forEach(id -> {
            if (id != null) {
                distinct.add(id);
            }
        });
        return distinct.isEmpty() ? null : String.join(",", distinct.stream().map(String::valueOf).toList());
    }

    /** COUNT(*) 返回 Long、SUM(CASE...) 返回 BigDecimal，统一按 Number 取值。 */
    private static long longOf(Object value) {
        if (value instanceof Number number) {
            return number.longValue();
        }
        if (value == null) {
            return 0L;
        }
        try {
            return Long.parseLong(String.valueOf(value).trim());
        } catch (NumberFormatException e) {
            return 0L;
        }
    }

    private static double round(double value) {
        return Math.round(value * 10.0d) / 10.0d;
    }

    private static boolean notBlank(String value) {
        return value != null && !value.isBlank();
    }

    private static String upper(String value) {
        return value == null ? null : value.trim().toUpperCase();
    }

    private static String upperOr(String value, String fallback) {
        return notBlank(value) ? value.trim().toUpperCase() : fallback;
    }

    private static String nullToEmpty(String value) {
        return value == null ? "" : value;
    }

    private static String truncate(String value, int max) {
        if (value == null) {
            return null;
        }
        return value.length() <= max ? value : value.substring(0, max);
    }
}
