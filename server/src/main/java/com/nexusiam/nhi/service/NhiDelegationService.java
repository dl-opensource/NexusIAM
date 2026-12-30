package com.nexusiam.nhi.service;

import com.baomidou.mybatisplus.core.conditions.query.LambdaQueryWrapper;
import com.baomidou.mybatisplus.core.conditions.update.LambdaUpdateWrapper;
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
import com.nexusiam.common.security.SecurityUtils;
import com.nexusiam.common.util.JsonUtils;
import com.nexusiam.identity.principal.UserPrincipal;
import com.nexusiam.nhi.dto.DelegationGrantRequest;
import com.nexusiam.nhi.dto.DelegationQuery;
import com.nexusiam.nhi.dto.DelegationRevokeRequest;
import com.nexusiam.nhi.entity.NhiAgentEntity;
import com.nexusiam.nhi.entity.NhiDelegationEntity;
import com.nexusiam.nhi.entity.NhiServiceAccountEntity;
import com.nexusiam.nhi.mapper.NhiAgentMapper;
import com.nexusiam.nhi.mapper.NhiDelegationMapper;
import com.nexusiam.nhi.mapper.NhiServiceAccountMapper;
import com.nexusiam.nhi.support.NhiConstants;
import com.nexusiam.nhi.support.NhiScopeMatcher;
import com.nexusiam.nhi.support.NhiSecrets;
import com.nexusiam.nhi.support.NhiTenants;
import com.nexusiam.nhi.vo.DelegationVO;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.dao.DuplicateKeyException;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import java.time.Duration;
import java.time.LocalDateTime;
import java.util.ArrayList;
import java.util.Collection;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;

/**
 * 权限委派：人（或上游 Agent / 服务账号）把自身权限的一个子集，在限定时间与次数内交给
 * Agent 代为行使。
 *
 * <p>三条不可让渡的安全语义，全部集中在 {@link #grant}：</p>
 * <ol>
 *   <li><b>不能委派自己没有的权限</b> —— 申请范围必须被授权方自身范围完整覆盖，
 *       差一项即整条请求被拒，不做静默收窄（否则申请人会以为拿到了全部权限）；</li>
 *   <li><b>不能委派给不可用的 Agent</b> —— 受托 Agent 必须同租户、账号启用、治理生命周期为 ACTIVE，
 *       且显式打开 {@code delegation_enabled}；</li>
 *   <li><b>不能超出受托方自身策略</b> —— 委派范围必须落在 Agent 的工具白名单 / RBAC 授权 /
 *       数据范围之内，否则委派会成为给低权限 Agent 提权的路径。</li>
 * </ol>
 *
 * <p>行使路径不重复实现判定：{@code NhiPrincipalAssembler#applyDelegation} 把委派的生效范围
 * 叠加到受托方主体上，本类只负责算清哪条委派此刻可用、还剩几次，并通过
 * {@link #withDelegation} 交出。</p>
 */
@Slf4j
@Service
@RequiredArgsConstructor
public class NhiDelegationService {

    /** delegation_id 随机段是 UUID，与 uk_delegation_id 冲突的概率可忽略；仍留几次重试以处理唯一键冲突 */
    private static final int MAX_DELEGATION_ID_ATTEMPTS = 5;

    /** 单次可行使委派查询的候选上限，防止某个 Agent 名下堆积的委派把认证路径拖慢 */
    private static final int USABLE_LOOKUP_LIMIT = 64;

    /** 委派链回溯上限，脏数据造出环时也必须能停下来 */
    private static final int MAX_CHAIN_WALK = 16;

    private static final int SWEEP_BATCH = 500;

    /** 委派有效期硬上限，与 {@code DelegationGrantRequest#ttlSeconds} 的 @Max 保持一致 */
    private static final Duration MAX_VALIDITY = Duration.ofDays(90);

    /** 到期收敛的事件类型；NhiConstants 尚未登记，先在本类内定义以免改动共享常量表 */
    private static final String AUDIT_DELEGATION_EXPIRED = "delegation.expired";

    private static final Set<String> DELEGATOR_TYPES = Set.of(
            NhiConstants.DELEGATOR_USER,
            NhiConstants.DELEGATOR_SERVICE_ACCOUNT,
            NhiConstants.DELEGATOR_AGENT);

    private static final Set<String> SCOPE_TYPES = Set.of(
            NhiConstants.SCOPE_ROLE,
            NhiConstants.SCOPE_PERMISSION,
            NhiConstants.SCOPE_RESOURCE,
            NhiConstants.SCOPE_TOOL);

    private static final Set<String> TARGET_STATUSES = Set.of(
            NhiConstants.STATUS_REVOKED,
            NhiConstants.STATUS_SUSPENDED,
            NhiConstants.STATUS_ACTIVE);

    private final NhiDelegationMapper delegationMapper;
    private final NhiAgentMapper agentMapper;
    private final NhiServiceAccountMapper serviceAccountMapper;
    private final NhiPrincipalAssembler principalAssembler;
    private final AuditService auditService;
    private final IdentityEventPublisher eventPublisher;

    /** 平台级委派链深度上限，与 Agent 自身的 {@code delegation_max_level} 取更严的一方 */
    @Value("${nexusiam.agent.max-delegation-depth:2}")
    private final int maxDelegationDepth;

    // ============================== 查询 ==============================

    /** 管理视角分页检索。租户条件由 {@link NhiTenants} 收口，平台运维视角可跨租户巡检。 */
    public PageResult<DelegationVO> page(Long tenantId, DelegationQuery query) {
        DelegationQuery q = query == null ? new DelegationQuery() : query;
        Page<NhiDelegationEntity> page = delegationMapper.selectPage(
                new Page<>(q.getPageNum(), q.getPageSize()), wrapper(tenantId, q, null, null));
        List<DelegationVO> records = page.getRecords().stream().map(this::decorate).toList();
        return PageResult.of(records, page.getTotal(), page.getCurrent(), page.getSize());
    }

    /** 委派详情。 */
    public DelegationVO get(Long tenantId, Long id) {
        return decorate(requireVisible(tenantId, id));
    }

    /** 按对外委派标识查详情。标识全局唯一，仍需校验租户可见性。 */
    public DelegationVO getByDelegationId(Long tenantId, String delegationId) {
        String ref = trimToNull(delegationId);
        if (ref == null) {
            throw new BizException(ErrorCode.BAD_REQUEST, "委派标识不能为空");
        }
        NhiDelegationEntity entity = delegationMapper.selectByDelegationId(ref);
        if (entity == null) {
            throw new BizException(ErrorCode.NOT_FOUND, "委派不存在: " + ref);
        }
        NhiTenants.requireAccess(entity.getTenantId(), tenantId);
        return decorate(entity);
    }

    /**
     * 当前用户自身发出的委派。授权方强制固定为调用者：
     * 自助接口的可见范围只能由服务端收敛，不接受请求体里的 delegatorId。
     */
    public PageResult<DelegationVO> mine(Long tenantId, Long userId, DelegationQuery query) {
        if (userId == null) {
            throw new BizException(ErrorCode.UNAUTHENTICATED, "无法识别当前登录用户");
        }
        DelegationQuery q = query == null ? new DelegationQuery() : query;
        Page<NhiDelegationEntity> page = delegationMapper.selectPage(
                new Page<>(q.getPageNum(), q.getPageSize()),
                wrapper(tenantId, q, NhiConstants.DELEGATOR_USER, userId));
        List<DelegationVO> records = page.getRecords().stream().map(this::decorate).toList();
        return PageResult.of(records, page.getTotal(), page.getCurrent(), page.getSize());
    }

    /** 某个 Agent 当前生效的委派，按到期时间升序（快过期的先用掉）。 */
    public List<DelegationVO> activeForAgent(Long tenantId, Long agentId) {
        NhiAgentEntity agent = requireAgent(NhiTenants.normalize(tenantId), agentId);
        List<NhiDelegationEntity> rows = delegationMapper.selectUsableByDelegate(
                agent.getTenantId(), NhiConstants.DELEGATOR_AGENT, agent.getId(),
                LocalDateTime.now(), USABLE_LOOKUP_LIMIT);
        return rows.stream()
                .filter(row -> DelegationVO.isUsable(row, LocalDateTime.now()))
                .map(this::decorate)
                .toList();
    }

    // ============================== 授予 ==============================

    /**
     * 授予入口（控制台侧）：先按「谁在授予」定租户，再落到
     * {@link #grant(Long, DelegationGrantRequest, String)}。
     *
     * <p><b>自助授予必须落在归属租户。</b>平台管理员切到租户 B 期间，「我发出的委派」按归属租户 A 取，
     * 新增若写进 B，提交成功但列表查不到。代他人授权继续用生效租户：那是管理动作，
     * 读取与变更的都是目标租户的资源。</p>
     *
     * <p>判据与 {@link #requireGrantAuthority} 共用 {@link #isSelfDelegator}，
     * 避免「鉴权按自助、落库按管理」的错配。</p>
     */
    @Transactional(rollbackFor = Exception.class)
    public DelegationVO grant(DelegationGrantRequest request, String operator) {
        if (request == null) {
            throw new BizException(ErrorCode.BAD_REQUEST, "委派授予请求不能为空");
        }
        Long tenantId = isSelfDelegator(request.getDelegatorType(), request.getDelegatorId())
                ? SecurityUtils.homeTenantId()
                : SecurityUtils.currentTenantId();
        return grant(tenantId, request, operator);
    }

    /**
     * 授予一条委派。校验顺序刻意是「先授权方、再受托方、最后范围」：
     * 授权方不存在时无需查 Agent，范围不合法时也不应留下受托方已通过校验的记录。
     */
    @Transactional(rollbackFor = Exception.class)
    public DelegationVO grant(Long tenantId, DelegationGrantRequest request, String operator) {
        long tenant = NhiTenants.normalize(tenantId);
        if (request == null) {
            throw new BizException(ErrorCode.BAD_REQUEST, "委派授予请求不能为空");
        }
        String delegatorType = normalizeType(request.getDelegatorType(), DELEGATOR_TYPES, "delegator_type");
        String delegateType = normalizeType(request.getDelegateType(), DELEGATOR_TYPES, "delegate_type");
        String scopeType = normalizeType(request.getScopeType(), SCOPE_TYPES, "scope_type");
        Long delegatorId = request.getDelegatorId();
        Long delegateId = request.getDelegateId();
        if (delegatorId == null || delegateId == null) {
            throw new BizException(ErrorCode.BAD_REQUEST, "授权方与受托方主键不能为空");
        }
        if (delegatorType.equals(delegateType) && delegatorId.equals(delegateId)) {
            throw new BizException(ErrorCode.BAD_REQUEST, "不能把权限委派给自己");
        }
        String reason = trimToNull(request.getReason());
        if (reason == null) {
            // 委派是权限的横向流动，必须记录原因，否则事后审查缺少证据
            throw new BizException(ErrorCode.BAD_REQUEST, "授予原因不能为空");
        }
        boolean selfGranted = requireGrantAuthority(delegatorType, delegatorId);

        requireDelegatorUsable(tenant, delegatorType, delegatorId);
        NhiAgentEntity delegateAgent = requireDelegateUsable(tenant, delegateType, delegateId);

        List<String> requested = normalizeValues(request.getScopeValues());
        NhiDelegationEntity parent = resolveParent(tenant, request.getParentDelegationId(),
                delegatorType, delegatorId, scopeType);

        // 再委派以父委派的生效范围为上限，链路只会越收越窄
        Set<String> universe = parent == null
                ? universeOf(tenant, delegatorType, delegatorId, scopeType)
                : new LinkedHashSet<>(readStringArray(parent.getEffectiveScope()));
        List<String> uncovered = NhiScopeMatcher.uncovered(universe, requested);
        if (!uncovered.isEmpty()) {
            denyGrant(tenant, delegatorType, delegatorId, delegateType, delegateId, scopeType,
                    uncovered, operator, parent == null
                            ? "授权方自身并不持有该范围"
                            : "超出父委派 " + parent.getDelegationId() + " 的生效范围");
        }
        requireWithinDelegatePolicy(tenant, delegateType, delegateId, delegateAgent, scopeType, requested);

        int chainDepth = parent == null ? 1 : nullSafe(parent.getChainDepth(), 1) + 1;
        requireChainDepthAllowed(delegateAgent, chainDepth);

        LocalDateTime now = LocalDateTime.now();
        LocalDateTime effectiveAt = request.getEffectiveAt() == null ? now : request.getEffectiveAt();
        LocalDateTime expireAt = resolveExpiry(request, effectiveAt);

        NhiDelegationEntity entity = NhiDelegationEntity.builder()
                .tenantId(tenant)
                .delegationId(uniqueDelegationId())
                .delegatorType(delegatorType)
                .delegatorId(delegatorId)
                .delegateType(delegateType)
                .delegateId(delegateId)
                .scopeType(scopeType)
                .scopeValues(JsonUtils.toJson(requested))
                .effectiveScope(JsonUtils.toJson(new ArrayList<>(
                        NhiScopeMatcher.retainCovered(universe, requested))))
                .chainDepth(chainDepth)
                .parentDelegationId(parent == null ? null : parent.getDelegationId())
                .requireConfirmation(Boolean.TRUE.equals(request.getRequireConfirmation()) ? 1 : 0)
                .maxUses(request.getMaxUses() == null ? 0 : Math.max(0, request.getMaxUses()))
                .usedCount(0)
                .effectiveAt(effectiveAt)
                .expireAt(expireAt)
                .status(NhiConstants.STATUS_ACTIVE)
                .build();
        try {
            delegationMapper.insert(entity);
        } catch (DuplicateKeyException e) {
            throw new BizException(ErrorCode.CONFLICT, "委派标识冲突，请重试: " + entity.getDelegationId());
        }

        audit(entity, NhiConstants.AUDIT_DELEGATION_GRANTED, AuditResult.SUCCESS, AuditSeverity.INFO,
                operator, detail -> {
                    detail.put("delegator", delegatorType + ":" + delegatorId);
                    detail.put("delegate", delegateType + ":" + delegateId);
                    detail.put("scopeType", scopeType);
                    detail.put("scopeValues", requested);
                    detail.put("effectiveScope", entity.getEffectiveScope());
                    detail.put("chainDepth", chainDepth);
                    detail.put("parentDelegationId", entity.getParentDelegationId());
                    detail.put("maxUses", entity.getMaxUses());
                    detail.put("requireConfirmation", entity.getRequireConfirmation());
                    detail.put("effectiveAt", effectiveAt.toString());
                    detail.put("expireAt", expireAt.toString());
                    detail.put("reason", reason);
                });
        log.info("granted delegation {} {}:{} -> {}:{} scope={} depth={} tenant={}",
                entity.getDelegationId(), delegatorType, delegatorId, delegateType, delegateId,
                scopeType, chainDepth, tenant);
        // 先组装返回值再发事件：decorate 还要回查名称与委派链，若它抛异常则事务回滚，
        // 而 Webhook 是同步派发的，先发事件等于对外宣布一条并不存在的委派
        DelegationVO vo = decorate(entity);
        publishGranted(entity, operator, selfGranted);
        return vo;
    }

    /**
     * 自助授予的边界：授权方就是当前登录主体时不需要 {@code delegation:grant}
     * （把自己的权限借出去是本人意志），代别人授权则必须持有该权限点。
     *
     * @return 是否为本人自助授予；事件载荷带上它，通知监听器据此决定是否提醒授权方
     *         「你的权限被借出去了」，本人操作时无需该提醒。
     */
    private boolean requireGrantAuthority(String delegatorType, Long delegatorId) {
        if (isSelfDelegator(delegatorType, delegatorId)) {
            return true;
        }
        SecurityUtils.requirePermission("delegation:grant");
        return false;
    }

    /**
     * 授权方是否就是当前登录主体，「自助」与「代他人授权」的分界线只有这一处。
     *
     * <p>授予（落库选哪个租户）与撤销（要不要 {@code delegation:revoke}）都靠它判定，
     * 分别实现会在只改一处时出现新增走自助、撤销走管理的行为错配。</p>
     */
    private boolean isSelfDelegator(String delegatorType, Long delegatorId) {
        UserPrincipal current = SecurityUtils.currentPrincipal().orElse(null);
        // 必须 trim：内层 normalizeType 会 trim + 转大写，外层不 trim 时 " user " 被判成
        // 「不是本人」→ 按生效租户落库，随后在内层又被当成本人免掉权限点，
        // 使合法请求变成「目标租户里查无此人」
        String type = delegatorType == null ? null : delegatorType.trim();
        return current != null
                && current.getPrincipalType() != null
                && type != null
                && type.equalsIgnoreCase(current.getPrincipalType())
                && current.getId() != null
                && current.getId().equals(delegatorId);
    }

    // ============================== 撤销 / 暂停 / 恢复 ==============================

    /**
     * 自助侧的状态变更（撤销 / 暂停 / 恢复）：按主键定位，再用资源自身的租户做归属校验。
     *
     * <p><b>不能用调用方的当前租户去查。</b>平台管理员切到租户 B 期间，「我发出的委派」按归属租户 A 取，
     * 行内撤销若按 B 查就会报「委派不存在」。</p>
     *
     * <p><b>也不能一律限定为归属租户。</b>同一端点承担管理语义（撤销他人委派需要
     * {@code delegation:revoke}），限定归属租户后平台管理员无法撤销目标租户的委派。</p>
     *
     * <p>因此先按 id 取实体、再校验归属：{@link SecurityUtils#requireHomeTenantOrAdmin} 对平台
     * 管理员豁免，管理能力保留；其余主体只能变更归属租户的资源。<b>跨租户一律当成不存在（404）
     * 而非 403</b>：在自增主键上返回 403 会泄露该 id 在其他租户中存在。校验通过后一律用
     * <b>实体自身的租户</b>继续，调用方无法决定查询哪个租户。</p>
     */
    @Transactional(rollbackFor = Exception.class)
    public DelegationVO changeStatusBySubject(Long id, DelegationRevokeRequest request, String operator) {
        NhiDelegationEntity entity = requireExisting(id);
        SecurityUtils.requireHomeTenantOrAdmin(entity.getTenantId());
        return changeStatus(entity.getTenantId(), id, request, operator);
    }

    /**
     * 变更委派状态。REVOKED 不可逆且会级联到再委派链，SUSPENDED 可恢复。
     *
     * <p>级联撤销是必需的：父委派被撤销后，派生的子委派若仍生效，撤销只作用于委派链的上半段。</p>
     */
    @Transactional(rollbackFor = Exception.class)
    public DelegationVO changeStatus(Long tenantId, Long id, DelegationRevokeRequest request, String operator) {
        NhiDelegationEntity entity = requireVisible(tenantId, id);
        if (request == null) {
            throw new BizException(ErrorCode.BAD_REQUEST, "状态变更请求不能为空");
        }
        String target = normalizeType(request.getStatus(), TARGET_STATUSES, "status");
        String reason = trimToNull(request.getReason());
        if (reason == null) {
            throw new BizException(ErrorCode.BAD_REQUEST, "状态变更原因不能为空");
        }
        requireRevokeAuthority(entity);
        LocalDateTime now = LocalDateTime.now();

        switch (target) {
            case NhiConstants.STATUS_REVOKED -> {
                if (NhiConstants.STATUS_REVOKED.equals(entity.getStatus())) {
                    // 幂等：批量清理脚本不应在第一条已撤销的委派上中断
                    return decorate(entity);
                }
                markRevoked(entity, reason, operator, now);
                int cascaded = cascadeRevoke(entity, reason, operator, now);
                audit(entity, NhiConstants.AUDIT_DELEGATION_REVOKED, AuditResult.SUCCESS, AuditSeverity.WARN,
                        operator, detail -> {
                            detail.put("reason", reason);
                            detail.put("usedCount", entity.getUsedCount());
                            detail.put("cascaded", cascaded);
                        });
                log.info("revoked delegation {} by {} (cascaded {}): {}",
                        entity.getDelegationId(), operator, cascaded, reason);
            }
            case NhiConstants.STATUS_SUSPENDED -> {
                if (NhiConstants.STATUS_SUSPENDED.equals(entity.getStatus())) {
                    return decorate(entity);
                }
                if (!NhiConstants.STATUS_ACTIVE.equals(entity.getStatus())) {
                    throw new BizException(ErrorCode.OPERATION_NOT_ALLOWED,
                            "只有生效中的委派可以暂停，当前状态: " + entity.getStatus());
                }
                entity.setStatus(NhiConstants.STATUS_SUSPENDED);
                entity.setRevokeReason(truncate(reason, 255));
                delegationMapper.updateById(entity);
                audit(entity, NhiConstants.AUDIT_DELEGATION_SUSPENDED, AuditResult.SUCCESS, AuditSeverity.WARN,
                        operator, detail -> detail.put("reason", reason));
                log.info("suspended delegation {} by {}: {}", entity.getDelegationId(), operator, reason);
            }
            default -> {
                if (!NhiConstants.STATUS_SUSPENDED.equals(entity.getStatus())) {
                    throw new BizException(ErrorCode.OPERATION_NOT_ALLOWED,
                            "只有已暂停的委派可以恢复，当前状态: " + entity.getStatus());
                }
                if (entity.getExpireAt() == null || !entity.getExpireAt().isAfter(now)) {
                    // 恢复已过期的委派会额外产生一个权限窗口，直接收敛成 EXPIRED
                    entity.setStatus(NhiConstants.STATUS_EXPIRED);
                    delegationMapper.updateById(entity);
                    throw new BizException(ErrorCode.OPERATION_NOT_ALLOWED, "委派已过期，无法恢复，请重新授予");
                }
                entity.setStatus(NhiConstants.STATUS_ACTIVE);
                entity.setRevokeReason(null);
                delegationMapper.updateById(entity);
                audit(entity, NhiConstants.AUDIT_DELEGATION_RESUMED, AuditResult.SUCCESS, AuditSeverity.INFO,
                        operator, detail -> detail.put("reason", reason));
                log.info("resumed delegation {} by {}: {}", entity.getDelegationId(), operator, reason);
            }
        }
        return decorate(entity);
    }

    /**
     * 撤销授权方名下全部在途委派（离职、账号停用、Agent 退役）。
     * 走 mapper 的批量 UPDATE，一条 SQL 收敛，避免逐个加载。
     */
    @Transactional(rollbackFor = Exception.class)
    public int revokeAllOfDelegator(Long tenantId, String delegatorType, Long delegatorId,
                                    String reason, String operator) {
        String type = normalizeType(delegatorType, DELEGATOR_TYPES, "delegator_type");
        if (delegatorId == null) {
            throw new BizException(ErrorCode.BAD_REQUEST, "授权方主键不能为空");
        }
        long tenant = NhiTenants.normalize(tenantId);
        LocalDateTime now = LocalDateTime.now();
        String trimmedReason = truncate(reason, 255);
        // 批量 UPDATE 拿不到被改的行，而事件必须逐条带出 delegationId 与受托方，
        // 否则订阅方无法判断自己的哪条委派被撤销。
        // 条件与 NhiDelegationMapper#revokeAllOfDelegator 的 WHERE 严格一致，改那边必须同步改这里。
        List<NhiDelegationEntity> inFlight = delegationMapper.selectList(
                new LambdaQueryWrapper<NhiDelegationEntity>()
                        .eq(NhiDelegationEntity::getTenantId, tenant)
                        .eq(NhiDelegationEntity::getDelegatorType, type)
                        .eq(NhiDelegationEntity::getDelegatorId, delegatorId)
                        .eq(NhiDelegationEntity::getStatus, NhiConstants.STATUS_ACTIVE));
        int affected = delegationMapper.revokeAllOfDelegator(tenant, type, delegatorId,
                now, operator, trimmedReason);
        if (affected > 0) {
            for (NhiDelegationEntity entity : inFlight) {
                publishRevoked(entity, reason, operator, now);
            }
            log.info("revoked {} in-flight delegation(s) of {}:{} by {}: {}",
                    affected, type, delegatorId, operator, reason);
        }
        return affected;
    }

    /** 到期巡检：把已过 expire_at 仍标记 ACTIVE 的委派刷成 EXPIRED，返回处理条数。 */
    @Transactional(rollbackFor = Exception.class)
    public int expireOverdue() {
        LocalDateTime now = LocalDateTime.now();
        List<NhiDelegationEntity> overdue = delegationMapper.selectExpiredActive(now, SWEEP_BATCH);
        for (NhiDelegationEntity entity : overdue) {
            delegationMapper.update(null, new LambdaUpdateWrapper<NhiDelegationEntity>()
                    .eq(NhiDelegationEntity::getId, entity.getId())
                    .eq(NhiDelegationEntity::getStatus, NhiConstants.STATUS_ACTIVE)
                    .set(NhiDelegationEntity::getStatus, NhiConstants.STATUS_EXPIRED));
            entity.setStatus(NhiConstants.STATUS_EXPIRED);
            audit(entity, AUDIT_DELEGATION_EXPIRED, AuditResult.SUCCESS, AuditSeverity.INFO, "system",
                    detail -> {
                        detail.put("reason", "到期自动失效");
                        detail.put("expireAt", entity.getExpireAt() == null ? "UNKNOWN"
                                : entity.getExpireAt().toString());
                        detail.put("usedCount", entity.getUsedCount());
                    });
        }
        if (!overdue.isEmpty()) {
            log.info("expired {} overdue delegation(s)", overdue.size());
        }
        return overdue.size();
    }

    // ============================== 行使支撑（供主体装配器调用） ==============================

    /**
     * 按对外标识解析一条<b>此刻可行使</b>的委派。
     *
     * <p>这是「过期委派必须停止被承认」的落点：判定与 {@link DelegationVO#isUsable} 同源，
     * 并把已过 expire_at 却仍标记 ACTIVE 的行收敛成 EXPIRED，
     * 避免定时巡检之前列表页与行使路径给出不一致的结果。</p>
     *
     * @return 不可行使时返回 empty（调用方按无委派处理，不要抛异常打断认证）
     */
    public Optional<NhiDelegationEntity> resolveUsable(Long tenantId, String delegationId) {
        String ref = trimToNull(delegationId);
        if (ref == null) {
            return Optional.empty();
        }
        NhiDelegationEntity entity = delegationMapper.selectByDelegationId(ref);
        if (entity == null) {
            return Optional.empty();
        }
        if (tenantId != null && entity.getTenantId() != null && !entity.getTenantId().equals(tenantId)) {
            log.warn("拒绝跨租户行使委派: delegationId={} rowTenant={} callerTenant={}",
                    ref, entity.getTenantId(), tenantId);
            return Optional.empty();
        }
        LocalDateTime now = LocalDateTime.now();
        if (NhiConstants.STATUS_ACTIVE.equals(entity.getStatus())
                && entity.getExpireAt() != null && !entity.getExpireAt().isAfter(now)) {
            delegationMapper.update(null, new LambdaUpdateWrapper<NhiDelegationEntity>()
                    .eq(NhiDelegationEntity::getId, entity.getId())
                    .eq(NhiDelegationEntity::getStatus, NhiConstants.STATUS_ACTIVE)
                    .set(NhiDelegationEntity::getStatus, NhiConstants.STATUS_EXPIRED));
            entity.setStatus(NhiConstants.STATUS_EXPIRED);
        }
        return DelegationVO.isUsable(entity, now) ? Optional.of(entity) : Optional.empty();
    }

    /** 受托方名下当前可行使的委派，按到期时间升序，优先使用快过期的。 */
    public List<NhiDelegationEntity> usableDelegationsFor(Long tenantId, String delegateType, Long delegateId) {
        String type = trimToNull(delegateType);
        if (type == null || delegateId == null) {
            return List.of();
        }
        LocalDateTime now = LocalDateTime.now();
        List<NhiDelegationEntity> rows = delegationMapper.selectUsableByDelegate(
                NhiTenants.normalize(tenantId), type.toUpperCase(), delegateId, now, USABLE_LOOKUP_LIMIT);
        return rows.stream().filter(row -> DelegationVO.isUsable(row, now)).toList();
    }

    /**
     * 在受托方主体上叠加委派上下文，产出带 {@code act} 声明的主体。
     *
     * <p>主体装配一律委托 {@link NhiPrincipalAssembler#applyDelegation}，本方法只补三件
     * 装配器不负责的事：确认委派属于该主体、原子扣减次数额度、留下行使审计。</p>
     *
     * @param base         受托方主体（通常是 Agent）
     * @param delegationId 要行使的委派标识；留空时自动挑选最快到期的一条
     * @param confirmed    人工确认是否已完成，用于满足 {@code require_confirmation}
     * @return 无可行使委派时返回 empty
     */
    public Optional<UserPrincipal> withDelegation(UserPrincipal base, String delegationId, boolean confirmed) {
        if (base == null || base.getId() == null) {
            return Optional.empty();
        }
        NhiDelegationEntity entity = pickDelegation(base, delegationId);
        if (entity == null) {
            return Optional.empty();
        }
        if (entity.getRequireConfirmation() != null && entity.getRequireConfirmation() == 1 && !confirmed) {
            throw new BizException(ErrorCode.APPROVAL_PENDING,
                    "委派 " + entity.getDelegationId() + " 要求人工确认后才能行使");
        }
        if (delegationMapper.consumeUse(entity.getId(), LocalDateTime.now()) == 0) {
            // consumeUse 的条件带 used_count 上界与有效期，返回 0 说明额度被并发请求占用或已失效
            throw new BizException(ErrorCode.OPERATION_NOT_ALLOWED,
                    "委派 " + entity.getDelegationId() + " 已无可用次数或已失效");
        }
        entity.setUsedCount(nullSafe(entity.getUsedCount(), 0) + 1);
        UserPrincipal principal = principalAssembler.applyDelegation(base, entity);
        audit(entity, NhiConstants.AUDIT_DELEGATION_USED, AuditResult.SUCCESS, AuditSeverity.DEBUG,
                base.getUsername(), detail -> {
                    detail.put("delegateType", entity.getDelegateType());
                    detail.put("delegateId", entity.getDelegateId());
                    detail.put("scopeType", entity.getScopeType());
                    detail.put("effectiveScope", entity.getEffectiveScope());
                    detail.put("usedCount", entity.getUsedCount());
                    detail.put("maxUses", entity.getMaxUses());
                    detail.put("confirmed", confirmed);
                });
        return Optional.of(principal);
    }

    public Optional<UserPrincipal> withDelegation(UserPrincipal base, String delegationId) {
        return withDelegation(base, delegationId, false);
    }

    /** 定位要行使的委派，并校验它确实发给了当前主体，否则任何 Agent 都能使用他人的委派。 */
    private NhiDelegationEntity pickDelegation(UserPrincipal base, String delegationId) {
        String ref = trimToNull(delegationId);
        if (ref != null) {
            NhiDelegationEntity entity = resolveUsable(base.getTenantId(), ref).orElse(null);
            if (entity == null) {
                return null;
            }
            if (!matchesDelegate(entity, base)) {
                log.warn("委派 {} 的受托方与当前主体不符，拒绝行使: delegate={}:{} principal={}:{}",
                        ref, entity.getDelegateType(), entity.getDelegateId(),
                        base.getPrincipalType(), base.getId());
                return null;
            }
            return entity;
        }
        return usableDelegationsFor(base.getTenantId(), base.getPrincipalType(), base.getId()).stream()
                .filter(entity -> matchesDelegate(entity, base))
                .findFirst()
                .orElse(null);
    }

    private static boolean matchesDelegate(NhiDelegationEntity entity, UserPrincipal base) {
        return entity.getDelegateId() != null
                && entity.getDelegateId().equals(base.getId())
                && entity.getDelegateType() != null
                && entity.getDelegateType().equalsIgnoreCase(base.getPrincipalType());
    }

    // ============================== 校验 ==============================

    /** 授权方必须存在且可用：委派的前提是该权限此刻确实归它所有。 */
    private void requireDelegatorUsable(long tenant, String delegatorType, Long delegatorId) {
        switch (delegatorType) {
            case NhiConstants.DELEGATOR_AGENT -> {
                NhiAgentEntity agent = requireAgent(tenant, delegatorId);
                if (!isAgentUsable(agent)) {
                    throw new BizException(ErrorCode.AGENT_SUSPENDED,
                            "授权方 Agent 不在可用状态: " + agent.getName());
                }
            }
            case NhiConstants.DELEGATOR_SERVICE_ACCOUNT -> {
                NhiServiceAccountEntity sa = requireServiceAccount(tenant, delegatorId);
                if (!NhiConstants.STATUS_ACTIVE.equals(sa.getStatus())) {
                    throw new BizException(ErrorCode.SERVICE_ACCOUNT_DISABLED,
                            "授权方服务账号已停用: " + sa.getName());
                }
                if (sa.getExpiresAt() != null && !sa.getExpiresAt().isAfter(LocalDateTime.now())) {
                    throw new BizException(ErrorCode.SERVICE_ACCOUNT_DISABLED,
                            "授权方服务账号已过期: " + sa.getName());
                }
            }
            default -> {
                if (!principalAssembler.userExists(tenant, delegatorId)) {
                    throw new BizException(ErrorCode.USER_NOT_FOUND, "授权方用户不存在: " + delegatorId);
                }
            }
        }
    }

    /**
     * 受托方校验。返回受托 Agent（非 Agent 受托方返回 null），供后续的策略子集判定与
     * 委派深度判定复用，避免同一个 Agent 行查两遍。
     */
    private NhiAgentEntity requireDelegateUsable(long tenant, String delegateType, Long delegateId) {
        switch (delegateType) {
            case NhiConstants.DELEGATOR_AGENT -> {
                NhiAgentEntity agent = requireAgent(tenant, delegateId);
                if (!NhiConstants.STATUS_ACTIVE.equals(agent.getStatus())) {
                    throw new BizException(ErrorCode.AGENT_SUSPENDED, "受托 Agent 已被停用: " + agent.getName());
                }
                if (!NhiConstants.STAGE_ACTIVE.equals(agent.getLifecycleStage())) {
                    // DRAFT/REVIEW 的 Agent 未通过治理审批，SUSPENDED/DECOMMISSIONED 的不应再获得权限
                    throw new BizException(ErrorCode.AGENT_SUSPENDED,
                            "受托 Agent 生命周期阶段为 " + agent.getLifecycleStage() + "，不可接受委派");
                }
                if (agent.getDecommissionAt() != null && !agent.getDecommissionAt().isAfter(LocalDateTime.now())) {
                    throw new BizException(ErrorCode.AGENT_SUSPENDED, "受托 Agent 已退役: " + agent.getName());
                }
                if (agent.getDelegationEnabled() == null || agent.getDelegationEnabled() != 1) {
                    throw new BizException(ErrorCode.OPERATION_NOT_ALLOWED,
                            "受托 Agent 未开启代表用户行动的能力: " + agent.getName());
                }
                return agent;
            }
            case NhiConstants.DELEGATOR_SERVICE_ACCOUNT -> {
                NhiServiceAccountEntity sa = requireServiceAccount(tenant, delegateId);
                if (!NhiConstants.STATUS_ACTIVE.equals(sa.getStatus())) {
                    throw new BizException(ErrorCode.SERVICE_ACCOUNT_DISABLED,
                            "受托服务账号已停用: " + sa.getName());
                }
                return null;
            }
            default -> {
                if (!principalAssembler.userExists(tenant, delegateId)) {
                    throw new BizException(ErrorCode.USER_NOT_FOUND, "受托用户不存在: " + delegateId);
                }
                return null;
            }
        }
    }

    /**
     * 授权方自身范围（通配模式集合）。
     *
     * <p>TOOL / RESOURCE 这两类范围在 RBAC 里没有独立存储，取值来源按主体类型分流：
     * Agent 有显式的工具白名单与数据范围，服务账号有 scopes，用户则回落到权限点
     * （工具/资源授权以 {@code tool:*}、{@code res:crm:*} 这类权限编码下发）。
     * 取不到明确白名单时回落到权限点是<b>刻意</b>的失败关闭：拒绝授予优于
     * 把「没有范围」解释为「全范围」。</p>
     */
    private Set<String> universeOf(long tenant, String delegatorType, Long delegatorId, String scopeType) {
        switch (scopeType) {
            case NhiConstants.SCOPE_ROLE:
                return principalAssembler.roleCodesOf(tenant, delegatorType, delegatorId);
            case NhiConstants.SCOPE_TOOL: {
                if (NhiConstants.DELEGATOR_AGENT.equals(delegatorType)) {
                    NhiAgentEntity agent = agentMapper.selectById(delegatorId);
                    if (agent != null) {
                        return NhiScopeMatcher.split(agent.getAllowedToolPatterns());
                    }
                }
                if (NhiConstants.DELEGATOR_SERVICE_ACCOUNT.equals(delegatorType)) {
                    NhiServiceAccountEntity sa = serviceAccountMapper.selectById(delegatorId);
                    if (sa != null) {
                        return NhiScopeMatcher.split(sa.getScopes());
                    }
                }
                return principalAssembler.permissionCodesOf(tenant, delegatorType, delegatorId);
            }
            case NhiConstants.SCOPE_RESOURCE: {
                if (NhiConstants.DELEGATOR_AGENT.equals(delegatorType)) {
                    NhiAgentEntity agent = agentMapper.selectById(delegatorId);
                    if (agent != null) {
                        Set<String> resources = flattenResourcePatterns(agent.getDataScope());
                        if (!resources.isEmpty()) {
                            return resources;
                        }
                    }
                }
                return principalAssembler.permissionCodesOf(tenant, delegatorType, delegatorId);
            }
            default:
                return principalAssembler.permissionCodesOf(tenant, delegatorType, delegatorId);
        }
    }

    /**
     * 受托 Agent 自身策略的子集判定。
     *
     * <p>这一层与授权方校验不同：授权方校验判定是否有资格授予，这里判定该 Agent 是否有资格接受。
     * 缺少它时，把 {@code *} 委派给只允许调用 {@code crm:*} 的沙箱 Agent 即成为绕过工具白名单的提权路径。</p>
     */
    private void requireWithinDelegatePolicy(long tenant, String delegateType, Long delegateId,
                                             NhiAgentEntity agent, String scopeType, List<String> requested) {
        if (!NhiConstants.DELEGATOR_AGENT.equals(delegateType) || agent == null) {
            return;
        }
        if (NhiConstants.SCOPE_TOOL.equals(scopeType)) {
            List<String> rejected = requested.stream()
                    .filter(tool -> !NhiScopeMatcher.toolAllowed(tool,
                            agent.getAllowedToolPatterns(), agent.getDeniedToolPatterns()))
                    .toList();
            if (!rejected.isEmpty()) {
                throw new BizException(ErrorCode.TOOL_NOT_ALLOWED,
                        "受托 Agent 的工具策略不允许: " + String.join(", ", rejected));
            }
            return;
        }
        Set<String> allowed = NhiConstants.SCOPE_RESOURCE.equals(scopeType)
                ? flattenResourcePatterns(agent.getDataScope())
                : (NhiConstants.SCOPE_ROLE.equals(scopeType)
                ? principalAssembler.roleCodesOf(tenant, NhiConstants.DELEGATOR_AGENT, delegateId)
                : principalAssembler.permissionCodesOf(tenant, NhiConstants.DELEGATOR_AGENT, delegateId));
        List<String> rejected = NhiScopeMatcher.uncovered(allowed, requested);
        if (!rejected.isEmpty()) {
            throw new BizException(ErrorCode.DELEGATION_EXCEEDED,
                    "超出受托 Agent 自身被允许的范围: " + String.join(", ", rejected));
        }
    }

    /** 父委派校验：只有父委派的受托方本人能拿它再委派，且范围类型必须一致。 */
    private NhiDelegationEntity resolveParent(long tenant, String parentDelegationId,
                                              String delegatorType, Long delegatorId, String scopeType) {
        String ref = trimToNull(parentDelegationId);
        if (ref == null) {
            return null;
        }
        NhiDelegationEntity parent = delegationMapper.selectByDelegationId(ref);
        if (parent == null) {
            throw new BizException(ErrorCode.NOT_FOUND, "父委派不存在: " + ref);
        }
        NhiTenants.requireAccess(parent.getTenantId(), tenant);
        if (!parent.getDelegateType().equals(delegatorType) || !parent.getDelegateId().equals(delegatorId)) {
            // 再委派的授权方必须是父委派的受托方，否则任何人都能接入他人的委派链
            throw new BizException(ErrorCode.FORBIDDEN, "只有父委派的受托方本人可以发起再委派");
        }
        if (!parent.getScopeType().equals(scopeType)) {
            throw new BizException(ErrorCode.BAD_REQUEST,
                    "再委派的范围类型必须与父委派一致: " + parent.getScopeType());
        }
        if (!DelegationVO.isUsable(parent, LocalDateTime.now())) {
            throw new BizException(ErrorCode.DELEGATION_REVOKED, "父委派已失效，不能用于再委派: " + ref);
        }
        return parent;
    }

    /** 委派深度取平台配置与 Agent 自身上限中更严的一方。 */
    private void requireChainDepthAllowed(NhiAgentEntity agent, int chainDepth) {
        int platformLimit = maxDelegationDepth <= 0 ? MAX_CHAIN_WALK : maxDelegationDepth;
        int agentLimit = agent == null || agent.getDelegationMaxLevel() == null || agent.getDelegationMaxLevel() <= 0
                ? platformLimit
                : Math.min(platformLimit, agent.getDelegationMaxLevel());
        if (chainDepth > agentLimit) {
            throw new BizException(ErrorCode.DELEGATION_EXCEEDED,
                    "委派链深度 " + chainDepth + " 超过允许上限 " + agentLimit);
        }
    }

    /** 自助撤销的边界：撤自己的委派不需要 {@code delegation:revoke}，撤别人的必须有该权限点。 */
    private void requireRevokeAuthority(NhiDelegationEntity entity) {
        if (isSelfDelegator(entity.getDelegatorType(), entity.getDelegatorId())) {
            return;
        }
        SecurityUtils.requirePermission("delegation:revoke");
    }

    private void markRevoked(NhiDelegationEntity entity, String reason, String operator, LocalDateTime now) {
        entity.setStatus(NhiConstants.STATUS_REVOKED);
        entity.setRevokedAt(now);
        entity.setRevokedBy(truncate(operator, 64));
        entity.setRevokeReason(truncate(reason, 255));
        delegationMapper.updateById(entity);
        // 这里是撤销的唯一收口：changeStatus 撤根委派、cascadeRevoke 逐层撤派生委派都经过它，
        // 因此父委派被撤时每条子委派也各自发出事件，订阅方能看到整条链
        publishRevoked(entity, reason, operator, now);
    }

    /** 逐层撤销派生委派，返回被级联撤销的条数。 */
    private int cascadeRevoke(NhiDelegationEntity root, String reason, String operator, LocalDateTime now) {
        int affected = 0;
        List<String> frontier = new ArrayList<>();
        frontier.add(root.getDelegationId());
        for (int level = 0; level < MAX_CHAIN_WALK && !frontier.isEmpty(); level++) {
            List<NhiDelegationEntity> children = delegationMapper.selectList(
                    new LambdaQueryWrapper<NhiDelegationEntity>()
                            .eq(NhiDelegationEntity::getTenantId, root.getTenantId())
                            .in(NhiDelegationEntity::getParentDelegationId, frontier)
                            .in(NhiDelegationEntity::getStatus,
                                    List.of(NhiConstants.STATUS_ACTIVE, NhiConstants.STATUS_SUSPENDED)));
            frontier = new ArrayList<>();
            for (NhiDelegationEntity child : children) {
                markRevoked(child, "父委派 " + root.getDelegationId() + " 已撤销: " + reason, operator, now);
                frontier.add(child.getDelegationId());
                affected++;
            }
        }
        return affected;
    }

    // ============================== 组装 ==============================

    private LambdaQueryWrapper<NhiDelegationEntity> wrapper(Long tenantId, DelegationQuery q,
                                                            String forcedDelegatorType,
                                                            Long forcedDelegatorId) {
        LocalDateTime now = LocalDateTime.now();
        LambdaQueryWrapper<NhiDelegationEntity> wrapper =
                NhiTenants.apply(new LambdaQueryWrapper<NhiDelegationEntity>(),
                        NhiDelegationEntity::getTenantId, tenantId)
                        .eq(forcedDelegatorType != null, NhiDelegationEntity::getDelegatorType, forcedDelegatorType)
                        .eq(forcedDelegatorId != null, NhiDelegationEntity::getDelegatorId, forcedDelegatorId)
                        .eq(trimToNull(q.getDelegateType()) != null,
                                NhiDelegationEntity::getDelegateType, upperOrNull(q.getDelegateType()))
                        .eq(q.getDelegateId() != null, NhiDelegationEntity::getDelegateId, q.getDelegateId())
                        .eq(trimToNull(q.getScopeType()) != null,
                                NhiDelegationEntity::getScopeType, upperOrNull(q.getScopeType()))
                        .eq(trimToNull(q.getParentDelegationId()) != null,
                                NhiDelegationEntity::getParentDelegationId, trimToNull(q.getParentDelegationId()))
                        .ge(q.getFrom() != null, NhiDelegationEntity::getCreatedAt, q.getFrom())
                        .lt(q.getTo() != null, NhiDelegationEntity::getCreatedAt, q.getTo())
                        .like(q.getKeyword() != null, NhiDelegationEntity::getDelegationId, q.getKeyword());
        if (forcedDelegatorType == null && trimToNull(q.getDelegatorType()) != null) {
            wrapper.eq(NhiDelegationEntity::getDelegatorType, upperOrNull(q.getDelegatorType()));
        }
        if (forcedDelegatorId == null && q.getDelegatorId() != null) {
            wrapper.eq(NhiDelegationEntity::getDelegatorId, q.getDelegatorId());
        }
        if (trimToNull(q.getStatus()) != null) {
            wrapper.eq(NhiDelegationEntity::getStatus, upperOrNull(q.getStatus()));
        } else if (!Boolean.TRUE.equals(q.getIncludeExpired())) {
            // 默认只看生效中的委派：审查视图关心当前谁在代谁行使权限
            wrapper.eq(NhiDelegationEntity::getStatus, NhiConstants.STATUS_ACTIVE)
                    .gt(NhiDelegationEntity::getExpireAt, now);
        }
        if (Boolean.TRUE.equals(q.getChainedOnly())) {
            wrapper.gt(NhiDelegationEntity::getChainDepth, 1);
        }
        if (q.getExpiringWithinDays() != null && q.getExpiringWithinDays() > 0) {
            wrapper.gt(NhiDelegationEntity::getExpireAt, now)
                    .le(NhiDelegationEntity::getExpireAt, now.plusDays(q.getExpiringWithinDays()));
        }
        wrapper.orderByDesc(NhiDelegationEntity::getId);
        return wrapper;
    }

    private DelegationVO decorate(NhiDelegationEntity entity) {
        DelegationVO vo = DelegationVO.from(entity);
        vo.setDelegatorName(resolveSubjectName(entity.getTenantId(), entity.getDelegatorType(),
                entity.getDelegatorId()));
        vo.setDelegateName(resolveSubjectName(entity.getTenantId(), entity.getDelegateType(),
                entity.getDelegateId()));
        vo.setChain(chainOf(entity));
        return vo;
    }

    /** 自根委派到本条的完整链路，供审查者看出权限的传递路径。 */
    private List<String> chainOf(NhiDelegationEntity entity) {
        List<String> chain = new ArrayList<>();
        chain.add(entity.getDelegationId());
        String parentRef = entity.getParentDelegationId();
        Long tenantId = entity.getTenantId();
        for (int hop = 0; hop < MAX_CHAIN_WALK && trimToNull(parentRef) != null; hop++) {
            NhiDelegationEntity parent = delegationMapper.selectByDelegationId(parentRef);
            if (parent == null || (tenantId != null && !tenantId.equals(parent.getTenantId()))) {
                break;
            }
            chain.add(0, parent.getDelegationId());
            parentRef = parent.getParentDelegationId();
        }
        return chain;
    }

    private String resolveSubjectName(Long tenantId, String subjectType, Long subjectId) {
        if (subjectId == null || subjectType == null) {
            return null;
        }
        return switch (subjectType) {
            case NhiConstants.DELEGATOR_AGENT -> {
                NhiAgentEntity agent = agentMapper.selectById(subjectId);
                yield agent == null ? "#" + subjectId : agent.getName();
            }
            case NhiConstants.DELEGATOR_SERVICE_ACCOUNT -> {
                NhiServiceAccountEntity sa = serviceAccountMapper.selectById(subjectId);
                yield sa == null ? "#" + subjectId : sa.getName();
            }
            default -> principalAssembler.resolveUserName(tenantId, subjectId);
        };
    }

    // ============================== 事件发布 ==============================

    /**
     * 委派事件的公共载荷。
     *
     * <p>名称在此解析好，不让消费方回查：{@code WebhookEventListener} 是 {@code @Async} 的，
     * 通知监听器更等到事务提交之后才执行，那时行可能已被再次改写甚至删除，
     * 回查只能读到处置之后的状态，而订阅方与受托方需要的是变更发生那一刻的状态。
     * 这也让 Webhook 载荷直接可读，订阅方无需各自实现 type+id → 名称 的翻译。</p>
     */
    private IdentityEvent delegationEvent(String eventType, NhiDelegationEntity entity) {
        Long tenantId = entity.getTenantId();
        return IdentityEvent.of(eventType, tenantId)
                .with("delegationId", entity.getDelegationId())
                .with("delegatorType", entity.getDelegatorType())
                .with("delegatorId", entity.getDelegatorId())
                .with("delegatorName", resolveSubjectName(tenantId, entity.getDelegatorType(),
                        entity.getDelegatorId()))
                .with("delegateType", entity.getDelegateType())
                .with("delegateId", entity.getDelegateId())
                .with("delegateName", resolveSubjectName(tenantId, entity.getDelegateType(),
                        entity.getDelegateId()))
                .with("scopeType", entity.getScopeType())
                .with("scopeValues", readStringArray(entity.getEffectiveScope()))
                .with("chainDepth", entity.getChainDepth())
                .with("parentDelegationId", entity.getParentDelegationId())
                .with("effectiveAt", entity.getEffectiveAt() == null ? null : entity.getEffectiveAt().toString())
                .with("expireAt", entity.getExpireAt() == null ? null : entity.getExpireAt().toString());
    }

    private void publishGranted(NhiDelegationEntity entity, String operator, boolean selfGranted) {
        eventPublisher.publish(delegationEvent(IdentityEvents.DELEGATION_GRANTED, entity)
                .with("maxUses", entity.getMaxUses())
                .with("requireConfirmation", entity.getRequireConfirmation())
                .with("selfGranted", selfGranted)
                .with("operator", operator));
    }

    private void publishRevoked(NhiDelegationEntity entity, String reason, String operator, LocalDateTime revokedAt) {
        eventPublisher.publish(delegationEvent(IdentityEvents.DELEGATION_REVOKED, entity)
                .with("reason", reason)
                .with("usedCount", entity.getUsedCount())
                .with("revokedAt", revokedAt == null ? null : revokedAt.toString())
                .with("operator", operator));
    }

    private NhiDelegationEntity requireVisible(Long tenantId, Long id) {
        NhiDelegationEntity entity = requireExisting(id);
        NhiTenants.requireAccess(entity.getTenantId(), tenantId);
        return entity;
    }

    /** 只按主键取，不做任何租户判断；校验方式由调用方决定。 */
    private NhiDelegationEntity requireExisting(Long id) {
        if (id == null) {
            throw new BizException(ErrorCode.BAD_REQUEST, "委派 ID 不能为空");
        }
        NhiDelegationEntity entity = delegationMapper.selectById(id);
        if (entity == null) {
            throw new BizException(ErrorCode.NOT_FOUND, "委派不存在: " + id);
        }
        return entity;
    }

    private NhiAgentEntity requireAgent(long tenant, Long agentId) {
        NhiAgentEntity agent = agentMapper.selectOne(new LambdaQueryWrapper<NhiAgentEntity>()
                .eq(NhiAgentEntity::getId, agentId)
                .eq(NhiAgentEntity::getTenantId, tenant)
                .last("LIMIT 1"));
        if (agent == null) {
            throw new BizException(ErrorCode.AGENT_NOT_FOUND, "Agent 不存在或不属于当前租户: " + agentId);
        }
        return agent;
    }

    private NhiServiceAccountEntity requireServiceAccount(long tenant, Long serviceAccountId) {
        NhiServiceAccountEntity sa = serviceAccountMapper.selectOne(new LambdaQueryWrapper<NhiServiceAccountEntity>()
                .eq(NhiServiceAccountEntity::getId, serviceAccountId)
                .eq(NhiServiceAccountEntity::getTenantId, tenant)
                .last("LIMIT 1"));
        if (sa == null) {
            throw new BizException(ErrorCode.NOT_FOUND, "服务账号不存在或不属于当前租户: " + serviceAccountId);
        }
        return sa;
    }

    private static boolean isAgentUsable(NhiAgentEntity agent) {
        return NhiConstants.STATUS_ACTIVE.equals(agent.getStatus())
                && NhiConstants.STAGE_ACTIVE.equals(agent.getLifecycleStage())
                && (agent.getDecommissionAt() == null || agent.getDecommissionAt().isAfter(LocalDateTime.now()));
    }

    /** 范围不合法时先留一条 DENIED 审计再抛异常：越权尝试本身是需要关注的信号。 */
    private void denyGrant(long tenant, String delegatorType, Long delegatorId, String delegateType,
                           Long delegateId, String scopeType, List<String> uncovered, String operator,
                           String cause) {
        AuditEvent event = AuditEvent.builder()
                .tenantId(tenant)
                .category(AuditCategory.NHI)
                .eventType(NhiConstants.AUDIT_DELEGATION_DENIED)
                .action("delegation.grant")
                .result(AuditResult.DENIED)
                .severity(AuditSeverity.WARN)
                .actorName(operator)
                .targetType(NhiConstants.AUDIT_TARGET_DELEGATION)
                .targetId(delegateType + ":" + delegateId)
                .resource("delegation:grant")
                .errorCode(String.valueOf(ErrorCode.DELEGATION_EXCEEDED.getCode()))
                .errorMessage(cause + ": " + String.join(", ", uncovered))
                .build();
        event.addDetail("delegator", delegatorType + ":" + delegatorId);
        event.addDetail("delegate", delegateType + ":" + delegateId);
        event.addDetail("scopeType", scopeType);
        event.addDetail("uncoveredScope", uncovered);
        auditService.record(event);
        log.warn("denied delegation grant by {}: {}:{} -> {}:{} uncovered={}",
                operator, delegatorType, delegatorId, delegateType, delegateId, uncovered);
        throw new BizException(ErrorCode.DELEGATION_EXCEEDED,
                cause + "，以下范围无法委派: " + String.join(", ", uncovered));
    }

    private void audit(NhiDelegationEntity entity, String eventType, AuditResult result, AuditSeverity severity,
                       String operator, java.util.function.Consumer<Map<String, Object>> detailFiller) {
        Map<String, Object> detail = new LinkedHashMap<>();
        detailFiller.accept(detail);
        AuditEvent event = AuditEvent.builder()
                .tenantId(entity.getTenantId())
                .category(AuditCategory.NHI)
                .eventType(eventType)
                .actorName(operator)
                .targetType(NhiConstants.AUDIT_TARGET_DELEGATION)
                .targetId(entity.getDelegationId() == null ? String.valueOf(entity.getId())
                        : entity.getDelegationId())
                .targetName(entity.getDelegatorType() + ":" + entity.getDelegatorId()
                        + " -> " + entity.getDelegateType() + ":" + entity.getDelegateId())
                .resource("delegation:" + entity.getId())
                .result(result)
                .severity(severity)
                .detail(detail)
                .build();
        auditService.record(event);
    }

    // ============================== 小工具 ==============================

    /**
     * 有效期解析。{@code expire_at} 在表里是 NOT NULL：委派必须有时限，
     * 永不过期的授权等同于永久授予权限，会绕过委派审查机制。
     */
    private static LocalDateTime resolveExpiry(DelegationGrantRequest request, LocalDateTime effectiveAt) {
        LocalDateTime ceiling = effectiveAt.plus(MAX_VALIDITY);
        if (request.getExpireAt() != null) {
            if (!request.getExpireAt().isAfter(effectiveAt)) {
                throw new BizException(ErrorCode.BAD_REQUEST, "过期时间必须晚于生效时间");
            }
            if (request.getExpireAt().isAfter(ceiling)) {
                throw new BizException(ErrorCode.BAD_REQUEST,
                        "委派有效期不得超过 " + MAX_VALIDITY.toDays() + " 天");
            }
            return request.getExpireAt();
        }
        if (request.getTtlSeconds() != null && request.getTtlSeconds() > 0) {
            long ttl = Math.min(request.getTtlSeconds(), MAX_VALIDITY.getSeconds());
            return effectiveAt.plusSeconds(ttl);
        }
        throw new BizException(ErrorCode.BAD_REQUEST, "必须指定过期时间 expireAt 或有效时长 ttlSeconds");
    }

    private String uniqueDelegationId() {
        for (int attempt = 0; attempt < MAX_DELEGATION_ID_ATTEMPTS; attempt++) {
            String candidate = NhiSecrets.newDelegationId();
            if (delegationMapper.selectByDelegationId(candidate) == null) {
                return candidate;
            }
        }
        throw new BizException(ErrorCode.INTERNAL_ERROR, "无法生成唯一的委派标识，请重试");
    }

    private static List<String> normalizeValues(Collection<String> values) {
        Set<String> normalized = new LinkedHashSet<>();
        if (values != null) {
            for (String value : values) {
                String trimmed = trimToNull(value);
                if (trimmed != null) {
                    normalized.add(trimmed);
                }
            }
        }
        if (normalized.isEmpty()) {
            throw new BizException(ErrorCode.BAD_REQUEST, "委派范围不能为空");
        }
        return new ArrayList<>(normalized);
    }

    /** 把 Agent 的 dataScope JSON 拍平成资源模式集合，仅取字符串叶子（键名是维度，不是资源）。 */
    private static Set<String> flattenResourcePatterns(String dataScopeJson) {
        Set<String> patterns = new LinkedHashSet<>();
        collectStrings(JsonUtils.toMap(dataScopeJson), patterns, 0);
        return patterns;
    }

    private static void collectStrings(Object node, Set<String> sink, int depth) {
        if (node == null || depth > MAX_CHAIN_WALK) {
            return;
        }
        if (node instanceof String value) {
            String trimmed = trimToNull(value);
            if (trimmed != null) {
                sink.add(trimmed);
            }
            return;
        }
        if (node instanceof Collection<?> collection) {
            collection.forEach(item -> collectStrings(item, sink, depth + 1));
            return;
        }
        if (node instanceof Map<?, ?> map) {
            map.values().forEach(item -> collectStrings(item, sink, depth + 1));
        }
    }

    private static String normalizeType(String value, Set<String> allowed, String field) {
        String normalized = upperOrNull(value);
        if (normalized == null) {
            throw new BizException(ErrorCode.BAD_REQUEST, field + " 不能为空");
        }
        if (!allowed.contains(normalized)) {
            throw new BizException(ErrorCode.BAD_REQUEST, field + " 取值不合法: " + value + "，允许值 " + allowed);
        }
        return normalized;
    }

    private static List<String> readStringArray(String json) {
        List<String> values = JsonUtils.toStringList(json);
        return values == null ? new ArrayList<>() : new ArrayList<>(values);
    }

    private static int nullSafe(Integer value, int fallback) {
        return value == null ? fallback : value;
    }

    private static String upperOrNull(String value) {
        String trimmed = trimToNull(value);
        return trimmed == null ? null : trimmed.toUpperCase();
    }

    private static String trimToNull(String value) {
        if (value == null) {
            return null;
        }
        String trimmed = value.trim();
        return trimmed.isEmpty() ? null : trimmed;
    }

    private static String truncate(String value, int max) {
        if (value == null || value.length() <= max) {
            return value;
        }
        return value.substring(0, max);
    }
}
