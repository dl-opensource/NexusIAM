package com.nexusiam.nhi.service;

import com.baomidou.mybatisplus.core.conditions.query.LambdaQueryWrapper;
import com.baomidou.mybatisplus.core.conditions.update.LambdaUpdateWrapper;
import com.baomidou.mybatisplus.extension.plugins.pagination.Page;
import com.nexusiam.app.support.PemUtils;
import com.nexusiam.app.support.SecretMasking;
import com.nexusiam.app.support.SigningAlgorithm;
import com.nexusiam.audit.AuditCategory;
import com.nexusiam.audit.AuditEvent;
import com.nexusiam.audit.AuditResult;
import com.nexusiam.audit.AuditService;
import com.nexusiam.audit.AuditSeverity;
import com.nexusiam.authz.service.SubjectRoleService;
import com.nexusiam.authz.support.SubjectTypes;
import com.nexusiam.authz.vo.SubjectRoleVO;
import com.nexusiam.common.api.BizException;
import com.nexusiam.common.api.ErrorCode;
import com.nexusiam.common.api.PageResult;
import com.nexusiam.common.event.IdentityEvent;
import com.nexusiam.common.event.IdentityEventPublisher;
import com.nexusiam.common.event.IdentityEvents;
import com.nexusiam.common.util.CodecUtils;
import com.nexusiam.common.util.JsonUtils;
import com.nexusiam.nhi.dto.AgentCredentialRotateRequest;
import com.nexusiam.nhi.dto.AgentLifecycleRequest;
import com.nexusiam.nhi.dto.AgentQuery;
import com.nexusiam.nhi.dto.AgentSaveRequest;
import com.nexusiam.nhi.dto.SubjectRoleBindRequest;
import com.nexusiam.nhi.entity.NhiAgentEntity;
import com.nexusiam.nhi.entity.NhiAgentLifecycleEventEntity;
import com.nexusiam.nhi.entity.NhiApiKeyEntity;
import com.nexusiam.nhi.entity.NhiDelegationEntity;
import com.nexusiam.nhi.entity.NhiServiceAccountEntity;
import com.nexusiam.nhi.mapper.NhiAgentLifecycleEventMapper;
import com.nexusiam.nhi.mapper.NhiAgentMapper;
import com.nexusiam.nhi.mapper.NhiApiKeyMapper;
import com.nexusiam.nhi.mapper.NhiDelegationMapper;
import com.nexusiam.nhi.mapper.NhiServiceAccountMapper;
import com.nexusiam.nhi.support.NhiConcurrencyLimiter;
import com.nexusiam.nhi.support.NhiConstants;
import com.nexusiam.nhi.support.NhiJwtVerifier;
import com.nexusiam.nhi.support.NhiRateLimiter;
import com.nexusiam.nhi.support.NhiScopeMatcher;
import com.nexusiam.nhi.support.NhiSecrets;
import com.nexusiam.nhi.support.NhiTenants;
import com.nexusiam.nhi.vo.AgentLifecycleEventVO;
import com.nexusiam.nhi.vo.AgentVO;
import com.nexusiam.nhi.vo.ApiKeyIssuedVO;
import com.nexusiam.nhi.vo.ServiceAccountSecretVO;
import jakarta.annotation.PostConstruct;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.dao.DuplicateKeyException;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import java.nio.charset.StandardCharsets;
import java.time.LocalDateTime;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Objects;
import java.util.Optional;
import java.util.Set;
import java.util.function.Consumer;

/**
 * AI Agent 身份管理：CRUD、生命周期状态机、凭证轮换、角色绑定与机器认证支撑。
 *
 * <p>Agent 与服务账号（某个运行中的进程）的区别在于它是<b>自主决策体</b>：自行选择工具、
 * 决定调用顺序，并代表人行事。因此比服务账号多两道治理闸门 ——
 * 生命周期状态机（谁在何时放行）与工具白/黑名单（允许调用什么）。</p>
 *
 * <p>状态机与 {@code status} 列刻意分成两个维度：{@code lifecycle_stage} 是治理审批轨迹，
 * {@code status} 是账号启停。每次跃迁都同步折算出 status（见 {@link #statusOfStage}），
 * 让只看得懂 ACTIVE/DISABLED 的下游（认证过滤器、{@code UserPrincipal#isEnabled}）
 * 不必理解状态机就能得到正确结论。</p>
 */
@Slf4j
@Service
@RequiredArgsConstructor
public class NhiAgentService {

    private static final int DEFAULT_REVIEW_INTERVAL_DAYS = 90;
    private static final int DEFAULT_MAX_CONCURRENCY = 10;
    private static final int DEFAULT_RATE_LIMIT_PER_MINUTE = 120;
    private static final int DEFAULT_DELEGATION_MAX_LEVEL = 1;

    /** JWT 断言允许的时钟偏移（秒）：跨机器部署存在 NTP 漂移，零容忍会造成大量认证失败 */
    private static final long CLOCK_SKEW_SECONDS = 60L;

    /** last_active_at 回写节流窗口：Agent 认证频率远高于人类登录，逐次写入会让该行成为热点 */
    private static final long ACTIVE_TOUCH_THROTTLE_SECONDS = 60L;

    private static final int SWEEP_BATCH = 500;
    private static final int MAX_EVENT_LIMIT = 200;
    private static final int DEFAULT_EVENT_LIMIT = 50;

    private static final Set<String> CREDENTIAL_TYPES = Set.of(
            NhiConstants.CRED_CLIENT_SECRET, NhiConstants.CRED_JWT_BEARER,
            NhiConstants.CRED_MTLS, NhiConstants.CRED_API_KEY);

    private static final Set<String> TRUST_LEVELS = Set.of(
            NhiConstants.TRUST_SANDBOX, NhiConstants.TRUST_STANDARD, NhiConstants.TRUST_TRUSTED);

    /** 注册时可指定的初始阶段。ACTIVE 必须经审批接口进入，否则状态机不起作用。 */
    private static final Set<String> INITIAL_STAGES = Set.of(
            NhiConstants.STAGE_DRAFT, NhiConstants.STAGE_REVIEW);

    private static final String ACTION_SUBMIT_REVIEW = "SUBMIT_REVIEW";
    private static final String ACTION_APPROVE = "APPROVE";
    private static final String ACTION_ACTIVATE = "ACTIVATE";
    private static final String ACTION_SUSPEND = "SUSPEND";
    private static final String ACTION_RESUME = "RESUME";
    private static final String ACTION_DECOMMISSION = "DECOMMISSION";
    private static final String ACTION_REVIEW = "REVIEW";

    /**
     * 新建 Agent 未指定信任等级时使用的默认值，取自 {@code nexusiam.agent.default-trust-level}。
     * 该配置项必须真实生效：硬编码默认值会让运维按 yml 调整后仍得到不同的信任等级。
     */
    @Value("${nexusiam.agent.default-trust-level:STANDARD}")
    private String defaultTrustLevel = NhiConstants.TRUST_STANDARD;

    private final NhiAgentMapper agentMapper;
    private final NhiAgentLifecycleEventMapper lifecycleEventMapper;
    private final NhiApiKeyMapper apiKeyMapper;
    private final NhiDelegationMapper delegationMapper;
    private final NhiServiceAccountMapper serviceAccountMapper;
    private final SubjectRoleService subjectRoleService;
    private final AuditService auditService;
    private final NhiPrincipalAssembler principalAssembler;
    private final NhiRateLimiter rateLimiter;
    private final NhiConcurrencyLimiter concurrencyLimiter;
    private final NhiJwtVerifier jwtVerifier;
    private final NhiApiKeyService apiKeyService;
    private final NhiServiceAccountService serviceAccountService;
    private final IdentityEventPublisher eventPublisher;

    /**
     * 一次生命周期跃迁的定义：目标阶段、写入 {@code nxi_agent_lifecycle_event} 的事件类型，
     * 以及允许发起该动作的源阶段集合。
     */
    private record Transition(String toStage, String eventType, Set<String> allowedFrom) {
    }

    /**
     * 状态机转移表。
     *
     * <p>用不可变表而非 if/else 链，使合法跃迁集合可完整审阅并被单测覆盖：
     * Agent 放行是治理动作，多出一条未登记的跃迁即审计缺陷。</p>
     */
    private static final Map<String, Transition> TRANSITIONS = Map.of(
            ACTION_SUBMIT_REVIEW, new Transition(NhiConstants.STAGE_REVIEW, NhiConstants.EVENT_REVIEW,
                    Set.of(NhiConstants.STAGE_DRAFT, NhiConstants.STAGE_ACTIVE, NhiConstants.STAGE_SUSPENDED)),
            ACTION_APPROVE, new Transition(NhiConstants.STAGE_ACTIVE, NhiConstants.EVENT_APPROVE,
                    Set.of(NhiConstants.STAGE_REVIEW)),
            ACTION_ACTIVATE, new Transition(NhiConstants.STAGE_ACTIVE, NhiConstants.EVENT_APPROVE,
                    Set.of(NhiConstants.STAGE_DRAFT, NhiConstants.STAGE_REVIEW)),
            ACTION_SUSPEND, new Transition(NhiConstants.STAGE_SUSPENDED, NhiConstants.EVENT_SUSPEND,
                    Set.of(NhiConstants.STAGE_DRAFT, NhiConstants.STAGE_REVIEW, NhiConstants.STAGE_ACTIVE)),
            ACTION_RESUME, new Transition(NhiConstants.STAGE_ACTIVE, NhiConstants.EVENT_RESUME,
                    Set.of(NhiConstants.STAGE_SUSPENDED)),
            ACTION_DECOMMISSION, new Transition(NhiConstants.STAGE_DECOMMISSIONED, NhiConstants.EVENT_DEREGISTER,
                    Set.of(NhiConstants.STAGE_DRAFT, NhiConstants.STAGE_REVIEW,
                            NhiConstants.STAGE_ACTIVE, NhiConstants.STAGE_SUSPENDED)));

    /** 凭证轮换结果：Agent 详情 + 被轮换的 API Key 明文（各只出现一次）+ 被轮换的服务账号密钥。 */
    public record AgentCredentialRotation(AgentVO agent,
                                           List<ApiKeyIssuedVO> rotatedApiKeys,
                                           ServiceAccountSecretVO rotatedClientSecret) {
    }

    // ============================== 查询 ==============================

    public PageResult<AgentVO> page(Long tenantId, AgentQuery query) {
        AgentQuery q = query == null ? new AgentQuery() : query;
        LocalDateTime now = LocalDateTime.now();
        LambdaQueryWrapper<NhiAgentEntity> wrapper =
                NhiTenants.apply(new LambdaQueryWrapper<NhiAgentEntity>(), NhiAgentEntity::getTenantId, tenantId)
                        .eq(trimToNull(q.getKind()) != null, NhiAgentEntity::getKind, trimToNull(q.getKind()))
                        .eq(trimToNull(q.getTrustLevel()) != null,
                                NhiAgentEntity::getTrustLevel, trimToNull(q.getTrustLevel()))
                        .eq(trimToNull(q.getLifecycleStage()) != null,
                                NhiAgentEntity::getLifecycleStage, trimToNull(q.getLifecycleStage()))
                        .eq(trimToNull(q.getStatus()) != null, NhiAgentEntity::getStatus, trimToNull(q.getStatus()))
                        .eq(trimToNull(q.getVendor()) != null, NhiAgentEntity::getVendor, trimToNull(q.getVendor()))
                        .eq(trimToNull(q.getModel()) != null, NhiAgentEntity::getModel, trimToNull(q.getModel()))
                        .eq(q.getOwnerUserId() != null, NhiAgentEntity::getOwnerUserId, q.getOwnerUserId())
                        .eq(q.getServiceAccountId() != null,
                                NhiAgentEntity::getServiceAccountId, q.getServiceAccountId())
                        .eq(trimToNull(q.getAgentId()) != null, NhiAgentEntity::getAgentId, trimToNull(q.getAgentId()))
                        .eq(q.getDelegationEnabled() != null, NhiAgentEntity::getDelegationEnabled,
                                Boolean.TRUE.equals(q.getDelegationEnabled()) ? 1 : 0)
                        .and(q.getKeyword() != null, w -> w
                                .like(NhiAgentEntity::getAgentId, q.getKeyword()).or()
                                .like(NhiAgentEntity::getName, q.getKeyword()).or()
                                .like(NhiAgentEntity::getDescription, q.getKeyword()));
        if (Boolean.TRUE.equals(q.getReviewOverdue())) {
            wrapper.gt(NhiAgentEntity::getReviewIntervalDays, 0)
                    .apply("COALESCE(last_review_at, created_at) <= DATE_SUB({0}, "
                            + "INTERVAL review_interval_days DAY)", now);
        }
        if (q.getInactiveWithinDays() != null && q.getInactiveWithinDays() > 0) {
            LocalDateTime deadline = now.minusDays(q.getInactiveWithinDays());
            wrapper.and(w -> w.isNull(NhiAgentEntity::getLastActiveAt)
                    .or().le(NhiAgentEntity::getLastActiveAt, deadline));
        }
        wrapper.orderByDesc(NhiAgentEntity::getId);

        Page<NhiAgentEntity> page = agentMapper.selectPage(new Page<>(q.getPageNum(), q.getPageSize()), wrapper);
        List<AgentVO> records = page.getRecords().stream().map(this::decorate).toList();
        return PageResult.of(records, page.getTotal(), page.getCurrent(), page.getSize());
    }

    public AgentVO get(Long tenantId, Long id) {
        return decorate(requireOwned(tenantId, id));
    }

    public AgentVO getByAgentId(Long tenantId, String agentId) {
        String ref = trimToNull(agentId);
        if (ref == null) {
            throw new BizException(ErrorCode.BAD_REQUEST, "agent_id 不能为空");
        }
        NhiAgentEntity entity = agentMapper.selectOne(
                NhiTenants.apply(new LambdaQueryWrapper<NhiAgentEntity>(), NhiAgentEntity::getTenantId, tenantId)
                        .eq(NhiAgentEntity::getAgentId, ref)
                        .last("LIMIT 1"));
        if (entity == null) {
            throw new BizException(ErrorCode.AGENT_NOT_FOUND, "Agent 不存在: " + ref);
        }
        return decorate(entity);
    }

    /** Agent 当前生效的角色绑定。 */
    public List<SubjectRoleVO> roles(Long tenantId, Long id) {
        requireOwned(tenantId, id);
        return subjectRoleService.listEffective(NhiTenants.normalize(tenantId), SubjectTypes.AGENT, id);
    }

    /**
     * 生命周期事件轨迹（最新在前）。
     *
     * <p>{@code nxi_agent_lifecycle_event} 是 append-only 的治理证据，只读不删，
     * 审查时靠它回答该 Agent 由谁在何时放行、为何被暂停过。</p>
     */
    public List<AgentLifecycleEventVO> lifecycleEvents(Long tenantId, Long id, Integer limit) {
        NhiAgentEntity agent = requireOwned(tenantId, id);
        int size = limit == null || limit <= 0 ? DEFAULT_EVENT_LIMIT : Math.min(limit, MAX_EVENT_LIMIT);
        List<NhiAgentLifecycleEventEntity> events = lifecycleEventMapper.selectList(
                new LambdaQueryWrapper<NhiAgentLifecycleEventEntity>()
                        .eq(NhiAgentLifecycleEventEntity::getTenantId, agent.getTenantId())
                        .eq(NhiAgentLifecycleEventEntity::getAgentId, agent.getId())
                        .orderByDesc(NhiAgentLifecycleEventEntity::getId)
                        .last("LIMIT " + size));
        List<AgentLifecycleEventVO> result = new ArrayList<>(events.size());
        for (NhiAgentLifecycleEventEntity event : events) {
            AgentLifecycleEventVO vo = AgentLifecycleEventVO.from(event);
            vo.setAgentRef(agent.getAgentId());
            result.add(vo);
        }
        return result;
    }

    // ============================== 注册 / 更新 ==============================

    /**
     * 注册 Agent。
     *
     * <p>初始阶段只能是 DRAFT 或 REVIEW，刚注册的 Agent 一律不可用：
     * 「注册」与「放行」是两个动作、由两个权限点分别控制，否则任何能创建 Agent 的主体
     * 都能直接为自己创建一个可用的自主执行体。</p>
     */
    @Transactional(rollbackFor = Exception.class)
    public AgentVO create(Long tenantId, AgentSaveRequest request, String operator) {
        long tenant = NhiTenants.normalize(tenantId);
        String agentId = trimToNull(request.getAgentId());
        if (agentId == null) {
            agentId = NhiSecrets.newAgentId();
        } else if (existsByAgentId(tenant, agentId)) {
            throw new BizException(ErrorCode.CONFLICT, "agent_id 已存在: " + agentId);
        }
        validateOwner(tenant, request.getOwnerUserId());
        String credentialType = normalizeCredentialType(request.getCredentialType(),
                NhiConstants.CRED_CLIENT_SECRET);
        validateServiceAccount(tenant, request.getServiceAccountId(), credentialType);
        String initialStage = normalizeInitialStage(request.getLifecycleStage());

        NhiAgentEntity entity = NhiAgentEntity.builder()
                .tenantId(tenant)
                .agentId(agentId)
                .name(request.getName().trim())
                .description(trimToNull(request.getDescription()))
                .kind(trimToNull(request.getKind()) == null
                        ? NhiConstants.AGENT_KIND_GENERIC : request.getKind().trim().toUpperCase())
                .vendor(trimToNull(request.getVendor()))
                .model(trimToNull(request.getModel()))
                .version(trimToNull(request.getVersion()))
                .ownerUserId(request.getOwnerUserId())
                .ownerOrgId(request.getOwnerOrgId())
                .serviceAccountId(request.getServiceAccountId())
                .credentialType(credentialType)
                .publicKeyPem(normalizePublicKeyPem(request.getPublicKeyPem()))
                .mtlsEnabled(Boolean.TRUE.equals(request.getMtlsEnabled()) ? 1 : 0)
                .trustLevel(normalizeTrustLevel(request.getTrustLevel()))
                .sandboxMode(request.getSandboxMode() == null || Boolean.TRUE.equals(request.getSandboxMode()) ? 1 : 0)
                .maxConcurrency(request.getMaxConcurrency() == null
                        ? DEFAULT_MAX_CONCURRENCY : request.getMaxConcurrency())
                .rateLimitPerMinute(request.getRateLimitPerMinute() == null
                        ? DEFAULT_RATE_LIMIT_PER_MINUTE : request.getRateLimitPerMinute())
                .dailyTokenBudget(request.getDailyTokenBudget() == null ? 0L : request.getDailyTokenBudget())
                .dataScope(toJsonOrNull(request.getDataScope()))
                .allowedToolPatterns(NhiScopeMatcher.join(request.getAllowedToolPatterns()))
                .deniedToolPatterns(NhiScopeMatcher.join(request.getDeniedToolPatterns()))
                .delegationEnabled(Boolean.TRUE.equals(request.getDelegationEnabled()) ? 1 : 0)
                .delegationMaxLevel(request.getDelegationMaxLevel() == null
                        ? DEFAULT_DELEGATION_MAX_LEVEL : request.getDelegationMaxLevel())
                .requireHumanApprovalFor(NhiScopeMatcher.join(request.getRequireHumanApprovalFor()))
                .lifecycleStage(initialStage)
                .decommissionAt(request.getDecommissionAt())
                .reviewIntervalDays(request.getReviewIntervalDays() == null
                        ? DEFAULT_REVIEW_INTERVAL_DAYS : request.getReviewIntervalDays())
                .status(statusOfStage(initialStage))
                .createdBy(operator)
                .build();
        validateCredentialShape(entity);
        try {
            agentMapper.insert(entity);
        } catch (DuplicateKeyException e) {
            throw new BizException(ErrorCode.CONFLICT, "agent_id 已存在: " + agentId);
        }

        recordLifecycle(entity, null, initialStage, NhiConstants.EVENT_CREATE, "Agent 注册", operator);
        replaceRoles(tenant, entity.getId(), request.getRoleIds(), null, "Agent 注册时绑定", operator);

        audit(tenant, NhiConstants.AUDIT_AGENT_REGISTERED, entity, AuditResult.SUCCESS, operator, detail -> {
            detail.put("kind", entity.getKind());
            detail.put("vendor", entity.getVendor());
            detail.put("model", entity.getModel());
            detail.put("ownerUserId", entity.getOwnerUserId());
            detail.put("credentialType", credentialType);
            detail.put("trustLevel", entity.getTrustLevel());
            detail.put("lifecycleStage", initialStage);
            detail.put("delegationEnabled", entity.getDelegationEnabled());
            detail.put("allowedToolPatterns", entity.getAllowedToolPatterns());
        });
        eventPublisher.publish(IdentityEvent.of(IdentityEvents.AGENT_CREATED, tenant)
                .with("agentId", entity.getAgentId())
                .with("agentName", entity.getName())
                .with("kind", entity.getKind())
                .with("lifecycleStage", initialStage));
        log.info("registered agent {} (id={}) of tenant {} at stage {}",
                agentId, entity.getId(), tenant, initialStage);
        return decorate(entity);
    }

    @Transactional(rollbackFor = Exception.class)
    public AgentVO update(Long tenantId, Long id, AgentSaveRequest request, String operator) {
        NhiAgentEntity entity = requireOwned(tenantId, id);
        long tenant = entity.getTenantId();
        Map<String, Object> before = governanceSnapshot(entity);

        String requestedAgentId = trimToNull(request.getAgentId());
        // agent_id 是对外契约（审计记录、调用日志、API Key 属主都引用它），改了会让历史轨迹断链
        if (requestedAgentId != null && !requestedAgentId.equals(entity.getAgentId())) {
            throw new BizException(ErrorCode.OPERATION_NOT_ALLOWED,
                    "agent_id 不可修改，请退役后重建: " + entity.getAgentId());
        }
        validateOwner(tenant, request.getOwnerUserId());
        String credentialType = normalizeCredentialType(request.getCredentialType(), entity.getCredentialType());
        validateServiceAccount(tenant, request.getServiceAccountId(), credentialType);

        entity.setName(request.getName().trim());
        entity.setDescription(trimToNull(request.getDescription()));
        if (trimToNull(request.getKind()) != null) {
            entity.setKind(request.getKind().trim().toUpperCase());
        }
        entity.setVendor(trimToNull(request.getVendor()));
        entity.setModel(trimToNull(request.getModel()));
        entity.setVersion(trimToNull(request.getVersion()));
        entity.setOwnerUserId(request.getOwnerUserId());
        entity.setOwnerOrgId(request.getOwnerOrgId());
        entity.setServiceAccountId(request.getServiceAccountId());
        entity.setCredentialType(credentialType);
        if (trimToNull(request.getPublicKeyPem()) != null) {
            entity.setPublicKeyPem(normalizePublicKeyPem(request.getPublicKeyPem()));
        }
        if (request.getMtlsEnabled() != null) {
            entity.setMtlsEnabled(Boolean.TRUE.equals(request.getMtlsEnabled()) ? 1 : 0);
        }
        if (trimToNull(request.getTrustLevel()) != null) {
            entity.setTrustLevel(normalizeTrustLevel(request.getTrustLevel()));
        }
        if (request.getSandboxMode() != null) {
            entity.setSandboxMode(Boolean.TRUE.equals(request.getSandboxMode()) ? 1 : 0);
        }
        if (request.getMaxConcurrency() != null) {
            entity.setMaxConcurrency(request.getMaxConcurrency());
        }
        if (request.getRateLimitPerMinute() != null) {
            entity.setRateLimitPerMinute(request.getRateLimitPerMinute());
        }
        if (request.getDailyTokenBudget() != null) {
            entity.setDailyTokenBudget(request.getDailyTokenBudget());
        }
        if (request.getDataScope() != null) {
            entity.setDataScope(toJsonOrNull(request.getDataScope()));
        }
        if (request.getAllowedToolPatterns() != null) {
            entity.setAllowedToolPatterns(NhiScopeMatcher.join(request.getAllowedToolPatterns()));
        }
        if (request.getDeniedToolPatterns() != null) {
            entity.setDeniedToolPatterns(NhiScopeMatcher.join(request.getDeniedToolPatterns()));
        }
        if (request.getDelegationEnabled() != null) {
            entity.setDelegationEnabled(Boolean.TRUE.equals(request.getDelegationEnabled()) ? 1 : 0);
        }
        if (request.getDelegationMaxLevel() != null) {
            entity.setDelegationMaxLevel(request.getDelegationMaxLevel());
        }
        if (request.getRequireHumanApprovalFor() != null) {
            entity.setRequireHumanApprovalFor(NhiScopeMatcher.join(request.getRequireHumanApprovalFor()));
        }
        if (request.getReviewIntervalDays() != null) {
            entity.setReviewIntervalDays(request.getReviewIntervalDays());
        }
        if (request.getDecommissionAt() != null) {
            entity.setDecommissionAt(request.getDecommissionAt());
        }
        validateCredentialShape(entity);
        agentMapper.updateById(entity);

        if (request.getRoleIds() != null) {
            replaceRoles(tenant, entity.getId(), request.getRoleIds(), null, "Agent 更新时调整角色", operator);
        }

        // 治理属性（信任级别、工具白名单、委派开关、数据范围）变更必须独立留痕：
        // 这类改动直接放大 Agent 的能力边界，事后追责时「改了什么」比「谁改的」更难还原
        Map<String, Object> after = governanceSnapshot(entity);
        if (!before.equals(after)) {
            recordLifecycle(entity, entity.getLifecycleStage(), entity.getLifecycleStage(),
                    NhiConstants.EVENT_SCOPE_CHANGE, "治理属性变更", operator);
        }

        audit(tenant, NhiConstants.AUDIT_AGENT_UPDATED, entity, AuditResult.SUCCESS, operator, detail -> {
            detail.put("before", before);
            detail.put("after", after);
        });
        eventPublisher.publish(IdentityEvent.of(IdentityEvents.AGENT_UPDATED, tenant)
                .with("agentId", entity.getAgentId())
                .with("agentName", entity.getName()));
        return decorate(entity);
    }

    // ============================== 生命周期状态机 ==============================

    /**
     * 执行一次生命周期跃迁。
     *
     * <p>{@code REVIEW} 是特例：不改阶段，只把 {@code last_review_at} 推到当前时间并留下事件。
     * 定期审查的目的是确认该 Agent 仍需存在，而非改变它的状态。</p>
     */
    @Transactional(rollbackFor = Exception.class)
    public AgentVO transition(Long tenantId, Long id, String action, String reason, String operator) {
        String normalized = trimToNull(action) == null ? null : action.trim().toUpperCase();
        if (normalized == null) {
            throw new BizException(ErrorCode.BAD_REQUEST, "生命周期动作不能为空");
        }
        NhiAgentEntity entity = requireOwned(tenantId, id);
        if (ACTION_REVIEW.equals(normalized)) {
            return review(entity, reason, operator);
        }
        Transition transition = TRANSITIONS.get(normalized);
        if (transition == null) {
            throw new BizException(ErrorCode.BAD_REQUEST, "不支持的生命周期动作: " + action
                    + "，允许值 " + new java.util.TreeSet<>(TRANSITIONS.keySet()) + " 或 REVIEW");
        }
        String fromStage = entity.getLifecycleStage();
        if (!transition.allowedFrom().contains(fromStage)) {
            throw new BizException(ErrorCode.OPERATION_NOT_ALLOWED,
                    "Agent 处于 " + fromStage + " 阶段，不能执行 " + normalized
                            + "（允许的源阶段: " + transition.allowedFrom() + "）");
        }
        // 暂停与退役会中断线上流量，必须记录原因，否则事后复盘无从还原
        if ((ACTION_SUSPEND.equals(normalized) || ACTION_DECOMMISSION.equals(normalized))
                && trimToNull(reason) == null) {
            throw new BizException(ErrorCode.BAD_REQUEST, normalized + " 必须填写原因");
        }

        String toStage = transition.toStage();
        entity.setLifecycleStage(toStage);
        entity.setStatus(statusOfStage(toStage));
        if (NhiConstants.STAGE_DECOMMISSIONED.equals(toStage) && entity.getDecommissionAt() == null) {
            entity.setDecommissionAt(LocalDateTime.now());
        }
        agentMapper.updateById(entity);
        // 离开/进入 ACTIVE 都会改变可用性，限流窗口与并发计数一并丢弃，避免恢复后继承暂停前攒下的计数
        rateLimiter.reset(rateLimitKey(entity.getId()));
        concurrencyLimiter.reset(concurrencyKey(entity.getTenantId(), entity.getId()));

        recordLifecycle(entity, fromStage, toStage, transition.eventType(), reason, operator);
        boolean decommissioned = NhiConstants.STAGE_DECOMMISSIONED.equals(toStage);
        audit(entity.getTenantId(),
                decommissioned ? NhiConstants.AUDIT_AGENT_DEREGISTERED : NhiConstants.AUDIT_AGENT_LIFECYCLE,
                entity, AuditResult.SUCCESS, operator, detail -> {
                    detail.put("action", normalized);
                    detail.put("fromStage", fromStage);
                    detail.put("toStage", toStage);
                    detail.put("status", entity.getStatus());
                    detail.put("reason", reason);
                });
        // 暂停与退役对集成方语义不同：前者是暂时停用，后者是永久不再被调用。
        // 合成一个事件会迫使订阅方自行推断含义。
        if (ACTION_SUSPEND.equals(normalized)) {
            eventPublisher.publish(IdentityEvent.of(IdentityEvents.AGENT_SUSPENDED, entity.getTenantId())
                    .with("agentId", entity.getAgentId())
                    .with("fromStage", fromStage)
                    .with("toStage", toStage)
                    .with("reason", reason));
        } else if (ACTION_DECOMMISSION.equals(normalized)) {
            eventPublisher.publish(IdentityEvent.of(IdentityEvents.AGENT_DECOMMISSIONED, entity.getTenantId())
                    .with("agentId", entity.getAgentId())
                    .with("fromStage", fromStage)
                    .with("toStage", toStage)
                    .with("reason", reason));
        }
        log.info("agent {} lifecycle {} -> {} by {} ({})",
                entity.getAgentId(), fromStage, toStage, operator, reason);
        return decorate(entity);
    }

    /** 记录一次定期审查。阶段不变，只推进审查基线并留下审计轨迹。 */
    private AgentVO review(NhiAgentEntity entity, String reason, String operator) {
        LocalDateTime now = LocalDateTime.now();
        entity.setLastReviewAt(now);
        agentMapper.updateById(entity);
        recordLifecycle(entity, entity.getLifecycleStage(), entity.getLifecycleStage(),
                NhiConstants.EVENT_REVIEW, reason, operator);
        audit(entity.getTenantId(), NhiConstants.AUDIT_AGENT_LIFECYCLE, entity, AuditResult.SUCCESS, operator,
                detail -> {
                    detail.put("action", ACTION_REVIEW);
                    detail.put("stage", entity.getLifecycleStage());
                    detail.put("lastReviewAt", now.toString());
                    detail.put("reason", reason);
                });
        log.info("agent {} reviewed by {}", entity.getAgentId(), operator);
        return decorate(entity);
    }

    /**
     * 轮换 Agent 凭证。
     *
     * <p>轮换对 Agent 而言分三类，取决于它的认证方式：</p>
     * <ul>
     *   <li>{@code API_KEY}：把它名下所有生效中的 Key 逐把轮换，宽限期内新旧并存；</li>
     *   <li>{@code JWT_BEARER} / {@code MTLS}：换验签公钥（旧公钥立即失效，因为表里只有一列）；</li>
     *   <li>{@code CLIENT_SECRET}：换所复用服务账号的客户端密钥。</li>
     * </ul>
     *
     * <p>三类都要写一条 {@code ROTATE} 生命周期事件：凭证轮换是入侵后的标准处置动作，
     * 缺少轨迹就无法确定新凭证从何时开始使用。</p>
     */
    @Transactional(rollbackFor = Exception.class)
    public AgentCredentialRotation rotateCredential(Long tenantId, Long id, AgentCredentialRotateRequest request,
                                                    String operator) {
        NhiAgentEntity entity = requireOwned(tenantId, id);
        AgentCredentialRotateRequest req = request == null ? new AgentCredentialRotateRequest() : request;
        long tenant = entity.getTenantId();

        String previousType = entity.getCredentialType();
        String previousFingerprint = SecretMasking.fingerprint(entity.getPublicKeyPem());
        String credentialType = normalizeCredentialType(req.getCredentialType(), previousType);
        entity.setCredentialType(credentialType);
        if (trimToNull(req.getPublicKeyPem()) != null) {
            entity.setPublicKeyPem(normalizePublicKeyPem(req.getPublicKeyPem()));
        }
        validateServiceAccount(tenant, entity.getServiceAccountId(), credentialType);
        validateCredentialShape(entity);
        agentMapper.updateById(entity);

        List<ApiKeyIssuedVO> rotatedKeys = new ArrayList<>();
        ServiceAccountSecretVO rotatedSecret = null;
        if (NhiConstants.CRED_API_KEY.equals(credentialType)) {
            rotatedKeys.addAll(rotateOwnedApiKeys(tenant, entity.getId(), req.getGraceDays(),
                    req.getReason(), operator));
        }
        if (Boolean.TRUE.equals(req.getRotateServiceAccountSecret()) && entity.getServiceAccountId() != null) {
            rotatedSecret = serviceAccountService.rotateSecret(tenant, entity.getServiceAccountId(),
                    req.getReason() == null ? "Agent 凭证轮换" : req.getReason(), operator);
        }

        recordLifecycle(entity, entity.getLifecycleStage(), entity.getLifecycleStage(),
                NhiConstants.EVENT_ROTATE, req.getReason(), operator);
        // rotatedSecret 先声明后按条件赋值，不是 effectively final，lambda 里只能用其一次性快照
        final boolean serviceAccountSecretRotated = rotatedSecret != null;
        audit(tenant, NhiConstants.AUDIT_AGENT_CREDENTIAL_ROTATED, entity, AuditResult.SUCCESS, operator,
                detail -> {
                    detail.put("previousCredentialType", previousType);
                    detail.put("credentialType", credentialType);
                    detail.put("previousPublicKeyFingerprint", previousFingerprint);
                    detail.put("newPublicKeyFingerprint", SecretMasking.fingerprint(entity.getPublicKeyPem()));
                    detail.put("rotatedApiKeyCount", rotatedKeys.size());
                    detail.put("rotatedServiceAccountSecret", serviceAccountSecretRotated);
                    detail.put("reason", req.getReason());
                });
        log.info("rotated credential of agent {} ({} -> {}, {} api key(s)) by {}",
                entity.getAgentId(), previousType, credentialType, rotatedKeys.size(), operator);
        return new AgentCredentialRotation(decorate(entity), rotatedKeys, rotatedSecret);
    }

    /** 轮换 Agent 名下所有生效中的 API Key，明文只在本次响应里出现一次。 */
    private List<ApiKeyIssuedVO> rotateOwnedApiKeys(long tenantId, Long agentId, Integer graceDays,
                                                    String reason, String operator) {
        List<NhiApiKeyEntity> keys = apiKeyMapper.selectList(new LambdaQueryWrapper<NhiApiKeyEntity>()
                .eq(NhiApiKeyEntity::getTenantId, tenantId)
                .eq(NhiApiKeyEntity::getOwnerType, NhiConstants.OWNER_TYPE_AGENT)
                .eq(NhiApiKeyEntity::getOwnerId, agentId)
                .eq(NhiApiKeyEntity::getStatus, NhiConstants.STATUS_ACTIVE)
                .orderByAsc(NhiApiKeyEntity::getId));
        List<ApiKeyIssuedVO> rotated = new ArrayList<>(keys.size());
        for (NhiApiKeyEntity key : keys) {
            rotated.add(apiKeyService.rotate(tenantId, key.getId(), graceDays,
                    reason == null ? "Agent 凭证轮换" : reason, operator));
        }
        return rotated;
    }

    /**
     * 注销 Agent（逻辑删除）。
     *
     * @param force 为 false 时，仍持有生效中 API Key 或仍是某条委派受托方的 Agent 拒绝删除：
     *              静默级联会在调用方只当清理一条记录时中断在途委派
     */
    @Transactional(rollbackFor = Exception.class)
    public void delete(Long tenantId, Long id, boolean force, String operator) {
        NhiAgentEntity entity = requireOwned(tenantId, id);
        long tenant = entity.getTenantId();
        if (!force) {
            long liveKeys = countActiveKeys(tenant, id);
            if (liveKeys > 0) {
                throw new BizException(ErrorCode.CONFLICT,
                        "该 Agent 仍有 " + liveKeys + " 把生效中的 API Key，请先吊销或使用 force=true");
            }
            long liveDelegations = countActiveDelegations(tenant, id);
            if (liveDelegations > 0) {
                throw new BizException(ErrorCode.CONFLICT,
                        "该 Agent 仍有 " + liveDelegations + " 条在途委派，请先撤销或使用 force=true");
            }
        } else {
            revokeOwnedApiKeys(tenant, id);
            revokeDelegationsOf(tenant, id);
        }
        entity.setLifecycleStage(NhiConstants.STAGE_DECOMMISSIONED);
        entity.setStatus(NhiConstants.STATUS_REVOKED);
        agentMapper.updateById(entity);
        agentMapper.deleteById(id);
        rateLimiter.reset(rateLimitKey(id));
        concurrencyLimiter.reset(concurrencyKey(entity.getTenantId(), id));
        // 角色绑定一并回收：注销后仍挂着角色会占用角色成员数上限，
        // 也让审计无法说清该角色当前归谁
        subjectRoleService.revokeAll(tenant, SubjectTypes.AGENT, id,
                "Agent 已注销: " + entity.getAgentId(), operator);

        recordLifecycle(entity, entity.getLifecycleStage(), NhiConstants.STAGE_DECOMMISSIONED,
                NhiConstants.EVENT_DEREGISTER, force ? "强制注销，级联吊销凭证与委派" : "注销", operator);
        audit(tenant, NhiConstants.AUDIT_AGENT_DEREGISTERED, entity, AuditResult.SUCCESS, operator, detail -> {
            detail.put("force", force);
            detail.put("agentId", entity.getAgentId());
        });
        // 注销与退役对订阅方语义相同：该 Agent 不会再被调用。词汇表里没有单独的「已注销」事件，
        // 故落到 decommissioned，避免订阅方收到事件后还要调列表接口确认它是否存在。
        eventPublisher.publish(IdentityEvent.of(IdentityEvents.AGENT_DECOMMISSIONED, tenant)
                .with("agentId", entity.getAgentId())
                .with("force", force));
        log.info("deleted agent {} (id={}) by {}, force={}", entity.getAgentId(), id, operator, force);
    }

    // ============================== 角色绑定 ==============================

    /** 全量替换 Agent 的角色绑定，返回替换后的生效角色列表。 */
    @Transactional(rollbackFor = Exception.class)
    public List<SubjectRoleVO> bindRoles(Long tenantId, Long id, SubjectRoleBindRequest request, String operator) {
        NhiAgentEntity entity = requireOwned(tenantId, id);
        if (request == null || request.getRoleIds() == null) {
            throw new BizException(ErrorCode.BAD_REQUEST, "角色 ID 列表不能为 null（传空列表表示解绑全部）");
        }
        String reason = request.getReason() == null ? "Agent 角色绑定调整" : request.getReason();
        replaceRoles(entity.getTenantId(), entity.getId(), request.getRoleIds(), request.getExpireAt(),
                reason, operator);
        audit(entity.getTenantId(), NhiConstants.AUDIT_AGENT_UPDATED, entity, AuditResult.SUCCESS, operator,
                detail -> {
                    detail.put("action", "bind_roles");
                    detail.put("roleIds", request.getRoleIds());
                    detail.put("expireAt", request.getExpireAt() == null ? "NEVER"
                            : request.getExpireAt().toString());
                    detail.put("reason", reason);
                });
        return subjectRoleService.listEffective(entity.getTenantId(), SubjectTypes.AGENT, entity.getId());
    }

    @Transactional(rollbackFor = Exception.class)
    public int unbindRole(Long tenantId, Long id, Long roleId, String reason, String operator) {
        NhiAgentEntity entity = requireOwned(tenantId, id);
        if (roleId == null) {
            throw new BizException(ErrorCode.BAD_REQUEST, "角色 ID 不能为空");
        }
        int rows = subjectRoleService.revoke(entity.getTenantId(), SubjectTypes.AGENT, entity.getId(), roleId, null,
                reason == null ? "Agent 角色回收" : reason, operator);
        if (rows == 0) {
            throw new BizException(ErrorCode.NOT_FOUND, "该 Agent 未绑定此角色: " + roleId);
        }
        return rows;
    }

    // ============================== 工具调用闸门 ==============================

    /**
     * 判断 Agent 能否调用某个工具。
     *
     * <p>黑名单一票否决先于白名单：白名单写 {@code *} 而未拉黑高危工具是常见配置，
     * 顺序颠倒会让黑名单失效。</p>
     */
    public boolean toolAllowed(NhiAgentEntity agent, String toolName) {
        if (agent == null) {
            return false;
        }
        return NhiScopeMatcher.toolAllowed(toolName, agent.getAllowedToolPatterns(), agent.getDeniedToolPatterns());
    }

    /** 该工具是否需要人工确认。命中的 Agent 在 {@code sandbox_mode} 下也不得自动执行。 */
    public boolean requiresHumanApproval(NhiAgentEntity agent, String toolName) {
        if (agent == null || toolName == null) {
            return false;
        }
        return NhiScopeMatcher.matchesAnyCsv(agent.getRequireHumanApprovalFor(), toolName.trim());
    }

    // ============================== 机器认证支撑 ==============================

    /**
     * 用 agent_id + 客户端密钥认证 Agent。
     *
     * <p>密钥本体存在所复用的服务账号上（Agent 自己不存密钥）：同一工作负载往往既是服务账号
     * 又是 Agent，两处各存一份密钥会漂移。代价是多一次服务账号查询；
     * {@code uk_sa_client} 只在租户内唯一，而机器认证发生在租户上下文建立之前，
     * 因此必须按 agent_id 跨租户取出所有候选逐个比对，不能取第一条。</p>
     */
    public Optional<NhiAgentEntity> authenticateByClientSecret(String agentId, String clientSecret, String ip) {
        String ref = trimToNull(agentId);
        if (ref == null || clientSecret == null || clientSecret.isEmpty()) {
            return Optional.empty();
        }
        NhiAgentEntity matched = null;
        NhiAgentEntity firstCandidate = null;
        for (NhiAgentEntity candidate : agentMapper.selectByAgentIdAnyTenant(ref)) {
            if (firstCandidate == null) {
                firstCandidate = candidate;
            }
            if (!NhiConstants.CRED_CLIENT_SECRET.equals(candidate.getCredentialType())) {
                continue;
            }
            String stored = serviceAccountSecretOf(candidate);
            if (stored != null && CodecUtils.constantTimeEquals(stored, clientSecret)) {
                matched = candidate;
                break;
            }
        }
        if (matched == null) {
            auditAuthFailure(firstCandidate, ref, ip, NhiConstants.CREDENTIAL_KIND_CLIENT_SECRET,
                    "agent_id 或客户端密钥不正确");
            return Optional.empty();
        }
        return requireUsable(matched, ip);
    }

    /**
     * 校验 RFC 7523 jwt-bearer 断言（Agent 自证身份）。
     *
     * <p>断言主体先从 {@code sub} 找，找不到再用 {@code iss}：不同 SDK 对主体的填法不一致，
     * 两种都接受以兼容实际实现。</p>
     *
     * <p>验签材料按 {@code alg} 严格分派：HMAC 断言只接受服务账号的对称密钥，
     * 非对称断言只接受登记的公钥。允许拿公钥当 HMAC 密钥即开放 RS256→HS256 降级伪造
     * （公钥是公开信息）。</p>
     */
    public Optional<NhiAgentEntity> authenticateByJwtAssertion(String assertion, String ip) {
        Optional<NhiJwtVerifier.ParsedJwt> parsed = jwtVerifier.parse(assertion);
        if (parsed.isEmpty()) {
            return Optional.empty();
        }
        NhiJwtVerifier.ParsedJwt jwt = parsed.get();
        Set<String> refs = new LinkedHashSet<>();
        addRef(refs, jwt.stringClaim("sub"));
        addRef(refs, jwt.stringClaim("iss"));
        if (refs.isEmpty()) {
            return Optional.empty();
        }
        NhiAgentEntity lastCandidate = null;
        for (String ref : refs) {
            for (NhiAgentEntity candidate : agentMapper.selectByAgentIdAnyTenant(ref)) {
                lastCandidate = candidate;
                if (!assertionCapable(candidate)) {
                    continue;
                }
                NhiJwtVerifier.VerificationKey key = verificationKeyOf(candidate, jwt.algorithm());
                if (key == null || !jwtVerifier.verifySignature(jwt, key)) {
                    continue;
                }
                if (!jwtVerifier.isTimeValid(jwt, CLOCK_SKEW_SECONDS)) {
                    // 时间声明与主体无关：不合法时换 Agent 也不会变合法，直接终结
                    auditAuthFailure(candidate, candidate.getAgentId(), ip,
                            NhiConstants.CREDENTIAL_KIND_JWT_BEARER, "JWT 断言缺少 exp 或时间声明无效");
                    return Optional.empty();
                }
                return requireUsable(candidate, ip);
            }
        }
        auditAuthFailure(lastCandidate, refs.iterator().next(), ip, NhiConstants.CREDENTIAL_KIND_JWT_BEARER,
                "JWT 断言验签失败或 Agent 不支持断言认证");
        return Optional.empty();
    }

    /** 按 agent_id 取一个可用的 Agent（mTLS 等先定位再判定的分支使用）。 */
    public Optional<NhiAgentEntity> findUsableByAgentId(String agentId, String ip) {
        String ref = trimToNull(agentId);
        if (ref == null) {
            return Optional.empty();
        }
        for (NhiAgentEntity candidate : agentMapper.selectByAgentIdAnyTenant(ref)) {
            Optional<NhiAgentEntity> usable = requireUsable(candidate, ip);
            if (usable.isPresent()) {
                return usable;
            }
        }
        return Optional.empty();
    }

    /**
     * 用 mTLS 客户端证书的 CA 指纹认证 Agent。
     *
     * <p>证书指纹本身不构成凭证：它在握手中明文可见，任何人都能读到。
     * 因此本方法<b>只允许</b>由已完成 TLS 双向认证握手的组件调用（容器/网关层已验证私钥持有），
     * 不得暴露成接受指纹参数的 HTTP 接口。</p>
     */
    public Optional<NhiAgentEntity> authenticateByMtls(String caFingerprint, String ip) {
        String fingerprint = trimToNull(caFingerprint);
        if (fingerprint == null) {
            return Optional.empty();
        }
        List<NhiServiceAccountEntity> accounts = serviceAccountMapper.selectByMtlsFingerprint(fingerprint);
        for (NhiServiceAccountEntity account : accounts) {
            List<NhiAgentEntity> agents = agentMapper.selectList(new LambdaQueryWrapper<NhiAgentEntity>()
                    .eq(NhiAgentEntity::getTenantId, account.getTenantId())
                    .eq(NhiAgentEntity::getServiceAccountId, account.getId())
                    .eq(NhiAgentEntity::getMtlsEnabled, 1));
            for (NhiAgentEntity agent : agents) {
                Optional<NhiAgentEntity> usable = requireUsable(agent, ip);
                if (usable.isPresent()) {
                    return usable;
                }
            }
        }
        return Optional.empty();
    }

    /**
     * 刷新最近活跃时间，按分钟节流。
     *
     * <p>节流依据是行内的 {@code last_active_at} 本身而不是内存映射：无状态、多实例安全，
     * 并发下最坏情况只是同一分钟内多写几次同一列。</p>
     */
    public void touchLastActive(NhiAgentEntity agent) {
        if (agent == null || agent.getId() == null) {
            return;
        }
        LocalDateTime now = LocalDateTime.now();
        LocalDateTime last = agent.getLastActiveAt();
        if (last != null && last.isAfter(now.minusSeconds(ACTIVE_TOUCH_THROTTLE_SECONDS))) {
            return;
        }
        try {
            agentMapper.touchLastActive(agent.getId(), now);
            agent.setLastActiveAt(now);
        } catch (RuntimeException e) {
            log.error("刷新 Agent {} 活跃时间失败: {}", agent.getAgentId(), e.getMessage());
        }
    }

    /**
     * 归还一次在途调用占位，调用成功与失败都要走这里。
     *
     * <p>租户与主键必须与占位时同源（都取自 Agent 行），否则计数会串到别的租户/别的 Agent 上。</p>
     */
    public void releaseConcurrency(Long tenantId, Long agentId) {
        if (agentId == null) {
            return;
        }
        concurrencyLimiter.release(concurrencyKey(tenantId, agentId));
    }

    // ============================== 巡检 ==============================

    /**
     * 计划退役巡检：把已过 {@code decommission_at} 但仍处于在用阶段的 Agent 收敛为已退役。
     *
     * <p>计划退役时间写在注册单上但无人执行退役是常见的治理漏项；
     * 不自动收敛，这些 Agent 会一直持有效凭证运行。</p>
     */
    @Transactional(rollbackFor = Exception.class)
    public int expireDecommissioned() {
        LocalDateTime now = LocalDateTime.now();
        List<NhiAgentEntity> due = agentMapper.selectList(new LambdaQueryWrapper<NhiAgentEntity>()
                .isNotNull(NhiAgentEntity::getDecommissionAt)
                .le(NhiAgentEntity::getDecommissionAt, now)
                .ne(NhiAgentEntity::getLifecycleStage, NhiConstants.STAGE_DECOMMISSIONED)
                .orderByAsc(NhiAgentEntity::getId)
                .last("LIMIT " + SWEEP_BATCH));
        for (NhiAgentEntity entity : due) {
            String fromStage = entity.getLifecycleStage();
            entity.setLifecycleStage(NhiConstants.STAGE_DECOMMISSIONED);
            entity.setStatus(NhiConstants.STATUS_REVOKED);
            agentMapper.updateById(entity);
            rateLimiter.reset(rateLimitKey(entity.getId()));
            concurrencyLimiter.reset(concurrencyKey(entity.getTenantId(), entity.getId()));
            revokeOwnedApiKeys(entity.getTenantId(), entity.getId());
            revokeDelegationsOf(entity.getTenantId(), entity.getId());
            recordLifecycle(entity, fromStage, NhiConstants.STAGE_DECOMMISSIONED,
                    NhiConstants.EVENT_DEREGISTER, "计划退役时间已到，系统自动注销", "system");
            audit(entity.getTenantId(), NhiConstants.AUDIT_AGENT_DEREGISTERED, entity, AuditResult.SUCCESS,
                    "system", detail -> {
                        detail.put("fromStage", fromStage);
                        detail.put("decommissionAt", entity.getDecommissionAt().toString());
                        detail.put("reason", "到期自动退役");
                    });
        }
        if (!due.isEmpty()) {
            log.info("decommissioned {} agent(s) past their scheduled decommission time", due.size());
        }
        return due.size();
    }

    /** 逾期未审查的在用 Agent，供巡检任务告警。不自动暂停：审查逾期是流程问题，不是安全问题。 */
    public List<AgentVO> reviewOverdue(int limit) {
        int size = limit <= 0 ? SWEEP_BATCH : Math.min(limit, SWEEP_BATCH);
        List<NhiAgentEntity> overdue = agentMapper.selectReviewOverdue(LocalDateTime.now(), size);
        List<AgentVO> result = new ArrayList<>(overdue.size());
        for (NhiAgentEntity entity : overdue) {
            AgentVO vo = AgentVO.from(entity);
            vo.setOwnerUserName(principalAssembler.resolveUserName(entity.getTenantId(), entity.getOwnerUserId()));
            result.add(vo);
        }
        return result;
    }

    // ============================== 内部方法 ==============================

    /**
     * 可用性判定。认证与工具调用共用这一处，避免控制台显示已暂停而网关仍放行。
     *
     * <p>到达退役时间但状态机尚未跑到的 Agent 在此就地收敛，不等定时任务：
     * 任务间隔就是它仍可被调用的窗口。</p>
     *
     * <p>并发位在此占下，由 {@link #releaseConcurrency} 在调用结束时归还（过滤器在 finally 里回调）：
     * 占位与归还必须在同一条调用链上，否则计数只增不减，Agent 会被自己的闸门永久锁死。</p>
     */
    private Optional<NhiAgentEntity> requireUsable(NhiAgentEntity agent, String ip) {
        LocalDateTime now = LocalDateTime.now();
        if (!NhiConstants.STATUS_ACTIVE.equals(agent.getStatus())) {
            auditAuthFailure(agent, agent.getAgentId(), ip, agent.getCredentialType(),
                    "Agent 状态为 " + agent.getStatus());
            return Optional.empty();
        }
        if (!NhiConstants.STAGE_ACTIVE.equals(agent.getLifecycleStage())) {
            auditAuthFailure(agent, agent.getAgentId(), ip, agent.getCredentialType(),
                    "Agent 处于 " + agent.getLifecycleStage() + " 阶段，尚未放行或已暂停");
            return Optional.empty();
        }
        if (agent.getDecommissionAt() != null && !agent.getDecommissionAt().isAfter(now)) {
            markDecommissioned(agent, now);
            auditAuthFailure(agent, agent.getAgentId(), ip, agent.getCredentialType(),
                    "Agent 已于 " + agent.getDecommissionAt() + " 到达计划退役时间");
            return Optional.empty();
        }
        int limit = agent.getRateLimitPerMinute() == null ? 0 : agent.getRateLimitPerMinute();
        if (limit > 0 && !rateLimiter.tryAcquire(rateLimitKey(agent.getId()), limit)) {
            auditAuthFailure(agent, agent.getAgentId(), ip, agent.getCredentialType(),
                    "Agent 超出每分钟调用上限 " + limit);
            return Optional.empty();
        }
        int concurrency = agent.getMaxConcurrency() == null ? 0 : agent.getMaxConcurrency();
        if (concurrency > 0
                && !concurrencyLimiter.tryAcquire(concurrencyKey(agent.getTenantId(), agent.getId()), concurrency)) {
            auditAuthFailure(agent, agent.getAgentId(), ip, agent.getCredentialType(),
                    "Agent 超出最大并发 " + concurrency);
            return Optional.empty();
        }
        touchLastActive(agent);
        return Optional.of(agent);
    }

    private void markDecommissioned(NhiAgentEntity agent, LocalDateTime now) {
        agentMapper.update(null, new LambdaUpdateWrapper<NhiAgentEntity>()
                .eq(NhiAgentEntity::getId, agent.getId())
                .ne(NhiAgentEntity::getLifecycleStage, NhiConstants.STAGE_DECOMMISSIONED)
                .set(NhiAgentEntity::getLifecycleStage, NhiConstants.STAGE_DECOMMISSIONED)
                .set(NhiAgentEntity::getStatus, NhiConstants.STATUS_REVOKED)
                .set(NhiAgentEntity::getDecommissionAt, now));
        agent.setLifecycleStage(NhiConstants.STAGE_DECOMMISSIONED);
        agent.setStatus(NhiConstants.STATUS_REVOKED);
        agent.setDecommissionAt(now);
        rateLimiter.reset(rateLimitKey(agent.getId()));
        concurrencyLimiter.reset(concurrencyKey(agent.getTenantId(), agent.getId()));
    }

    /** Agent 是否被允许用 JWT 断言认证。API_KEY / MTLS 类型的 Agent 不接受断言。 */
    private static boolean assertionCapable(NhiAgentEntity agent) {
        return NhiConstants.CRED_JWT_BEARER.equals(agent.getCredentialType())
                || NhiConstants.CRED_CLIENT_SECRET.equals(agent.getCredentialType());
    }

    private NhiJwtVerifier.VerificationKey verificationKeyOf(NhiAgentEntity agent, String algorithm) {
        if (algorithm == null) {
            return null;
        }
        if (algorithm.startsWith("HS")) {
            return symmetricKeyOf(agent);
        }
        String pem = trimToNull(agent.getPublicKeyPem());
        if (pem == null) {
            pem = serviceAccountPublicKeyOf(agent);
        }
        if (pem == null) {
            return null;
        }
        try {
            if (algorithm.startsWith("RS") || algorithm.startsWith("PS")) {
                return NhiJwtVerifier.VerificationKey.publicKey(
                        PemUtils.parsePublic(pem, SigningAlgorithm.KEY_TYPE_RSA),
                        NhiJwtVerifier.VerificationKey.TYPE_RSA);
            }
            if (algorithm.startsWith("ES")) {
                return NhiJwtVerifier.VerificationKey.publicKey(
                        PemUtils.parsePublic(pem, SigningAlgorithm.KEY_TYPE_EC),
                        NhiJwtVerifier.VerificationKey.TYPE_EC);
            }
            if ("SM2".equals(algorithm) || "SM3WITHSM2".equals(algorithm)) {
                return NhiJwtVerifier.VerificationKey.publicKey(
                        PemUtils.parsePublic(pem, SigningAlgorithm.KEY_TYPE_SM2),
                        NhiJwtVerifier.VerificationKey.TYPE_SM2);
            }
        } catch (BizException e) {
            // 库里的公钥可能被人工写坏；认证热路径不能因此抛出 500
            log.warn("Agent {} 的验签公钥不可用: {}", agent.getAgentId(), e.getMessage());
            return null;
        }
        log.debug("Agent {} 收到不支持的断言算法 {}", agent.getAgentId(), algorithm);
        return null;
    }

    /**
     * HMAC 断言（client_secret_jwt）的共享密钥。
     *
     * <p>只接受对称关系：Agent 的凭证类型是 CLIENT_SECRET，或所复用服务账号的
     * {@code key_pair_type} 是 SYMMETRIC。登记了非对称公钥的 Agent 一律不走 HMAC：
     * 公钥是公开信息，允许它当 HMAC 密钥则任何人都能伪造该 Agent 的断言。</p>
     */
    private NhiJwtVerifier.VerificationKey symmetricKeyOf(NhiAgentEntity agent) {
        if (agent.getServiceAccountId() == null) {
            return null;
        }
        NhiServiceAccountEntity account = serviceAccountMapper.selectById(agent.getServiceAccountId());
        if (account == null || !Objects.equals(account.getTenantId(), agent.getTenantId())) {
            return null;
        }
        boolean symmetric = NhiConstants.CRED_CLIENT_SECRET.equals(agent.getCredentialType())
                || NhiConstants.KEY_PAIR_SYMMETRIC.equals(account.getKeyPairType());
        if (!symmetric) {
            log.debug("Agent {} 登记了非对称密钥，拒绝 HMAC 断言以防算法降级", agent.getAgentId());
            return null;
        }
        String secret = serviceAccountService.decryptSecret(account);
        return secret == null ? null
                : NhiJwtVerifier.VerificationKey.hmac(secret.getBytes(StandardCharsets.UTF_8));
    }

    private String serviceAccountSecretOf(NhiAgentEntity agent) {
        NhiServiceAccountEntity account = reusedServiceAccount(agent);
        return account == null ? null : serviceAccountService.decryptSecret(account);
    }

    private String serviceAccountPublicKeyOf(NhiAgentEntity agent) {
        NhiServiceAccountEntity account = reusedServiceAccount(agent);
        return account == null ? null : serviceAccountService.publicKeyPemOf(account);
    }

    /** Agent 复用的服务账号；跨租户引用（脏数据）一律视为不存在。 */
    private NhiServiceAccountEntity reusedServiceAccount(NhiAgentEntity agent) {
        if (agent.getServiceAccountId() == null) {
            return null;
        }
        NhiServiceAccountEntity account = serviceAccountMapper.selectById(agent.getServiceAccountId());
        if (account == null || !Objects.equals(account.getTenantId(), agent.getTenantId())) {
            return null;
        }
        return account;
    }

    private NhiAgentEntity requireOwned(Long tenantId, Long id) {
        if (id == null) {
            throw new BizException(ErrorCode.BAD_REQUEST, "Agent ID 不能为空");
        }
        NhiAgentEntity entity = agentMapper.selectById(id);
        if (entity == null) {
            throw new BizException(ErrorCode.AGENT_NOT_FOUND, "Agent 不存在: " + id);
        }
        NhiTenants.requireAccess(entity.getTenantId(), tenantId);
        return entity;
    }

    private boolean existsByAgentId(long tenantId, String agentId) {
        return agentMapper.selectCount(new LambdaQueryWrapper<NhiAgentEntity>()
                .eq(NhiAgentEntity::getTenantId, tenantId)
                .eq(NhiAgentEntity::getAgentId, agentId)) > 0;
    }

    private long countActiveKeys(long tenantId, Long agentId) {
        return apiKeyMapper.selectCount(new LambdaQueryWrapper<NhiApiKeyEntity>()
                .eq(NhiApiKeyEntity::getTenantId, tenantId)
                .eq(NhiApiKeyEntity::getOwnerType, NhiConstants.OWNER_TYPE_AGENT)
                .eq(NhiApiKeyEntity::getOwnerId, agentId)
                .eq(NhiApiKeyEntity::getStatus, NhiConstants.STATUS_ACTIVE));
    }

    private long countActiveDelegations(long tenantId, Long agentId) {
        return delegationMapper.selectCount(new LambdaQueryWrapper<NhiDelegationEntity>()
                .eq(NhiDelegationEntity::getTenantId, tenantId)
                .eq(NhiDelegationEntity::getDelegateType, NhiConstants.DELEGATOR_AGENT)
                .eq(NhiDelegationEntity::getDelegateId, agentId)
                .eq(NhiDelegationEntity::getStatus, NhiConstants.STATUS_ACTIVE));
    }

    private void revokeOwnedApiKeys(long tenantId, Long agentId) {
        apiKeyMapper.update(null, new LambdaUpdateWrapper<NhiApiKeyEntity>()
                .eq(NhiApiKeyEntity::getTenantId, tenantId)
                .eq(NhiApiKeyEntity::getOwnerType, NhiConstants.OWNER_TYPE_AGENT)
                .eq(NhiApiKeyEntity::getOwnerId, agentId)
                .eq(NhiApiKeyEntity::getStatus, NhiConstants.STATUS_ACTIVE)
                .set(NhiApiKeyEntity::getStatus, NhiConstants.STATUS_REVOKED)
                .set(NhiApiKeyEntity::getRevokedAt, LocalDateTime.now())
                .set(NhiApiKeyEntity::getRevokeReason, "属主 Agent 已注销")
                // 宽限期里的旧机密必须一并吊销，否则注销只挡住了新密钥
                .set(NhiApiKeyEntity::getPreviousSecretHash, null)
                .set(NhiApiKeyEntity::getRotationGraceUntil, null));
    }

    /** 注销时双向清理委派：Agent 既可能是受托方，也可能是再委派的授权方。 */
    private void revokeDelegationsOf(long tenantId, Long agentId) {
        LocalDateTime now = LocalDateTime.now();
        delegationMapper.update(null, new LambdaUpdateWrapper<NhiDelegationEntity>()
                .eq(NhiDelegationEntity::getTenantId, tenantId)
                .eq(NhiDelegationEntity::getDelegateType, NhiConstants.DELEGATOR_AGENT)
                .eq(NhiDelegationEntity::getDelegateId, agentId)
                .in(NhiDelegationEntity::getStatus,
                        List.of(NhiConstants.STATUS_ACTIVE, NhiConstants.STATUS_SUSPENDED))
                .set(NhiDelegationEntity::getStatus, NhiConstants.STATUS_REVOKED)
                .set(NhiDelegationEntity::getRevokedAt, now)
                .set(NhiDelegationEntity::getRevokedBy, "system")
                .set(NhiDelegationEntity::getRevokeReason, "受托 Agent 已注销"));
        delegationMapper.revokeAllOfDelegator(tenantId, NhiConstants.DELEGATOR_AGENT, agentId, now,
                "system", "授权 Agent 已注销");
    }

    private void validateOwner(long tenantId, Long ownerUserId) {
        if (ownerUserId != null && !principalAssembler.userExists(tenantId, ownerUserId)) {
            throw new BizException(ErrorCode.USER_NOT_FOUND, "责任人不存在: " + ownerUserId);
        }
    }

    private void validateServiceAccount(long tenantId, Long serviceAccountId, String credentialType) {
        if (serviceAccountId == null) {
            if (NhiConstants.CRED_CLIENT_SECRET.equals(credentialType)) {
                throw new BizException(ErrorCode.BAD_REQUEST,
                        "credential_type=CLIENT_SECRET 的 Agent 必须绑定一个服务账号来承载密钥");
            }
            return;
        }
        boolean exists = serviceAccountMapper.selectCount(new LambdaQueryWrapper<NhiServiceAccountEntity>()
                .eq(NhiServiceAccountEntity::getId, serviceAccountId)
                .eq(NhiServiceAccountEntity::getTenantId, tenantId)) > 0;
        if (!exists) {
            throw new BizException(ErrorCode.NOT_FOUND, "复用的服务账号不存在: " + serviceAccountId);
        }
    }

    /**
     * 凭证形态自洽性校验：登记了凭证类型却无对应材料时 Agent 永远认证不上，
     * 只会留下一条无法使用却仍占审查工单的记录。
     */
    private void validateCredentialShape(NhiAgentEntity entity) {
        boolean hasPublicKey = trimToNull(entity.getPublicKeyPem()) != null;
        boolean reusesAccount = entity.getServiceAccountId() != null;
        switch (entity.getCredentialType() == null ? "" : entity.getCredentialType()) {
            case NhiConstants.CRED_JWT_BEARER -> {
                if (!hasPublicKey && !reusesAccount) {
                    throw new BizException(ErrorCode.BAD_REQUEST,
                            "credential_type=JWT_BEARER 需要登记验签公钥，或绑定一个可提供密钥材料的服务账号");
                }
            }
            case NhiConstants.CRED_MTLS -> {
                if (entity.getMtlsEnabled() == null || entity.getMtlsEnabled() != 1) {
                    throw new BizException(ErrorCode.BAD_REQUEST,
                            "credential_type=MTLS 时必须同时把 mtls_enabled 置为 true");
                }
                if (!reusesAccount) {
                    throw new BizException(ErrorCode.BAD_REQUEST,
                            "credential_type=MTLS 需要绑定一个登记了 CA 指纹的服务账号");
                }
            }
            case NhiConstants.CRED_CLIENT_SECRET -> {
                if (!reusesAccount) {
                    throw new BizException(ErrorCode.BAD_REQUEST,
                            "credential_type=CLIENT_SECRET 的 Agent 必须绑定一个服务账号来承载密钥");
                }
            }
            default -> {
                // API_KEY：凭证由 nxi_api_key 承载，Agent 自身无需材料
            }
        }
    }

    private String normalizeCredentialType(String raw, String fallback) {
        String value = trimToNull(raw);
        if (value == null) {
            String current = trimToNull(fallback);
            return current == null ? NhiConstants.CRED_CLIENT_SECRET : current.toUpperCase();
        }
        String upper = value.toUpperCase();
        if (!CREDENTIAL_TYPES.contains(upper)) {
            throw new BizException(ErrorCode.BAD_REQUEST,
                    "credential_type 只能是 CLIENT_SECRET/JWT_BEARER/MTLS/API_KEY");
        }
        return upper;
    }

    private String normalizeTrustLevel(String raw) {
        String value = trimToNull(raw);
        if (value == null) {
            return defaultTrustLevel;
        }
        String upper = value.toUpperCase(Locale.ROOT);
        if (!TRUST_LEVELS.contains(upper)) {
            throw new BizException(ErrorCode.BAD_REQUEST, "trust_level 只能是 SANDBOX/STANDARD/TRUSTED");
        }
        return upper;
    }

    /**
     * 启动期校验默认信任等级。
     *
     * <p>配错必须在此启动失败：等到建 Agent 时才报错，运维看到的是「建不出来」而非「配置写错」，
     * 根因不易定位。</p>
     */
    @PostConstruct
    void validateDefaultTrustLevel() {
        String value = trimToNull(defaultTrustLevel);
        if (value == null || !TRUST_LEVELS.contains(value.toUpperCase(Locale.ROOT))) {
            throw new IllegalStateException(
                    "nexusiam.agent.default-trust-level 只能是 SANDBOX/STANDARD/TRUSTED，当前值: " + defaultTrustLevel);
        }
        defaultTrustLevel = value.toUpperCase(Locale.ROOT);
    }

    private String normalizeInitialStage(String raw) {
        String value = trimToNull(raw);
        if (value == null) {
            return NhiConstants.STAGE_DRAFT;
        }
        String upper = value.toUpperCase();
        if (!INITIAL_STAGES.contains(upper)) {
            throw new BizException(ErrorCode.BAD_REQUEST,
                    "注册时的 lifecycle_stage 只能是 DRAFT 或 REVIEW，ACTIVE 必须经生命周期接口审批进入");
        }
        return upper;
    }

    /**
     * 校验并原样保留公钥文本。
     *
     * <p>只校验 DER 结构（必以 {@code SEQUENCE} 开头、长度合理），不预设算法：
     * 同一个 Agent 可能用 RSA、EC 或 SM2 公钥，用单一 KeyFactory 试解析会把合法的 EC/SM2 公钥判成非法。</p>
     */
    private static String normalizePublicKeyPem(String raw) {
        String value = trimToNull(raw);
        if (value == null) {
            return null;
        }
        byte[] der;
        try {
            der = CodecUtils.base64Decode(PemUtils.stripPem(value));
        } catch (BizException | IllegalArgumentException e) {
            throw new BizException(ErrorCode.BAD_REQUEST,
                    "验签公钥格式非法，需为 X.509 SubjectPublicKeyInfo 的 PEM 或裸 Base64");
        }
        if (der.length < 32 || der[0] != 0x30) {
            throw new BizException(ErrorCode.BAD_REQUEST,
                    "验签公钥不是合法的 X.509 SubjectPublicKeyInfo（请勿误填私钥、指纹或占位符）");
        }
        return value;
    }

    /** 阶段 → 账号状态折算。REVIEW 期间同样不可用：未批准的 Agent 不应被任何网关放行。 */
    private static String statusOfStage(String stage) {
        if (NhiConstants.STAGE_ACTIVE.equals(stage)) {
            return NhiConstants.STATUS_ACTIVE;
        }
        if (NhiConstants.STAGE_DECOMMISSIONED.equals(stage)) {
            return NhiConstants.STATUS_REVOKED;
        }
        return NhiConstants.STATUS_DISABLED;
    }

    private void recordLifecycle(NhiAgentEntity agent, String fromStage, String toStage,
                                 String eventType, String reason, String operator) {
        lifecycleEventMapper.insert(NhiAgentLifecycleEventEntity.builder()
                .tenantId(agent.getTenantId())
                .agentId(agent.getId())
                .fromStage(fromStage)
                .toStage(toStage)
                .eventType(eventType)
                .reason(truncate(reason, 512))
                .operator(truncate(operator, 64))
                .build());
    }

    /** 全量替换角色绑定：先算差集再增删，避免先全删后全加造成的权限真空窗口。 */
    private void replaceRoles(long tenantId, Long subjectId, List<Long> targetRoleIds, LocalDateTime expireAt,
                              String reason, String operator) {
        Set<Long> target = new LinkedHashSet<>();
        if (targetRoleIds != null) {
            targetRoleIds.forEach(roleId -> {
                if (roleId != null) {
                    target.add(roleId);
                }
            });
        }
        Set<Long> current = subjectRoleService.effectiveRoleIds(tenantId, SubjectTypes.AGENT, subjectId);
        for (Long roleId : current) {
            if (!target.contains(roleId)) {
                subjectRoleService.revoke(tenantId, SubjectTypes.AGENT, subjectId, roleId, null, reason, operator);
            }
        }
        for (Long roleId : target) {
            if (!current.contains(roleId)) {
                subjectRoleService.grant(tenantId, SubjectTypes.AGENT, subjectId, roleId, null,
                        SubjectRoleService.SOURCE_MANUAL, LocalDateTime.now(), expireAt, null, reason,
                        operator, false);
            }
        }
    }

    private AgentVO decorate(NhiAgentEntity entity) {
        AgentVO vo = AgentVO.from(entity);
        vo.setOwnerUserName(principalAssembler.resolveUserName(entity.getTenantId(), entity.getOwnerUserId()));
        vo.setRoleCodes(new ArrayList<>(principalAssembler.roleCodesOf(
                entity.getTenantId(), SubjectTypes.AGENT, entity.getId())));
        vo.setPermissionCodes(new ArrayList<>(principalAssembler.permissionCodesOf(
                entity.getTenantId(), SubjectTypes.AGENT, entity.getId())));
        vo.setActiveDelegations(countActiveDelegations(entity.getTenantId(), entity.getId()));
        return vo;
    }

    /** 治理属性快照：只取会改变 Agent 能力边界的字段，用于差异留痕与审计 before/after。 */
    private static Map<String, Object> governanceSnapshot(NhiAgentEntity entity) {
        Map<String, Object> map = new LinkedHashMap<>();
        map.put("name", entity.getName());
        map.put("kind", entity.getKind());
        map.put("model", entity.getModel());
        map.put("ownerUserId", entity.getOwnerUserId());
        map.put("serviceAccountId", entity.getServiceAccountId());
        map.put("credentialType", entity.getCredentialType());
        map.put("publicKeyFingerprint", SecretMasking.fingerprint(entity.getPublicKeyPem()));
        map.put("trustLevel", entity.getTrustLevel());
        map.put("sandboxMode", entity.getSandboxMode());
        map.put("maxConcurrency", entity.getMaxConcurrency());
        map.put("rateLimitPerMinute", entity.getRateLimitPerMinute());
        map.put("dailyTokenBudget", entity.getDailyTokenBudget());
        map.put("dataScope", entity.getDataScope());
        map.put("allowedToolPatterns", entity.getAllowedToolPatterns());
        map.put("deniedToolPatterns", entity.getDeniedToolPatterns());
        map.put("delegationEnabled", entity.getDelegationEnabled());
        map.put("delegationMaxLevel", entity.getDelegationMaxLevel());
        map.put("requireHumanApprovalFor", entity.getRequireHumanApprovalFor());
        map.put("reviewIntervalDays", entity.getReviewIntervalDays());
        return map;
    }

    private static String rateLimitKey(Long agentId) {
        return "agent:" + agentId;
    }

    /** 并发计数按租户 + Agent 主键分桶：跨租户的同名 Agent 各算各的在途数。 */
    private static String concurrencyKey(Long tenantId, Long agentId) {
        return "agent-concurrency:" + NhiTenants.normalize(tenantId) + ":" + agentId;
    }

    private static String toJsonOrNull(Map<String, Object> value) {
        return value == null || value.isEmpty() ? null : JsonUtils.toJson(value);
    }

    private static void addRef(Set<String> refs, String value) {
        String ref = trimToNull(value);
        if (ref != null) {
            refs.add(ref);
        }
    }

    private void auditAuthFailure(NhiAgentEntity agent, String agentId, String ip,
                                  String credentialKind, String reason) {
        AuditEvent event = AuditEvent.builder()
                .tenantId(agent == null ? null : agent.getTenantId())
                .category(AuditCategory.AUTHENTICATION)
                .eventType(NhiConstants.AUDIT_AGENT_AUTH_FAILED)
                .action("agent.authenticate")
                .result(AuditResult.FAILURE)
                .severity(AuditSeverity.WARN)
                .actorType(NhiConstants.AUDIT_TARGET_AGENT)
                .actorId(agent == null ? null : String.valueOf(agent.getId()))
                .actorName(agentId)
                .actorIp(ip)
                .targetType(NhiConstants.AUDIT_TARGET_AGENT)
                .targetId(agent == null ? null : String.valueOf(agent.getId()))
                .targetName(agentId)
                .errorCode(String.valueOf(ErrorCode.AGENT_SUSPENDED.getCode()))
                .errorMessage(reason)
                .build();
        event.addDetail("credentialKind", credentialKind);
        auditService.record(event);
        log.debug("agent authentication failed: agentId={} ip={} reason={}", agentId, ip, reason);
    }

    private void audit(long tenantId, String eventType, NhiAgentEntity entity, AuditResult result,
                       String operator, Consumer<Map<String, Object>> detailFiller) {
        Map<String, Object> detail = new LinkedHashMap<>();
        detailFiller.accept(detail);
        AuditEvent event = AuditEvent.builder()
                .tenantId(tenantId)
                .category(AuditCategory.AGENT)
                .eventType(eventType)
                .actorName(operator)
                .targetType(NhiConstants.AUDIT_TARGET_AGENT)
                .targetId(String.valueOf(entity.getId()))
                .targetName(entity.getAgentId())
                .resource("agent:" + entity.getId())
                .result(result)
                .detail(detail)
                .build();
        auditService.record(event);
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
