package com.nexusiam.nhi.service;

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
import com.nexusiam.common.api.TraceContext;
import com.nexusiam.common.event.IdentityEvent;
import com.nexusiam.common.event.IdentityEventPublisher;
import com.nexusiam.common.event.IdentityEvents;
import com.nexusiam.common.security.SecurityUtils;
import com.nexusiam.common.util.JsonUtils;
import com.nexusiam.config.AsyncConfig;
import com.nexusiam.identity.principal.UserPrincipal;
import com.nexusiam.nhi.dto.AgentCallLogQuery;
import com.nexusiam.nhi.dto.AgentCallLogRequest;
import com.nexusiam.nhi.entity.NhiAgentCallLogEntity;
import com.nexusiam.nhi.entity.NhiAgentEntity;
import com.nexusiam.nhi.entity.NhiDelegationEntity;
import com.nexusiam.nhi.mapper.NhiAgentCallLogMapper;
import com.nexusiam.nhi.mapper.NhiAgentMapper;
import com.nexusiam.nhi.mapper.NhiDelegationMapper;
import com.nexusiam.nhi.support.NhiConstants;
import com.nexusiam.nhi.support.NhiSecrets;
import com.nexusiam.nhi.support.NhiTenants;
import com.nexusiam.nhi.vo.AgentCallLogVO;
import com.nexusiam.nhi.vo.AgentCallReportVO;
import com.nexusiam.nhi.vo.AgentCallStatVO;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.beans.factory.annotation.Qualifier;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Service;

import java.time.LocalDateTime;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.Executor;

/**
 * Agent 工具调用审计：写入由协议层与 Agent 自报驱动，读取供安全运营下钻。
 *
 * <p>与 {@link NhiUsageRecorder} 的分工：后者记录「一把 API Key 调用了一次 HTTP 接口」
 * （{@code nxi_api_key_usage}，凭证维度），本类记录「一个 Agent 调用了一个工具、策略如何裁决、
 * 结果如何」（{@code nxi_agent_call_log}，行为维度）。两张表的检索维度与保留策略都不同，
 * 因此不复用同一套写入逻辑，只在捕获请求维度（IP）时共用 {@code NhiUsageRecorder.currentRequest()}。</p>
 *
 * <p>两条写入纪律：</p>
 * <ol>
 *   <li><b>原文不落地</b>：{@code arguments} / {@code result} 只取长度与 SHA-256 摘要，
 *       原文在方法返回前就被丢弃。工具入参常含个人信息甚至密钥，全量落库等于新建一个数据泄露面；</li>
 *   <li><b>不因「内容不合规」而拒绝记录</b>：本类只做格式与归属校验，不重新裁决工具白名单。
 *       被拒绝的调用（{@code decision = DENY}）是最需要留存的证据，
 *       在审计写入路径上再做一次策略判定会连带丢弃该证据。</li>
 * </ol>
 */
@Slf4j
@Service
@RequiredArgsConstructor
public class NhiAgentCallLogService {

    private static final int DEFAULT_REPORT_DAYS = 30;
    private static final int MAX_TOP_LIMIT = 100;
    private static final int DEFAULT_TOP_LIMIT = 10;
    private static final int RECENT_CALL_LIMIT = 20;

    /** context 是 JSON 列，超限只能整块替换而不能截断 —— 截断会产出非法 JSON 被 MySQL 直接拒绝 */
    private static final int MAX_CONTEXT_LENGTH = 8192;

    /** 非 ALLOW 裁决的事件类型；NhiConstants 尚未登记，先在本类内定义以免改动共享常量表 */
    private static final String AUDIT_AGENT_CALL_DENIED = "agent.call_denied";

    private static final Set<String> CALL_TYPES = Set.of(
            NhiConstants.CALL_TOOL, NhiConstants.CALL_API, NhiConstants.CALL_DELEGATED_ACTION);

    private static final Set<String> DECISIONS = Set.of(
            NhiConstants.DECISION_ALLOW, NhiConstants.DECISION_DENY,
            NhiConstants.DECISION_STEP_UP, NhiConstants.DECISION_APPROVAL_REQUIRED);

    private static final Set<String> RESULTS = Set.of(
            NhiConstants.RESULT_SUCCESS, NhiConstants.RESULT_ERROR, NhiConstants.RESULT_TIMEOUT);

    private final NhiAgentCallLogMapper callLogMapper;
    private final NhiAgentMapper agentMapper;
    private final NhiDelegationMapper delegationMapper;
    private final AuditService auditService;
    private final IdentityEventPublisher eventPublisher;

    /**
     * 审计线程池。注入 Executor 而不是给方法打 {@code @Async}：本类的异步开关来自
     * {@code nexusiam.agent.call-log-async}，而 {@code @Async} 是编译期决定的，
     * 且同类内部调用不走代理 —— 两种情况下都拿不到"可配置的异步"。
     * 容器里有 audit/notify/sync 三个 Executor，必须用 {@code @Qualifier} 指名。
     */
    @Qualifier(AsyncConfig.EXECUTOR_AUDIT)
    private final Executor auditExecutor;

    @Value("${nexusiam.agent.call-log-async:true}")
    private final boolean callLogAsync;

    // ============================== 写入 ==============================

    /**
     * 同步记一笔调用。请求维度（IP、traceId）与 Agent 归属都在<b>调用线程</b>上解析完成 ——
     * {@code RequestContextHolder} 与 {@code SecurityContextHolder} 都是 ThreadLocal，
     * 一旦交给异步线程就再也取不到。
     */
    public AgentCallLogVO record(Long tenantId, AgentCallLogRequest request) {
        NhiAgentCallLogEntity entity = build(tenantId, request);
        if (!insert(entity)) {
            // 同步上报是调用方显式发起的，写失败必须让它知道，而不是回一个 id 为空的 200
            throw new BizException(ErrorCode.DB_ERROR, "调用审计写入失败，请稍后重试");
        }
        return AgentCallLogVO.from(entity);
    }

    /**
     * 网关 / 协议层的首选入口：按配置决定同步还是异步落库。
     *
     * <p>异步只覆盖 INSERT 这一步，校验与实体组装仍在调用线程上完成，
     * 因此上报格式错误会立刻抛给调用方，不会因提交到线程池而静默消失。
     * 队列满时由 {@code CallerRunsPolicy} 兜底：降低吞吐优于丢失调用证据。</p>
     */
    public void submit(Long tenantId, AgentCallLogRequest request) {
        NhiAgentCallLogEntity entity = build(tenantId, request);
        if (!callLogAsync) {
            insert(entity);
            return;
        }
        try {
            auditExecutor.execute(() -> insert(entity));
        } catch (RuntimeException e) {
            // 线程池已关闭（停机中）时退化为同步写，审计证据不能因为收尾动作而丢失
            log.warn("调用审计异步提交失败，退化为同步写入: {}", e.getMessage());
            insert(entity);
        }
    }

    /** @return 是否落库成功；失败已在内部留痕，由调用方按场景决定要不要打断主流程 */
    private boolean insert(NhiAgentCallLogEntity entity) {
        try {
            callLogMapper.insert(entity);
        } catch (RuntimeException e) {
            // 调用流水写失败不能反过来打断工具调用本身，但必须留痕：丢失调用证据是可观测性事故
            log.error("写入 Agent 调用审计失败 agentId={} tool={} decision={}: {}",
                    entity.getAgentId(), entity.getToolName(), entity.getDecision(), e.getMessage());
            return false;
        }
        if (!NhiConstants.DECISION_ALLOW.equals(entity.getDecision())) {
            auditDenied(entity);
        }
        publishToolEvent(entity);
        return true;
    }

    /**
     * 把一次工具调用发成身份事件。
     *
     * <p>放行与拒绝分成两个事件而不是一个带 decision 字段的事件：订阅方通常是「放行需记账、
     * 拒绝需告警」这类策略，它们的处理路径完全不同，合在一个事件里则每次都需先判字段再分派。
     * 载荷只带工具名与裁决结果，不带调用参数：工具参数里可能包含业务数据。</p>
     */
    private void publishToolEvent(NhiAgentCallLogEntity entity) {
        boolean allowed = NhiConstants.DECISION_ALLOW.equals(entity.getDecision());
        eventPublisher.publish(IdentityEvent.of(
                        allowed ? IdentityEvents.AGENT_TOOL_CALL : IdentityEvents.AGENT_TOOL_DENIED,
                        entity.getTenantId())
                .with("agentId", entity.getAgentId())
                .with("agentName", entity.getAgentName())
                .with("toolName", entity.getToolName())
                .with("callType", entity.getCallType())
                .with("decision", entity.getDecision())
                .with("denyReason", entity.getDenyReason()));
    }

    /**
     * 保留期清理，返回本批删除条数。审计数据的删除只由内部任务触发，不开放 HTTP 接口——
     * 调用方是 {@code NhiRetentionTask}，它会循环调用直到返回行数小于 {@code limit}。
     *
     * <p>日志刻意是 debug：一次清理会有几十批，每批 info 一行会刷屏，汇总由调用方出。</p>
     */
    public int purgeBefore(LocalDateTime before, int limit) {
        if (before == null) {
            throw new BizException(ErrorCode.BAD_REQUEST, "清理时间点不能为空");
        }
        int affected = callLogMapper.deleteBefore(before, Math.max(1, limit));
        if (affected > 0) {
            log.debug("purged {} agent call log row(s) before {}", affected, before);
        }
        return affected;
    }

    // ============================== 读取 ==============================

    public PageResult<AgentCallLogVO> page(Long tenantId, AgentCallLogQuery query) {
        AgentCallLogQuery q = query == null ? new AgentCallLogQuery() : query;
        Page<NhiAgentCallLogEntity> page = callLogMapper.selectPage(
                new Page<>(q.getPageNum(), q.getPageSize()), wrapper(tenantId, q));
        List<AgentCallLogVO> records = page.getRecords().stream().map(AgentCallLogVO::from).toList();
        return PageResult.of(records, page.getTotal(), page.getCurrent(), page.getSize());
    }

    public AgentCallLogVO get(Long tenantId, Long id) {
        if (id == null) {
            throw new BizException(ErrorCode.BAD_REQUEST, "调用审计 ID 不能为空");
        }
        NhiAgentCallLogEntity entity = callLogMapper.selectById(id);
        if (entity == null) {
            throw new BizException(ErrorCode.NOT_FOUND, "调用审计记录不存在: " + id);
        }
        NhiTenants.requireAccess(entity.getTenantId(), tenantId);
        return AgentCallLogVO.from(entity);
    }

    /** 单个 Agent 的调用总览。 */
    public AgentCallStatVO statOfAgent(Long tenantId, Long agentId, LocalDateTime from, LocalDateTime to) {
        long tenant = NhiTenants.normalize(tenantId);
        requireAgent(tenant, agentId);
        LocalDateTime[] window = window(from, to);
        return nullToEmpty(callLogMapper.statOfAgent(tenant, agentId, window[0], window[1]));
    }

    /** 单个 Agent 的按天调用趋势。 */
    public List<AgentCallStatVO> dailySeries(Long tenantId, Long agentId, LocalDateTime from, LocalDateTime to) {
        long tenant = NhiTenants.normalize(tenantId);
        requireAgent(tenant, agentId);
        LocalDateTime[] window = window(from, to);
        return new ArrayList<>(callLogMapper.dailySeriesOfAgent(tenant, agentId, window[0], window[1]));
    }

    /** 单个 Agent 的工具排行。 */
    public List<AgentCallStatVO> topTools(Long tenantId, Long agentId, LocalDateTime from, LocalDateTime to,
                                          int limit) {
        long tenant = NhiTenants.normalize(tenantId);
        requireAgent(tenant, agentId);
        LocalDateTime[] window = window(from, to);
        return new ArrayList<>(callLogMapper.topToolsOfAgent(tenant, agentId, window[0], window[1],
                normalizeLimit(limit)));
    }

    /** 租户维度各 Agent 调用量排行，用于全局态势与配额巡检。 */
    public List<AgentCallStatVO> topAgents(Long tenantId, LocalDateTime from, LocalDateTime to, int limit) {
        LocalDateTime[] window = window(from, to);
        return new ArrayList<>(callLogMapper.topAgentsOfTenant(NhiTenants.normalize(tenantId),
                window[0], window[1], normalizeLimit(limit)));
    }

    /** 单个 Agent 的调用画像：总览 + 按天趋势 + 工具排行 + 最近明细，一次取全便于直接下钻。 */
    public AgentCallReportVO report(Long tenantId, Long agentId, AgentCallLogQuery query) {
        long tenant = NhiTenants.normalize(tenantId);
        NhiAgentEntity agent = requireAgent(tenant, agentId);
        AgentCallLogQuery q = query == null ? new AgentCallLogQuery() : query;
        LocalDateTime[] window = window(q.getFrom(), q.getTo());

        AgentCallReportVO report = new AgentCallReportVO();
        report.setAgentId(agent.getId());
        report.setAgentRef(agent.getAgentId());
        report.setName(agent.getName());
        report.setFrom(window[0]);
        report.setTo(window[1]);
        report.setOverview(nullToEmpty(callLogMapper.statOfAgent(tenant, agentId, window[0], window[1])));
        report.setDaily(new ArrayList<>(callLogMapper.dailySeriesOfAgent(tenant, agentId, window[0], window[1])));
        report.setTopTools(new ArrayList<>(callLogMapper.topToolsOfAgent(tenant, agentId, window[0], window[1],
                normalizeLimit((int) q.getPageSize()))));

        AgentCallLogQuery recent = new AgentCallLogQuery();
        recent.setAgentId(agentId);
        recent.setFrom(window[0]);
        recent.setTo(window[1]);
        recent.setPageNum(1);
        recent.setPageSize(RECENT_CALL_LIMIT);
        Page<NhiAgentCallLogEntity> recentPage = callLogMapper.selectPage(
                new Page<>(recent.getPageNum(), recent.getPageSize()), wrapper(tenant, recent));
        List<AgentCallLogVO> recentCalls = new ArrayList<>();
        recentPage.getRecords().forEach(row -> recentCalls.add(AgentCallLogVO.from(row)));
        report.setRecentCalls(recentCalls);
        return report;
    }

    // ============================== 组装 ==============================

    private NhiAgentCallLogEntity build(Long tenantId, AgentCallLogRequest request) {
        if (request == null) {
            throw new BizException(ErrorCode.BAD_REQUEST, "调用上报内容不能为空");
        }
        long tenant = NhiTenants.normalize(tenantId);
        NhiAgentEntity agent = resolveAgent(tenant, request.getAgentId());
        String callType = normalizeEnum(request.getCallType(), CALL_TYPES,
                NhiConstants.CALL_TOOL, "call_type");
        String decision = normalizeEnum(request.getDecision(), DECISIONS, null, "decision");
        String toolName = trimToNull(request.getToolName());
        if (toolName == null) {
            throw new BizException(ErrorCode.BAD_REQUEST, "工具名不能为空");
        }
        String denyReason = trimToNull(request.getDenyReason());
        if (!NhiConstants.DECISION_ALLOW.equals(decision) && denyReason == null) {
            throw new BizException(ErrorCode.BAD_REQUEST, "非放行裁决必须给出拒绝原因");
        }
        String resultStatus = normalizeEnum(request.getResultStatus(), RESULTS, null, "result_status");
        String delegationId = trimToNull(request.getDelegationId());
        Long onBehalfOfUserId = request.getOnBehalfOfUserId() != null
                ? request.getOnBehalfOfUserId()
                : delegatorOf(tenant, delegationId);

        String arguments = request.getArguments();
        String result = request.getResult();
        return NhiAgentCallLogEntity.builder()
                .tenantId(agent.getTenantId() == null ? tenant : agent.getTenantId())
                .traceId(trimToNull(request.getTraceId()) != null
                        ? truncate(request.getTraceId().trim(), 64) : currentTraceId())
                .agentId(agent.getId())
                // 冗余 Agent 名称：Agent 退役后审计记录仍要可读，不能只剩一个查不到的外键
                .agentName(truncate(agent.getName(), 128))
                .callType(callType)
                .toolName(truncate(toolName, 128))
                .onBehalfOfUserId(onBehalfOfUserId)
                .delegationId(delegationId == null ? null : truncate(delegationId, 64))
                .sessionId(trimToNull(request.getSessionId()) == null ? null
                        : truncate(request.getSessionId().trim(), 64))
                .context(contextJson(request.getContext()))
                .argumentsDigest(digestOf(request.getArgumentsDigest(), arguments))
                .argumentsSize(arguments == null ? null : arguments.length())
                .decision(decision)
                .matchedPolicyCode(trimToNull(request.getMatchedPolicyCode()) == null ? null
                        : truncate(request.getMatchedPolicyCode().trim(), 64))
                .denyReason(denyReason == null ? null : truncate(denyReason, 512))
                .resultStatus(resultStatus)
                .resultDigest(digestOf(request.getResultDigest(), result))
                .resultSize(result == null ? null : result.length())
                .errorMessage(trimToNull(request.getErrorMessage()) == null ? null
                        : truncate(request.getErrorMessage().trim(), 1024))
                .durationMs(request.getDurationMs() == null ? 0 : Math.max(0, request.getDurationMs()))
                .ip(resolveIp(request.getIp()))
                .build();
    }

    /**
     * 定位调用方 Agent：显式给出 {@code agentId} 时按主键 + 租户校验，
     * 未给出时取当前认证主体（Agent 用自己的机器凭证自报）。
     */
    private NhiAgentEntity resolveAgent(long tenant, Long requestedAgentId) {
        Long agentId = requestedAgentId;
        if (agentId == null) {
            UserPrincipal current = SecurityUtils.currentPrincipal().orElse(null);
            if (current == null || !UserPrincipal.TYPE_AGENT.equals(current.getPrincipalType())) {
                throw new BizException(ErrorCode.BAD_REQUEST,
                        "无法确定调用方 Agent：请显式给出 agentId，或使用 Agent 凭证上报");
            }
            agentId = current.getId();
        }
        return requireAgent(tenant, agentId);
    }

    private NhiAgentEntity requireAgent(long tenant, Long agentId) {
        if (agentId == null) {
            throw new BizException(ErrorCode.BAD_REQUEST, "Agent 主键不能为空");
        }
        NhiAgentEntity agent = agentMapper.selectOne(new LambdaQueryWrapper<NhiAgentEntity>()
                .eq(NhiAgentEntity::getId, agentId)
                .eq(NhiAgentEntity::getTenantId, tenant)
                .last("LIMIT 1"));
        if (agent == null) {
            throw new BizException(ErrorCode.AGENT_NOT_FOUND, "Agent 不存在或不属于当前租户: " + agentId);
        }
        return agent;
    }

    /**
     * 上报里只带了委派标识时，从委派行回填被代表的用户 —— RFC 8693 的 {@code act} 语义要求
     * "代表谁"必须可追溯，靠上报方自觉填是不够的。
     *
     * <p>委派行查不到时只告警不拒记：审计写入路径上任何一次拒绝都会造成证据缺失。</p>
     */
    private Long delegatorOf(long tenant, String delegationId) {
        if (delegationId == null) {
            return null;
        }
        NhiDelegationEntity delegation = delegationMapper.selectByDelegationId(delegationId);
        if (delegation == null) {
            log.warn("调用审计引用了不存在的委派: delegationId={} tenant={}", delegationId, tenant);
            return null;
        }
        if (delegation.getTenantId() != null && delegation.getTenantId() != tenant) {
            log.warn("调用审计引用了其它租户的委派: delegationId={} rowTenant={} callerTenant={}",
                    delegationId, delegation.getTenantId(), tenant);
            return null;
        }
        return delegation.getDelegatorId();
    }

    private LambdaQueryWrapper<NhiAgentCallLogEntity> wrapper(Long tenantId, AgentCallLogQuery q) {
        LocalDateTime[] window = window(q.getFrom(), q.getTo());
        LambdaQueryWrapper<NhiAgentCallLogEntity> wrapper =
                NhiTenants.apply(new LambdaQueryWrapper<NhiAgentCallLogEntity>(),
                        NhiAgentCallLogEntity::getTenantId, tenantId)
                        .eq(q.getAgentId() != null, NhiAgentCallLogEntity::getAgentId, q.getAgentId())
                        .eq(trimToNull(q.getCallType()) != null,
                                NhiAgentCallLogEntity::getCallType, upperOrNull(q.getCallType()))
                        .eq(trimToNull(q.getToolName()) != null,
                                NhiAgentCallLogEntity::getToolName, trimToNull(q.getToolName()))
                        .eq(trimToNull(q.getDecision()) != null,
                                NhiAgentCallLogEntity::getDecision, upperOrNull(q.getDecision()))
                        .eq(trimToNull(q.getResultStatus()) != null,
                                NhiAgentCallLogEntity::getResultStatus, upperOrNull(q.getResultStatus()))
                        .eq(trimToNull(q.getTraceId()) != null,
                                NhiAgentCallLogEntity::getTraceId, trimToNull(q.getTraceId()))
                        .eq(trimToNull(q.getDelegationId()) != null,
                                NhiAgentCallLogEntity::getDelegationId, trimToNull(q.getDelegationId()))
                        .eq(q.getOnBehalfOfUserId() != null,
                                NhiAgentCallLogEntity::getOnBehalfOfUserId, q.getOnBehalfOfUserId())
                        .eq(trimToNull(q.getSessionId()) != null,
                                NhiAgentCallLogEntity::getSessionId, trimToNull(q.getSessionId()))
                        .ge(NhiAgentCallLogEntity::getCreatedAt, window[0])
                        .lt(NhiAgentCallLogEntity::getCreatedAt, window[1])
                        .like(q.getKeyword() != null, NhiAgentCallLogEntity::getToolName, q.getKeyword());
        if (Boolean.TRUE.equals(q.getDeniedOnly())) {
            wrapper.ne(NhiAgentCallLogEntity::getDecision, NhiConstants.DECISION_ALLOW);
        }
        wrapper.orderByDesc(NhiAgentCallLogEntity::getId);
        return wrapper;
    }

    /**
     * 被拒绝的调用额外写一条不可篡改的审计事件。
     *
     * <p>{@code nxi_agent_call_log} 是高频明细表，而审计链是合规证据；两者都写会让审计表被
     * 放行记录淹没，只写明细又会让"拒绝"这件安全事件缺少哈希链保护。因此按裁决分流：
     * ALLOW 只进明细表，非 ALLOW 同时进审计链。</p>
     */
    private void auditDenied(NhiAgentCallLogEntity entity) {
        Map<String, Object> detail = new LinkedHashMap<>();
        detail.put("callType", entity.getCallType());
        detail.put("toolName", entity.getToolName());
        detail.put("decision", entity.getDecision());
        detail.put("matchedPolicyCode", entity.getMatchedPolicyCode());
        detail.put("denyReason", entity.getDenyReason());
        detail.put("onBehalfOfUserId", entity.getOnBehalfOfUserId());
        detail.put("delegationId", entity.getDelegationId());
        detail.put("durationMs", entity.getDurationMs());
        detail.put("traceId", entity.getTraceId());

        AuditEvent event = AuditEvent.builder()
                .tenantId(entity.getTenantId())
                .traceId(entity.getTraceId())
                .category(AuditCategory.AGENT)
                .eventType(AUDIT_AGENT_CALL_DENIED)
                .action("agent.call_tool")
                .result(AuditResult.DENIED)
                .severity(NhiConstants.DECISION_DENY.equals(entity.getDecision())
                        ? AuditSeverity.WARN : AuditSeverity.INFO)
                .actorType(NhiConstants.AUDIT_TARGET_AGENT)
                .actorId(String.valueOf(entity.getAgentId()))
                .actorName(entity.getAgentName())
                .actorIp(entity.getIp())
                .targetType(NhiConstants.AUDIT_TARGET_AGENT)
                .targetId(entity.getToolName())
                .targetName(entity.getAgentName())
                .resource("agent:" + entity.getAgentId() + ":" + entity.getToolName())
                .errorCode(entity.getDecision())
                .errorMessage(entity.getDenyReason())
                .detail(detail)
                .build();
        auditService.record(event);
    }

    // ============================== 小工具 ==============================

    /** 摘要优先取调用方算好的值；否则由原文现算，算完原文即随请求对象一起被丢弃。 */
    private static String digestOf(String providedDigest, String raw) {
        String digest = trimToNull(providedDigest);
        if (digest != null) {
            return truncate(digest, 64);
        }
        return raw == null ? null : truncate(NhiSecrets.argumentDigest(raw), 64);
    }

    private static String contextJson(Map<String, Object> context) {
        if (context == null || context.isEmpty()) {
            return null;
        }
        String json = JsonUtils.toJson(new LinkedHashMap<>(context));
        if (json == null) {
            return null;
        }
        if (json.length() <= MAX_CONTEXT_LENGTH) {
            return json;
        }
        Map<String, Object> marker = new LinkedHashMap<>();
        marker.put("truncated", true);
        marker.put("originalSize", json.length());
        return JsonUtils.toJson(marker);
    }

    private static String resolveIp(String reportedIp) {
        String ip = trimToNull(reportedIp);
        if (ip != null) {
            return truncate(ip, 64);
        }
        // 复用 NhiUsageRecorder 的请求快照逻辑：它已处理了非 HTTP 线程的回落
        return truncate(NhiUsageRecorder.currentRequest().ip(), 64);
    }

    private static String currentTraceId() {
        String traceId = TraceContext.currentTraceId();
        return trimToNull(traceId) == null ? null : truncate(traceId.trim(), 64);
    }

    /** 统计窗口：缺省取最近 30 天，右开区间以便按天分组时不漏掉今天。 */
    private static LocalDateTime[] window(LocalDateTime from, LocalDateTime to) {
        LocalDateTime end = to == null ? LocalDateTime.now().plusDays(1).withHour(0).withMinute(0)
                .withSecond(0).withNano(0) : to;
        LocalDateTime start = from == null ? end.minusDays(DEFAULT_REPORT_DAYS) : from;
        if (!start.isBefore(end)) {
            throw new BizException(ErrorCode.BAD_REQUEST, "统计起始时间必须早于结束时间");
        }
        return new LocalDateTime[]{start, end};
    }

    private static int normalizeLimit(int limit) {
        return limit <= 0 ? DEFAULT_TOP_LIMIT : Math.min(limit, MAX_TOP_LIMIT);
    }

    private static AgentCallStatVO nullToEmpty(AgentCallStatVO stat) {
        if (stat != null) {
            return stat;
        }
        // COUNT/AVG 在无行时 MyBatis 可能返回 null，报表不能因此缺一块
        AgentCallStatVO empty = new AgentCallStatVO();
        empty.setTotalCalls(0L);
        empty.setAllowedCalls(0L);
        empty.setDeniedCalls(0L);
        empty.setStepUpCalls(0L);
        empty.setApprovalRequiredCalls(0L);
        empty.setSuccessCalls(0L);
        empty.setFailedCalls(0L);
        empty.setAvgDurationMs(0D);
        empty.setMaxDurationMs(0L);
        empty.setDistinctTools(0L);
        empty.setDistinctUsers(0L);
        return empty;
    }

    private static String normalizeEnum(String value, Set<String> allowed, String fallback, String field) {
        String normalized = upperOrNull(value);
        if (normalized == null) {
            if (fallback != null) {
                return fallback;
            }
            throw new BizException(ErrorCode.BAD_REQUEST, field + " 不能为空");
        }
        if (!allowed.contains(normalized)) {
            throw new BizException(ErrorCode.BAD_REQUEST, field + " 取值不合法: " + value + "，允许值 " + allowed);
        }
        return normalized;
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
