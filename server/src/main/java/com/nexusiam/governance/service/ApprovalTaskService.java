package com.nexusiam.governance.service;

import com.baomidou.mybatisplus.core.conditions.query.LambdaQueryWrapper;
import com.baomidou.mybatisplus.core.conditions.update.LambdaUpdateWrapper;
import com.baomidou.mybatisplus.core.metadata.IPage;
import com.baomidou.mybatisplus.extension.plugins.pagination.Page;
import com.fasterxml.jackson.core.type.TypeReference;
import com.nexusiam.audit.AuditCategory;
import com.nexusiam.common.api.BizException;
import com.nexusiam.common.api.ErrorCode;
import com.nexusiam.common.api.PageResult;
import com.nexusiam.common.event.IdentityEvent;
import com.nexusiam.common.event.IdentityEventPublisher;
import com.nexusiam.common.security.SecurityUtils;
import com.nexusiam.common.tenant.TenantContext;
import com.nexusiam.common.util.JsonUtils;
import com.nexusiam.governance.dto.ApprovalActionRequest;
import com.nexusiam.governance.dto.ApprovalDelegateRequest;
import com.nexusiam.governance.dto.ApprovalMatchContext;
import com.nexusiam.governance.dto.ApprovalStep;
import com.nexusiam.governance.dto.ApprovalTaskQuery;
import com.nexusiam.governance.dto.ApprovalTodoQuery;
import com.nexusiam.governance.entity.GovApprovalFlowEntity;
import com.nexusiam.governance.entity.GovApprovalRecordEntity;
import com.nexusiam.governance.entity.GovApprovalTaskEntity;
import com.nexusiam.governance.entity.GovApprovalTodoEntity;
import com.nexusiam.governance.mapper.GovApprovalFlowMapper;
import com.nexusiam.governance.mapper.GovApprovalRecordMapper;
import com.nexusiam.governance.mapper.GovApprovalTaskMapper;
import com.nexusiam.governance.mapper.GovApprovalTodoMapper;
import com.nexusiam.governance.support.GovAudit;
import com.nexusiam.governance.support.GovConstants;
import com.nexusiam.governance.support.GovNotice;
import com.nexusiam.governance.support.GovTenants;
import com.nexusiam.governance.vo.ApprovalNodeSnapshot;
import com.nexusiam.governance.vo.ApprovalRecordVO;
import com.nexusiam.governance.vo.ApprovalTaskVO;
import com.nexusiam.governance.vo.ApprovalTodoVO;
import com.nexusiam.session.impl.RedisLockSupport;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.beans.factory.ObjectProvider;
import org.springframework.dao.DuplicateKeyException;
import org.springframework.scheduling.annotation.Scheduled;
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
 * 多级审批引擎：实例的发起、流转、终结与超时处理。
 *
 * <p>引擎不认识具体业务。业务方通过 {@link ApprovalBusinessHandler} 接收终结回调，
 * 引擎按 {@code business_type} 分派；处理器用 {@code ObjectProvider} 惰性获取，
 * 因为业务服务反过来依赖本服务发起审批，构造器直连会形成循环依赖。</p>
 *
 * <p><b>或签 / 会签</b>由 {@code nxi_approval_todo.approve_mode} 表达：ANY 表示同节点任一人通过即过
 * （其余待办作废），ALL 表示同节点全部通过才过（以未处理待办数归零判定）。
 * 两者共用同一张待办表，差异只在通过后是否还要等其他人。</p>
 *
 * <p><b>并发安全</b>不依赖分布式锁：所有状态跃迁都是带 {@code WHERE status = 'PENDING'} 的条件更新，
 * 影响行数为 0 即说明已被其他线程或实例处理，放弃本次处理。多副本部署时同一个超时单据
 * 不会被处理两次，也不会给业务方发两次回调。</p>
 */
@Slf4j
@Service
@RequiredArgsConstructor
public class ApprovalTaskService {

    private static final TypeReference<List<ApprovalNodeSnapshot>> NODE_LIST = new TypeReference<>() {
    };

    /** 单轮超时扫描的实例上限，避免积压时一次事务过长。 */
    private static final int TIMEOUT_BATCH = 200;

    /** 一个节点最多生成多少条待办：ROLE 型节点可能解析出整个角色的成员，必须有上限。 */
    private static final int MAX_TODOS_PER_STEP = 200;

    private static final String LOCK_TIMEOUT_SWEEP = "governance:approval-timeout";

    /**
     * 单轮最多 {@code TIMEOUT_BATCH} 个实例，每个实例的处置都会同步走 {@code GovNotifier}
     * 发邮件/站内信并回调业务处理器，因此 TTL 要按"200 个实例串行发通知"来留。
     */
    private static final Duration LOCK_TTL = Duration.ofMinutes(15);

    private final GovApprovalTaskMapper taskMapper;
    private final GovApprovalTodoMapper todoMapper;
    private final GovApprovalRecordMapper recordMapper;
    private final GovApprovalFlowMapper flowMapper;
    private final ApprovalFlowService flowService;
    private final GovDirectory directory;
    private final GovNotifier notifier;
    private final GovAudit govAudit;
    private final IdentityEventPublisher eventPublisher;
    private final ObjectProvider<ApprovalBusinessHandler> businessHandlers;
    private final RedisLockSupport lockSupport;

    // ============================== 发起 ==============================

    /**
     * 发起一次审批。
     *
     * <p>返回的实例可能已是终结状态：命中自动通过规则、或无可用审批人而按风险等级直通/驳回时，
     * 本方法在同一事务里走完整条链路并触发业务回调。调用方必须在返回后重新读取自己的业务单据，
     * 不能假定发起之后一定是 PENDING。</p>
     *
     * <p>刻意没有「指定审批流」入参：审批流一律由 {@code match_conditions} 按优先级命中，
     * 这是唯一的选流途径。若允许调用方指定流程，挑一条零节点的流程即可绕过整个审批环节。</p>
     *
     * @param tenantId     租户
     * @param businessType 业务类型，决定命中哪一批审批流与回调哪个处理器
     * @param businessId   业务主键
     * @param businessNo   业务单号，人工检索与通知正文用
     * @param applicantId  发起人
     * @param context      命中判定上下文
     * @param operator     操作者，写入审计
     */
    @Transactional(rollbackFor = Exception.class)
    public GovApprovalTaskEntity start(Long tenantId, String businessType, Long businessId, String businessNo,
                                       Long applicantId, ApprovalMatchContext context, String operator) {
        if (businessId == null || applicantId == null) {
            throw new BizException(ErrorCode.BAD_REQUEST, "审批发起必须指定业务主键与申请人");
        }
        long tenant = GovTenants.nullToPlatform(tenantId);
        LocalDateTime now = LocalDateTime.now();
        // 命中不到任何流程时为 null：steps 随之为空，下面走 finishWithoutApprover 按风险等级裁决
        GovApprovalFlowEntity flow = flowService.match(tenant, businessType, context).orElse(null);
        List<ApprovalStep> steps = flow == null ? List.of() : flowService.stepsOf(flow);

        GovApprovalTaskEntity task = GovApprovalTaskEntity.builder()
                .tenantId(tenant)
                .flowId(flow == null ? null : flow.getId())
                .businessType(businessType)
                .businessId(businessId)
                .businessNo(businessNo)
                .applicantId(applicantId)
                .currentStep(1)
                .totalSteps(Math.max(1, steps.size()))
                .status(GovConstants.TASK_PENDING)
                .build();
        taskMapper.insert(task);

        // 审批人在发起时刻一次性解析并快照：事后复盘「当时该谁审」必须依据这一刻的事实，
        // 组织负责人、角色成员、委派关系都会随时间变化，重新解析会得到不同答案。
        List<ApprovalNodeSnapshot> nodes = new ArrayList<>(steps.size());
        Map<Long, String> approverNames = new LinkedHashMap<>();
        for (ApprovalStep step : steps) {
            List<Long> approvers = limit(directory.resolveApprovers(tenant, step, applicantId, now));
            approvers.forEach(id -> approverNames.computeIfAbsent(id,
                    key -> directory.userName(tenant, key)));
            nodes.add(new ApprovalNodeSnapshot(step.getStep(), step.getName(),
                    step.getApproveMode() == null ? GovConstants.MODE_ANY : step.getApproveMode(),
                    approvers, approvers.stream().map(approverNames::get).toList(),
                    null, GovConstants.TASK_PENDING));
        }
        task.setApproverSnapshot(JsonUtils.toJson(nodes));
        taskMapper.updateById(task);

        Optional<String> autoRule = flow == null ? Optional.empty() : flowService.matchAutoApprove(flow, context);
        if (autoRule.isPresent()) {
            String reason = "命中自动通过规则：" + autoRule.get();
            writeRecord(task, 1, null, "system:auto", GovConstants.ACTION_AUTO, reason, now);
            finish(task, nodes, GovConstants.TASK_APPROVED, reason, operator, now);
            return task;
        }

        boolean noApprover = nodes.stream().allMatch(node -> node.getApproverIds() == null
                || node.getApproverIds().isEmpty());
        if (steps.isEmpty() || noApprover) {
            return finishWithoutApprover(task, nodes, context, operator, now);
        }

        openStep(task, nodes, steps, flow, 1, now, operator);
        govAudit.record(tenant, AuditCategory.COMPLIANCE, "approval.started", operator,
                "APPROVAL_TASK", String.valueOf(task.getId()), task.getBusinessNo(),
                businessType + ":" + businessId,
                GovAudit.details("flowId", task.getFlowId(), "totalSteps", task.getTotalSteps(),
                        "applicantId", applicantId, "firstStepApprovers", nodes.get(0).getApproverIds()));
        return task;
    }

    /**
     * 没有可用审批人时的兜底：低风险直通，其余驳回。
     *
     * <p>这是「默认拒绝」与「新装环境可用」之间的折中：全部直通会让审批失去约束力，
     * 全部驳回则让尚未配置审批流的租户无法使用临时权限。按风险等级分流，既守住高风险场景，
     * 又让低风险申请在流程缺失时不卡死，且每次直通都留下 AUTO 记录与审计。</p>
     */
    private GovApprovalTaskEntity finishWithoutApprover(GovApprovalTaskEntity task, List<ApprovalNodeSnapshot> nodes,
                                                        ApprovalMatchContext context, String operator,
                                                        LocalDateTime now) {
        String risk = context == null ? null : context.getRiskLevel();
        boolean lowRisk = GovConstants.RISK_LOW.equalsIgnoreCase(risk);
        String reason = lowRisk
                ? "未配置可用审批节点，风险等级 LOW，按直通处理"
                : "未配置可用审批节点，风险等级 " + (risk == null ? "未知" : risk) + "，按默认拒绝驳回";
        writeRecord(task, 1, null, GovConstants.SYSTEM_OPERATOR, GovConstants.ACTION_AUTO, reason, now);
        govAudit.record(task.getTenantId(), AuditCategory.COMPLIANCE,
                lowRisk ? "approval.auto_passed" : "approval.denied", operator,
                "APPROVAL_TASK", String.valueOf(task.getId()), task.getBusinessNo(),
                task.getBusinessType() + ":" + task.getBusinessId(),
                GovAudit.details("riskLevel", risk, "reason", reason, "flowId", task.getFlowId()));
        finish(task, nodes, lowRisk ? GovConstants.TASK_APPROVED : GovConstants.TASK_REJECTED,
                reason, operator, now);
        return task;
    }

    // ============================== 审批动作 ==============================

    @Transactional(rollbackFor = Exception.class)
    public void approve(Long tenantId, Long taskId, ApprovalActionRequest request, String operator) {
        Long approverId = SecurityUtils.currentUserId();
        GovApprovalTaskEntity task = requirePending(tenantId, taskId);
        requireNotApplicant(task, approverId);
        GovApprovalTodoEntity todo = requirePendingTodo(task, approverId);
        LocalDateTime now = LocalDateTime.now();
        List<ApprovalNodeSnapshot> nodes = nodesOf(task);
        GovApprovalFlowEntity flow = flowOf(task);
        List<ApprovalStep> steps = flow == null ? List.of() : flowService.stepsOf(flow);

        writeRecord(task, todo.getStep(), approverId, operator,
                GovConstants.ACTION_APPROVE, request == null ? null : request.getComment(), now);
        markTodo(todo, GovConstants.TODO_DONE, now);

        if (GovConstants.MODE_ALL.equals(todo.getApproveMode())) {
            long pending = todoMapper.countPendingByStep(task.getId(), todo.getStep());
            if (pending > 0) {
                // 会签未齐：本节点还不能过，只记录本人的决定
                persistNodes(task, nodes);
                govAudit.record(tenantId, AuditCategory.COMPLIANCE, "approval.approved", operator,
                        "APPROVAL_TASK", String.valueOf(task.getId()), task.getBusinessNo(),
                        task.getBusinessType() + ":" + task.getBusinessId(),
                        GovAudit.details("step", todo.getStep(), "approveMode", GovConstants.MODE_ALL,
                                "remaining", pending));
                return;
            }
        } else {
            // 或签：任一人通过即本节点通过，其余待办作废，避免同一节点被重复处理
            expireStepTodos(task.getId(), todo.getStep());
        }
        nodeAt(nodes, todo.getStep()).ifPresent(node -> node.setOutcome(GovConstants.TASK_APPROVED));
        govAudit.record(tenantId, AuditCategory.COMPLIANCE, "approval.approved", operator,
                "APPROVAL_TASK", String.valueOf(task.getId()), task.getBusinessNo(),
                task.getBusinessType() + ":" + task.getBusinessId(),
                GovAudit.details("step", todo.getStep(), "approveMode", todo.getApproveMode(),
                        "comment", request == null ? null : request.getComment()));
        advance(task, nodes, steps, flow, now, operator);
    }

    @Transactional(rollbackFor = Exception.class)
    public void reject(Long tenantId, Long taskId, ApprovalActionRequest request, String operator) {
        Long approverId = SecurityUtils.currentUserId();
        GovApprovalTaskEntity task = requirePending(tenantId, taskId);
        requireNotApplicant(task, approverId);
        GovApprovalTodoEntity todo = requirePendingTodo(task, approverId);
        LocalDateTime now = LocalDateTime.now();
        List<ApprovalNodeSnapshot> nodes = nodesOf(task);
        GovApprovalFlowEntity flow = flowOf(task);

        String comment = request == null ? null : request.getComment();
        writeRecord(task, todo.getStep(), approverId, operator,
                GovConstants.ACTION_REJECT, comment, now);
        markTodo(todo, GovConstants.TODO_DONE, now);
        expireStepTodos(task.getId(), todo.getStep());
        nodeAt(nodes, todo.getStep()).ifPresent(node -> node.setOutcome(GovConstants.TASK_REJECTED));
        govAudit.record(tenantId, AuditCategory.COMPLIANCE, "approval.rejected", operator,
                "APPROVAL_TASK", String.valueOf(task.getId()), task.getBusinessNo(),
                task.getBusinessType() + ":" + task.getBusinessId(),
                GovAudit.details("step", todo.getStep(), "comment", comment));
        // 驳回是终结动作：任一审批人拒绝即整单拒绝，不再流转到后续节点
        finish(task, nodes, GovConstants.TASK_REJECTED, comment, operator, now);
    }

    /** 转办：把待办交给别人，自己不再处理。 */
    @Transactional(rollbackFor = Exception.class)
    public void delegate(Long tenantId, Long taskId, ApprovalDelegateRequest request, String operator) {
        transfer(tenantId, taskId, request, operator, false);
    }

    /** 加签：在当前节点追加一个审批人，自己的待办保留。 */
    @Transactional(rollbackFor = Exception.class)
    public void addApprover(Long tenantId, Long taskId, ApprovalDelegateRequest request, String operator) {
        transfer(tenantId, taskId, request, operator, true);
    }

    private void transfer(Long tenantId, Long taskId, ApprovalDelegateRequest request, String operator,
                          boolean keepSelf) {
        Long approverId = SecurityUtils.currentUserId();
        if (request == null || request.getTargetUserId() == null) {
            throw new BizException(ErrorCode.BAD_REQUEST, "必须指定接收待办的用户");
        }
        Long targetUserId = request.getTargetUserId();
        GovApprovalTaskEntity task = requirePending(tenantId, taskId);
        if (targetUserId.equals(approverId)) {
            throw new BizException(ErrorCode.BAD_REQUEST, keepSelf ? "不能给自己加签" : "不能转办给自己");
        }
        if (targetUserId.equals(task.getApplicantId())) {
            // 与 approve/reject 上的自审批校验保持一致：申请人不能成为自己单据的审批人
            throw new BizException(ErrorCode.SEPARATION_OF_DUTY, "申请人不能审批自己发起的申请");
        }
        if (!directory.userExists(tenantId, targetUserId)) {
            throw new BizException(ErrorCode.USER_NOT_FOUND, "接收待办的用户不存在: " + targetUserId);
        }
        GovApprovalTodoEntity todo = requirePendingTodo(task, approverId);
        LocalDateTime now = LocalDateTime.now();
        String targetName = directory.userName(tenantId, targetUserId);
        String prefix = (keepSelf ? "加签给 " : "转办给 ") + (targetName == null ? targetUserId : targetName) + "：";
        String comment = prefix + (request.getComment() == null ? "" : request.getComment());

        writeRecord(task, todo.getStep(), approverId, operator,
                GovConstants.ACTION_TRANSFER, truncate(comment, 512), now);
        upsertTodo(task, todo.getStep(), targetUserId, todo.getApproveMode(), todo.getDueAt());
        if (!keepSelf) {
            markTodo(todo, GovConstants.TODO_EXPIRED, now);
        }
        govAudit.record(tenantId, AuditCategory.COMPLIANCE,
                keepSelf ? "approval.countersigned" : "approval.transferred", operator,
                "APPROVAL_TASK", String.valueOf(task.getId()), task.getBusinessNo(),
                task.getBusinessType() + ":" + task.getBusinessId(),
                GovAudit.details("step", todo.getStep(), "from", approverId, "to", targetUserId,
                        "keepSelf", keepSelf, "comment", request.getComment()));

        String action = keepSelf ? "加签" : "转办";
        notifier.send(tenantId, List.of(targetUserId), channelsOf(task), GovNotice.builder()
                .scene("NOTIFY")
                .title("审批" + action + "：" + nullToEmpty(task.getBusinessNo()))
                .body(operator + " 将「" + taskTitle(task) + "」"
                        + action + "给您。事由：" + nullToEmpty(request.getComment()))
                .level("INFO")
                .linkUrl(GovConstants.LINK_APPROVAL_TASKS + "/" + task.getId())
                .bizType(task.getBusinessType())
                .bizId(String.valueOf(task.getBusinessId()))
                .recipientName(targetName)
                .build());
    }

    /** 撤回：只有申请人本人（或租户管理员）可以撤回在途单据。 */
    @Transactional(rollbackFor = Exception.class)
    public void withdraw(Long tenantId, Long taskId, ApprovalActionRequest request, String operator) {
        Long actorId = SecurityUtils.currentUserId();
        GovApprovalTaskEntity task = requireTask(tenantId, taskId);
        if (!GovConstants.TASK_PENDING.equals(task.getStatus())) {
            throw new BizException(ErrorCode.OPERATION_NOT_ALLOWED,
                    "审批已结束（当前状态 " + task.getStatus() + "），无法撤回");
        }
        if (!task.getApplicantId().equals(actorId) && !SecurityUtils.isTenantAdmin()) {
            throw new BizException(ErrorCode.FORBIDDEN, "只有申请人本人可以撤回该审批");
        }
        LocalDateTime now = LocalDateTime.now();
        List<ApprovalNodeSnapshot> nodes = nodesOf(task);
        List<Long> pendingApprovers = pendingApproverIds(task.getId(), task.getCurrentStep());
        String comment = request == null ? null : request.getComment();

        writeRecord(task, task.getCurrentStep(), actorId, operator,
                GovConstants.ACTION_COMMENT, truncate("申请人撤回：" + nullToEmpty(comment), 512), now);
        govAudit.record(tenantId, AuditCategory.COMPLIANCE, "approval.withdrawn", operator,
                "APPROVAL_TASK", String.valueOf(task.getId()), task.getBusinessNo(),
                task.getBusinessType() + ":" + task.getBusinessId(),
                GovAudit.details("step", task.getCurrentStep(), "comment", comment));
        finish(task, nodes, GovConstants.TASK_CANCELLED, comment, operator, now);

        if (!pendingApprovers.isEmpty()) {
            notifier.send(tenantId, pendingApprovers, channelsOf(task), GovNotice.builder()
                    .scene("NOTIFY")
                    .title("审批已撤回：" + nullToEmpty(task.getBusinessNo()))
                    .body("申请人已撤回「" + taskTitle(task) + "」，无需继续处理。")
                    .level("INFO")
                    .linkUrl(GovConstants.LINK_APPROVAL_TASKS + "/" + task.getId())
                    .bizType(task.getBusinessType())
                    .bizId(String.valueOf(task.getBusinessId()))
                    .build());
        }
    }

    // ============================== 节点流转 ==============================

    /** 打开指定节点：生成待办、设置截止时间并通知审批人。节点无人时自动向后跳过。 */
    private void openStep(GovApprovalTaskEntity task, List<ApprovalNodeSnapshot> nodes, List<ApprovalStep> steps,
                          GovApprovalFlowEntity flow, int step, LocalDateTime now, String operator) {
        if (step > task.getTotalSteps()) {
            finish(task, nodes, GovConstants.TASK_APPROVED, "全部审批节点已通过", operator, now);
            return;
        }
        ApprovalNodeSnapshot node = nodeAt(nodes, step).orElse(null);
        List<Long> approvers = node == null ? List.of() : GovDirectory.nullSafe(node.getApproverIds());
        if (approvers.isEmpty()) {
            // 节点解析不到审批人（负责人离职、角色为空）：跳过而非卡死，全部跳过则由 finish 收尾
            if (node != null) {
                node.setOutcome("SKIPPED");
            }
            log.warn("审批节点无可用审批人，跳过 task={} step={}", task.getId(), step);
            openStep(task, nodes, steps, flow, step + 1, now, operator);
            return;
        }
        ApprovalStep definition = step <= steps.size() ? steps.get(step - 1) : null;
        int timeoutMinutes = timeoutMinutesOf(definition, flow);
        LocalDateTime dueAt = now.plusMinutes(timeoutMinutes);

        for (Long approverId : approvers) {
            upsertTodo(task, step, approverId, node.getApproveMode(), dueAt);
        }
        node.setDueAt(dueAt.toString());
        node.setOutcome(GovConstants.TASK_PENDING);
        task.setCurrentStep(step);
        task.setDueAt(dueAt);
        task.setApproverSnapshot(JsonUtils.toJson(nodes));
        taskMapper.update(null, new LambdaUpdateWrapper<GovApprovalTaskEntity>()
                .eq(GovApprovalTaskEntity::getId, task.getId())
                .eq(GovApprovalTaskEntity::getStatus, GovConstants.TASK_PENDING)
                .set(GovApprovalTaskEntity::getCurrentStep, step)
                .set(GovApprovalTaskEntity::getDueAt, dueAt)
                .set(GovApprovalTaskEntity::getApproverSnapshot, task.getApproverSnapshot()));

        notifier.send(task.getTenantId(), approvers, channelsOf(flow), GovNotice.builder()
                .scene("NOTIFY")
                .title("待您审批：" + nullToEmpty(task.getBusinessNo()))
                .body(taskSummary(task, step) + " 请在 " + dueAt + " 前处理，逾期将按流程配置自动处置。")
                .level("WARN")
                .linkUrl(GovConstants.LINK_APPROVAL_TASKS + "/" + task.getId())
                .bizType(task.getBusinessType())
                .bizId(String.valueOf(task.getBusinessId()))
                .variables(Map.of("deadline", dueAt.toString()))
                .build());
    }

    private void advance(GovApprovalTaskEntity task, List<ApprovalNodeSnapshot> nodes, List<ApprovalStep> steps,
                         GovApprovalFlowEntity flow, LocalDateTime now, String operator) {
        int next = (task.getCurrentStep() == null ? 1 : task.getCurrentStep()) + 1;
        if (next > task.getTotalSteps()) {
            finish(task, nodes, GovConstants.TASK_APPROVED, "全部审批节点已通过", operator, now);
            return;
        }
        openStep(task, nodes, steps, flow, next, now, operator);
    }

    /**
     * 终结实例。
     *
     * @return 是否由本次调用完成终结；false 表示实例已被其它线程/实例处理，调用方不应重复触发副作用
     */
    private boolean finish(GovApprovalTaskEntity task, List<ApprovalNodeSnapshot> nodes, String status,
                           String comment, String operator, LocalDateTime now) {
        for (ApprovalNodeSnapshot node : nodes) {
            if (GovConstants.TASK_PENDING.equals(node.getOutcome())) {
                node.setOutcome(status);
            }
        }
        String snapshot = JsonUtils.toJson(nodes);
        int rows = taskMapper.update(null, new LambdaUpdateWrapper<GovApprovalTaskEntity>()
                .eq(GovApprovalTaskEntity::getId, task.getId())
                .eq(GovApprovalTaskEntity::getStatus, GovConstants.TASK_PENDING)
                .set(GovApprovalTaskEntity::getStatus, status)
                .set(GovApprovalTaskEntity::getFinishedAt, now)
                .set(GovApprovalTaskEntity::getDueAt, null)
                .set(GovApprovalTaskEntity::getApproverSnapshot, snapshot));
        if (rows == 0) {
            log.warn("审批实例已被其它处理终结，跳过 task={} 期望状态=PENDING 目标状态={}", task.getId(), status);
            return false;
        }
        task.setStatus(status);
        task.setFinishedAt(now);
        task.setDueAt(null);
        task.setApproverSnapshot(snapshot);
        expireAllTodos(task.getId());

        boolean cancelled = GovConstants.TASK_CANCELLED.equals(status);
        boolean approved = GovConstants.TASK_APPROVED.equals(status);
        govAudit.record(task.getTenantId(), AuditCategory.COMPLIANCE,
                cancelled ? "approval.cancelled" : "approval.finished", operator,
                "APPROVAL_TASK", String.valueOf(task.getId()), task.getBusinessNo(),
                task.getBusinessType() + ":" + task.getBusinessId(),
                GovAudit.details("status", status, "comment", comment,
                        "steps", task.getTotalSteps(), "flowId", task.getFlowId()));
        eventPublisher.publish(IdentityEvent.of("approval." + status.toLowerCase(), task.getTenantId())
                .with("taskId", task.getId())
                .with("businessType", task.getBusinessType())
                .with("businessId", task.getBusinessId())
                .with("businessNo", task.getBusinessNo())
                .with("status", status)
                .with("comment", comment));

        if (cancelled) {
            dispatchCancelled(task, comment, operator);
        } else {
            dispatchCompleted(task, approved, comment, operator);
        }
        notifyApplicant(task, approved, cancelled, comment);
        return true;
    }

    // ============================== 超时处理 ==============================

    /**
     * 审批超时扫描。
     *
     * <p>处置方式取自节点的 {@code timeoutAction}，节点未配置时回落到审批流的 {@code timeout_action}：
     * REJECT 直接判超时驳回；ESCALATE 升级到下一节点重新计时（已是末级则退化为驳回）；
     * AUTO_APPROVE 视为通过并继续流转。三种都留下不可变的审批记录，放行人始终可追溯。</p>
     */
    @Scheduled(fixedDelayString = "${nexusiam.governance.approval.timeout-scan-ms:60000}", initialDelay = 45_000L)
    public int handleTimeouts() {
        Integer swept = lockSupport.callWithLock(LOCK_TIMEOUT_SWEEP, LOCK_TTL, () -> {
            LocalDateTime now = LocalDateTime.now();
            List<GovApprovalTaskEntity> overdue;
            try {
                overdue = taskMapper.selectOverdue(now, TIMEOUT_BATCH);
            } catch (Exception e) {
                log.error("扫描超时审批实例失败: {}", e.getMessage());
                return 0;
            }
            if (overdue.isEmpty()) {
                return 0;
            }
            int handled = 0;
            for (GovApprovalTaskEntity stale : overdue) {
                try {
                    // 定时任务线程没有 SecurityContext，业务回调里的租户校验与审计兜底都依赖 TenantContext
                    Boolean done = TenantContext.runAs(stale.getTenantId(), true, true,
                            () -> processTimeout(stale.getId(), now));
                    if (Boolean.TRUE.equals(done)) {
                        handled++;
                    }
                } catch (Exception e) {
                    log.error("处理超时审批实例失败 task={}: {}", stale.getId(), e.getMessage());
                }
            }
            log.info("审批超时处理完成 scanned={} handled={}", overdue.size(), handled);
            return handled;
        }, null);
        if (swept == null) {
            log.debug("其他节点正在处理审批超时，本次跳过");
            return 0;
        }
        return swept;
    }

    private boolean processTimeout(Long taskId, LocalDateTime now) {
        GovApprovalTaskEntity task = taskMapper.selectById(taskId);
        if (task == null || !GovConstants.TASK_PENDING.equals(task.getStatus())) {
            return false;
        }
        if (task.getDueAt() == null || task.getDueAt().isAfter(now)) {
            return false;
        }
        int step = task.getCurrentStep() == null ? 1 : task.getCurrentStep();
        List<ApprovalNodeSnapshot> nodes = nodesOf(task);
        GovApprovalFlowEntity flow = flowOf(task);
        ApprovalStep definition = stepDefinition(flow, step);
        String action = timeoutActionOf(definition, flow);

        switch (action) {
            case GovConstants.TIMEOUT_ESCALATE -> {
                if (step < task.getTotalSteps()) {
                    writeRecord(task, step, null, GovConstants.SYSTEM_OPERATOR, GovConstants.ACTION_TIMEOUT,
                            "第 " + step + " 级审批超时未处理，升级到下一级", now);
                    expireStepTodos(task.getId(), step);
                    nodeAt(nodes, step).ifPresent(node -> node.setOutcome(GovConstants.TASK_TIMEOUT));
                    govAudit.record(task.getTenantId(), AuditCategory.COMPLIANCE, "approval.escalated",
                            GovConstants.SYSTEM_OPERATOR, "APPROVAL_TASK", String.valueOf(task.getId()),
                            task.getBusinessNo(), task.getBusinessType() + ":" + task.getBusinessId(),
                            GovAudit.details("fromStep", step, "toStep", step + 1));
                    openStep(task, nodes, flowService.stepsOf(flow), flow, step + 1, now,
                            GovConstants.SYSTEM_OPERATOR);
                    return true;
                }
                return timeoutReject(task, nodes, step, now, "末级审批超时未处理，无更高级可升级");
            }
            case GovConstants.TIMEOUT_AUTO_APPROVE -> {
                writeRecord(task, step, null, GovConstants.SYSTEM_OPERATOR, GovConstants.ACTION_AUTO,
                        "第 " + step + " 级审批超时，按流程配置自动通过", now);
                expireStepTodos(task.getId(), step);
                nodeAt(nodes, step).ifPresent(node -> node.setOutcome("AUTO_APPROVED"));
                govAudit.record(task.getTenantId(), AuditCategory.COMPLIANCE, "approval.timeout_auto_approved",
                        GovConstants.SYSTEM_OPERATOR, "APPROVAL_TASK", String.valueOf(task.getId()),
                        task.getBusinessNo(), task.getBusinessType() + ":" + task.getBusinessId(),
                        GovAudit.details("step", step));
                advance(task, nodes, flowService.stepsOf(flow), flow, now, GovConstants.SYSTEM_OPERATOR);
                return true;
            }
            default -> {
                return timeoutReject(task, nodes, step, now, "第 " + step + " 级审批超时未处理");
            }
        }
    }

    private boolean timeoutReject(GovApprovalTaskEntity task, List<ApprovalNodeSnapshot> nodes, int step,
                                  LocalDateTime now, String reason) {
        writeRecord(task, step, null, GovConstants.SYSTEM_OPERATOR, GovConstants.ACTION_TIMEOUT, reason, now);
        nodeAt(nodes, step).ifPresent(node -> node.setOutcome(GovConstants.TASK_TIMEOUT));
        govAudit.record(task.getTenantId(), AuditCategory.COMPLIANCE, "approval.timeout",
                GovConstants.SYSTEM_OPERATOR, "APPROVAL_TASK", String.valueOf(task.getId()),
                task.getBusinessNo(), task.getBusinessType() + ":" + task.getBusinessId(),
                GovAudit.details("step", step, "reason", reason));
        return finish(task, nodes, GovConstants.TASK_TIMEOUT, reason, GovConstants.SYSTEM_OPERATOR, now);
    }

    // ============================== 查询 ==============================

    public PageResult<ApprovalTaskVO> page(Long tenantId, ApprovalTaskQuery query) {
        LambdaQueryWrapper<GovApprovalTaskEntity> wrapper = new LambdaQueryWrapper<GovApprovalTaskEntity>()
                .in(GovApprovalTaskEntity::getTenantId, GovTenants.readScope(tenantId))
                .eq(notBlank(query.getStatus()), GovApprovalTaskEntity::getStatus, upper(query.getStatus()))
                .eq(notBlank(query.getBusinessType()), GovApprovalTaskEntity::getBusinessType,
                        upper(query.getBusinessType()))
                .eq(query.getBusinessId() != null, GovApprovalTaskEntity::getBusinessId, query.getBusinessId())
                .eq(query.getFlowId() != null, GovApprovalTaskEntity::getFlowId, query.getFlowId())
                .eq(query.getApplicantId() != null, GovApprovalTaskEntity::getApplicantId, query.getApplicantId())
                .orderByDesc(GovApprovalTaskEntity::getId);
        if (Boolean.TRUE.equals(query.getOverdue())) {
            wrapper.eq(GovApprovalTaskEntity::getStatus, GovConstants.TASK_PENDING)
                    .isNotNull(GovApprovalTaskEntity::getDueAt)
                    .le(GovApprovalTaskEntity::getDueAt, LocalDateTime.now());
        }
        if (query.getApproverId() != null) {
            // approverId 是 Long，无注入风险；用子查询避免为一个过滤条件把整页查询改成手写 JOIN
            wrapper.inSql(GovApprovalTaskEntity::getId,
                    "SELECT task_id FROM nxi_approval_todo WHERE approver_id = " + query.getApproverId()
                            + " AND status = '" + GovConstants.TODO_PENDING + "'");
        }
        String keyword = query.getKeyword();
        if (keyword != null) {
            wrapper.like(GovApprovalTaskEntity::getBusinessNo, keyword);
        }
        IPage<GovApprovalTaskEntity> page = taskMapper.selectPage(
                Page.of(query.getPageNum(), query.getPageSize()), wrapper);
        List<ApprovalTaskVO> records = enrich(page.getRecords(), tenantId, false);
        return PageResult.of(records, page.getTotal(), page.getCurrent(), page.getSize());
    }

    public ApprovalTaskVO get(Long tenantId, Long taskId) {
        GovApprovalTaskEntity task = requireTask(tenantId, taskId);
        List<ApprovalTaskVO> enriched = enrich(List.of(task), tenantId, true);
        return enriched.get(0);
    }

    /**
     * 业务单据对应的最新审批实例，供业务方回查审批进度。
     *
     * <p>{@code tenantId} 传业务行自己的租户（工单的 {@code tenantId}），与 {@code start} 落库时同值；
     * 这里放宽到 {@code readScope} 而非精确相等，以与 {@code requireTask} 同一口径，
     * 否则会出现此处查得到、下一步 withdraw 却报「审批实例不存在」。</p>
     */
    public Optional<GovApprovalTaskEntity> latestOf(Long tenantId, String businessType, Long businessId) {
        return Optional.ofNullable(taskMapper.selectLatestByBusiness(businessType, businessId,
                GovTenants.readScope(tenantId)));
    }

    public List<ApprovalRecordVO> records(Long tenantId, Long taskId) {
        requireTask(tenantId, taskId);
        List<GovApprovalRecordEntity> records = recordMapper.selectList(
                new LambdaQueryWrapper<GovApprovalRecordEntity>()
                        .eq(GovApprovalRecordEntity::getTaskId, taskId)
                        .orderByAsc(GovApprovalRecordEntity::getStep)
                        .orderByAsc(GovApprovalRecordEntity::getId));
        return records.stream().map(ApprovalRecordVO::from).toList();
    }

    public PageResult<ApprovalTodoVO> myTodos(Long tenantId, Long approverId, ApprovalTodoQuery query) {
        String status = query.getStatus() == null || query.getStatus().isBlank()
                ? GovConstants.TODO_PENDING : upper(query.getStatus());
        IPage<GovApprovalTodoEntity> page = todoMapper.selectTodoPage(
                Page.of(query.getPageNum(), query.getPageSize()),
                GovTenants.nullToPlatform(tenantId), approverId, status,
                upper(query.getBusinessType()), query.getOverdue(), LocalDateTime.now(), query.getKeyword());
        List<GovApprovalTodoEntity> todos = page.getRecords();
        if (todos.isEmpty()) {
            return PageResult.of(List.of(), page.getTotal(), page.getCurrent(), page.getSize());
        }
        Set<Long> taskIds = new LinkedHashSet<>();
        todos.forEach(todo -> taskIds.add(todo.getTaskId()));
        Map<Long, GovApprovalTaskEntity> tasks = new LinkedHashMap<>();
        taskMapper.selectBatchIds(taskIds).forEach(task -> tasks.put(task.getId(), task));
        Map<Long, String> userNames = directory.userNames(tenantId, applicantIds(tasks.values()));
        Map<Long, String> flowNames = flowNames(tasks.values());

        List<ApprovalTodoVO> records = new ArrayList<>(todos.size());
        for (GovApprovalTodoEntity todo : todos) {
            ApprovalTodoVO vo = ApprovalTodoVO.from(todo);
            GovApprovalTaskEntity task = tasks.get(todo.getTaskId());
            if (task != null) {
                vo.setBusinessType(task.getBusinessType());
                vo.setBusinessId(task.getBusinessId());
                vo.setBusinessNo(task.getBusinessNo());
                vo.setApplicantId(task.getApplicantId());
                vo.setApplicantName(userNames.get(task.getApplicantId()));
                vo.setTaskStatus(task.getStatus());
                vo.setTitle(taskTitle(task));
                vo.setSummary(taskSummary(task, todo.getStep()));
                vo.setLinkUrl(GovConstants.LINK_APPROVAL_TASKS + "/" + task.getId());
                GovApprovalFlowEntity flow = task.getFlowId() == null ? null : flowMapper.selectById(task.getFlowId());
                vo.setStepName(stepName(flow, todo.getStep(), flowNames));
            }
            records.add(vo);
        }
        return PageResult.of(records, page.getTotal(), page.getCurrent(), page.getSize());
    }

    public long myTodoCount(Long tenantId, Long approverId) {
        return todoMapper.countPendingByApprover(GovTenants.nullToPlatform(tenantId), approverId);
    }

    /** 列表/详情的公共回填：申请人姓名、流程名、当前节点待办人、节点快照、审批轨迹。 */
    private List<ApprovalTaskVO> enrich(List<GovApprovalTaskEntity> tasks, Long tenantId, boolean withRecords) {
        if (tasks.isEmpty()) {
            return List.of();
        }
        Set<Long> applicantIds = applicantIds(tasks);
        Map<Long, String> userNames = directory.userNames(tenantId, applicantIds);
        Map<Long, String> flowNames = flowNames(tasks);
        LocalDateTime now = LocalDateTime.now();

        List<ApprovalTaskVO> result = new ArrayList<>(tasks.size());
        for (GovApprovalTaskEntity task : tasks) {
            ApprovalTaskVO vo = ApprovalTaskVO.from(task);
            vo.setApplicantName(userNames.get(task.getApplicantId()));
            GovApprovalFlowEntity flow = task.getFlowId() == null ? null : flowMapper.selectById(task.getFlowId());
            vo.setFlowName(flow == null ? null : flow.getName());
            List<ApprovalNodeSnapshot> nodes = nodesOf(task);
            vo.setNodes(nodes);
            nodeAt(nodes, task.getCurrentStep()).ifPresent(node -> vo.setCurrentStepName(node.getName()));
            if (GovConstants.TASK_PENDING.equals(task.getStatus())) {
                List<GovApprovalTodoEntity> pending = todoMapper.selectList(
                        new LambdaQueryWrapper<GovApprovalTodoEntity>()
                                .eq(GovApprovalTodoEntity::getTaskId, task.getId())
                                .eq(GovApprovalTodoEntity::getStep, task.getCurrentStep())
                                .eq(GovApprovalTodoEntity::getStatus, GovConstants.TODO_PENDING));
                List<Long> ids = pending.stream().map(GovApprovalTodoEntity::getApproverId).distinct().toList();
                vo.setPendingApproverIds(ids);
                Map<Long, String> approverNames = directory.userNames(tenantId, ids);
                vo.setPendingApproverNames(ids.stream()
                        .map(id -> approverNames.getOrDefault(id, String.valueOf(id))).toList());
                vo.setApproveMode(pending.isEmpty() ? null : pending.get(0).getApproveMode());
                vo.setOverdue(task.getDueAt() != null && !task.getDueAt().isAfter(now));
            }
            if (withRecords) {
                List<ApprovalRecordVO> records = records(tenantId, task.getId());
                Map<Integer, String> stepNames = new LinkedHashMap<>();
                nodes.forEach(node -> stepNames.put(node.getStep(), node.getName()));
                records.forEach(record -> record.setStepName(stepNames.get(record.getStep())));
                vo.setRecords(records);
            }
            result.add(vo);
        }
        return result;
    }

    // ============================== 业务回调分派 ==============================

    private void dispatchCompleted(GovApprovalTaskEntity task, boolean approved, String comment, String operator) {
        findHandler(task.getBusinessType()).ifPresentOrElse(handler -> {
            try {
                handler.onCompleted(task.getTenantId(), task, approved, comment, operator);
            } catch (Exception e) {
                // 处理器契约要求自行消化异常；确实抛出时只记审计，不回滚审批结果
                log.error("审批业务回调失败 businessType={} taskId={}: {}",
                        task.getBusinessType(), task.getId(), e.getMessage(), e);
                govAudit.failure(task.getTenantId(), AuditCategory.COMPLIANCE, "approval.callback_failed",
                        operator, "APPROVAL_TASK", String.valueOf(task.getId()), task.getBusinessNo(),
                        task.getBusinessType() + ":" + task.getBusinessId(),
                        GovAudit.details("approved", approved), e.getClass().getSimpleName(), e.getMessage());
            }
        }, () -> log.warn("未找到审批业务处理器 businessType={} taskId={}", task.getBusinessType(), task.getId()));
    }

    private void dispatchCancelled(GovApprovalTaskEntity task, String comment, String operator) {
        findHandler(task.getBusinessType()).ifPresentOrElse(handler -> {
            try {
                handler.onCancelled(task.getTenantId(), task, comment, operator);
            } catch (Exception e) {
                log.error("审批撤回回调失败 businessType={} taskId={}: {}",
                        task.getBusinessType(), task.getId(), e.getMessage(), e);
                govAudit.failure(task.getTenantId(), AuditCategory.COMPLIANCE, "approval.callback_failed",
                        operator, "APPROVAL_TASK", String.valueOf(task.getId()), task.getBusinessNo(),
                        task.getBusinessType() + ":" + task.getBusinessId(),
                        GovAudit.details("cancelled", true), e.getClass().getSimpleName(), e.getMessage());
            }
        }, () -> log.warn("未找到审批业务处理器 businessType={} taskId={}", task.getBusinessType(), task.getId()));
    }

    private Optional<ApprovalBusinessHandler> findHandler(String businessType) {
        return businessHandlers.stream()
                .filter(handler -> handler.businessType() != null && handler.businessType().equals(businessType))
                .findFirst();
    }

    // ============================== 内部工具 ==============================

    private GovApprovalTaskEntity requireTask(Long tenantId, Long taskId) {
        GovApprovalTaskEntity task = taskId == null ? null : taskMapper.selectOne(
                new LambdaQueryWrapper<GovApprovalTaskEntity>()
                        .eq(GovApprovalTaskEntity::getId, taskId)
                        .in(GovApprovalTaskEntity::getTenantId, GovTenants.readScope(tenantId))
                        .last("LIMIT 1"));
        if (task == null) {
            throw new BizException(ErrorCode.NOT_FOUND, "审批实例不存在: " + taskId);
        }
        return task;
    }

    private GovApprovalTaskEntity requirePending(Long tenantId, Long taskId) {
        GovApprovalTaskEntity task = requireTask(tenantId, taskId);
        if (!GovConstants.TASK_PENDING.equals(task.getStatus())) {
            throw new BizException(ErrorCode.OPERATION_NOT_ALLOWED,
                    "审批已结束（当前状态 " + task.getStatus() + "），不能再处理");
        }
        return task;
    }

    /** 职责分离：申请人不得审批自己发起的单据，与内置策略 BUILTIN_SOD_SELF_APPROVAL_DENY 一致。 */
    private void requireNotApplicant(GovApprovalTaskEntity task, Long approverId) {
        if (approverId != null && approverId.equals(task.getApplicantId())) {
            govAudit.denied(task.getTenantId(), AuditCategory.COMPLIANCE, "approval.denied",
                    String.valueOf(approverId), "APPROVAL_TASK", String.valueOf(task.getId()),
                    task.getBusinessNo(), task.getBusinessType() + ":" + task.getBusinessId(),
                    GovAudit.details("reason", "self_approval"), "SEPARATION_OF_DUTY",
                    "申请人不能审批自己发起的申请");
            throw new BizException(ErrorCode.SEPARATION_OF_DUTY, "申请人不能审批自己发起的申请");
        }
    }

    private GovApprovalTodoEntity requirePendingTodo(GovApprovalTaskEntity task, Long approverId) {
        GovApprovalTodoEntity todo = todoMapper.selectOne(new LambdaQueryWrapper<GovApprovalTodoEntity>()
                .eq(GovApprovalTodoEntity::getTaskId, task.getId())
                .eq(GovApprovalTodoEntity::getStep, task.getCurrentStep())
                .eq(GovApprovalTodoEntity::getApproverId, approverId)
                .eq(GovApprovalTodoEntity::getStatus, GovConstants.TODO_PENDING)
                .last("LIMIT 1"));
        if (todo == null) {
            throw new BizException(ErrorCode.FORBIDDEN, "当前节点没有分配给您的待办，或该待办已被处理");
        }
        return todo;
    }

    private List<Long> pendingApproverIds(Long taskId, Integer step) {
        return todoMapper.selectList(new LambdaQueryWrapper<GovApprovalTodoEntity>()
                        .eq(GovApprovalTodoEntity::getTaskId, taskId)
                        .eq(GovApprovalTodoEntity::getStep, step)
                        .eq(GovApprovalTodoEntity::getStatus, GovConstants.TODO_PENDING))
                .stream().map(GovApprovalTodoEntity::getApproverId).distinct().toList();
    }

    /**
     * 插入待办。唯一键 {@code (task_id, step, approver_id)} 决定同一人同一节点只能有一条：
     * 加签给已在节点中的人、或转办给曾被加签进来的人，都复用原待办而不是报错。
     */
    private void upsertTodo(GovApprovalTaskEntity task, Integer step, Long approverId, String approveMode,
                            LocalDateTime dueAt) {
        GovApprovalTodoEntity existing = todoMapper.selectOne(new LambdaQueryWrapper<GovApprovalTodoEntity>()
                .eq(GovApprovalTodoEntity::getTaskId, task.getId())
                .eq(GovApprovalTodoEntity::getStep, step)
                .eq(GovApprovalTodoEntity::getApproverId, approverId)
                .last("LIMIT 1"));
        if (existing != null) {
            if (GovConstants.TODO_PENDING.equals(existing.getStatus())) {
                return;
            }
            todoMapper.update(null, new LambdaUpdateWrapper<GovApprovalTodoEntity>()
                    .eq(GovApprovalTodoEntity::getId, existing.getId())
                    .set(GovApprovalTodoEntity::getStatus, GovConstants.TODO_PENDING)
                    .set(GovApprovalTodoEntity::getActedAt, null)
                    .set(GovApprovalTodoEntity::getDueAt, dueAt));
            return;
        }
        GovApprovalTodoEntity todo = GovApprovalTodoEntity.builder()
                .tenantId(task.getTenantId())
                .taskId(task.getId())
                .step(step)
                .approverId(approverId)
                .approveMode(approveMode == null ? GovConstants.MODE_ANY : approveMode)
                .status(GovConstants.TODO_PENDING)
                .dueAt(dueAt)
                .build();
        try {
            todoMapper.insert(todo);
        } catch (DuplicateKeyException e) {
            log.debug("待办已存在，忽略重复插入 task={} step={} approver={}", task.getId(), step, approverId);
        }
    }

    private void markTodo(GovApprovalTodoEntity todo, String status, LocalDateTime actedAt) {
        todoMapper.update(null, new LambdaUpdateWrapper<GovApprovalTodoEntity>()
                .eq(GovApprovalTodoEntity::getId, todo.getId())
                .set(GovApprovalTodoEntity::getStatus, status)
                .set(GovApprovalTodoEntity::getActedAt, actedAt));
        todo.setStatus(status);
        todo.setActedAt(actedAt);
    }

    private void expireStepTodos(Long taskId, Integer step) {
        todoMapper.update(null, new LambdaUpdateWrapper<GovApprovalTodoEntity>()
                .eq(GovApprovalTodoEntity::getTaskId, taskId)
                .eq(GovApprovalTodoEntity::getStep, step)
                .eq(GovApprovalTodoEntity::getStatus, GovConstants.TODO_PENDING)
                .set(GovApprovalTodoEntity::getStatus, GovConstants.TODO_EXPIRED)
                .set(GovApprovalTodoEntity::getActedAt, LocalDateTime.now()));
    }

    private void expireAllTodos(Long taskId) {
        todoMapper.update(null, new LambdaUpdateWrapper<GovApprovalTodoEntity>()
                .eq(GovApprovalTodoEntity::getTaskId, taskId)
                .eq(GovApprovalTodoEntity::getStatus, GovConstants.TODO_PENDING)
                .set(GovApprovalTodoEntity::getStatus, GovConstants.TODO_EXPIRED)
                .set(GovApprovalTodoEntity::getActedAt, LocalDateTime.now()));
    }

    private void writeRecord(GovApprovalTaskEntity task, Integer step, Long approverId, String approverName,
                             String action, String comment, LocalDateTime actedAt) {
        recordMapper.insert(GovApprovalRecordEntity.builder()
                .tenantId(task.getTenantId())
                .taskId(task.getId())
                .step(step == null ? 1 : step)
                .approverId(approverId)
                .approverName(truncate(approverName, 128))
                .action(action)
                .comment(truncate(comment, 512))
                .actedAt(actedAt)
                .build());
    }

    private void persistNodes(GovApprovalTaskEntity task, List<ApprovalNodeSnapshot> nodes) {
        String snapshot = JsonUtils.toJson(nodes);
        task.setApproverSnapshot(snapshot);
        taskMapper.update(null, new LambdaUpdateWrapper<GovApprovalTaskEntity>()
                .eq(GovApprovalTaskEntity::getId, task.getId())
                .set(GovApprovalTaskEntity::getApproverSnapshot, snapshot));
    }

    private void notifyApplicant(GovApprovalTaskEntity task, boolean approved, boolean cancelled, String comment) {
        if (task.getApplicantId() == null) {
            return;
        }
        String state = cancelled ? "已撤回" : approved ? "已通过" : "未通过";
        notifier.send(task.getTenantId(), List.of(task.getApplicantId()), channelsOf(task), GovNotice.builder()
                .scene("NOTIFY")
                .title("审批" + state + "：" + nullToEmpty(task.getBusinessNo()))
                .body("您提交的「" + taskTitle(task) + "」" + state + "。"
                        + (comment == null || comment.isBlank() ? "" : "审批说明：" + comment))
                .level(approved ? "SUCCESS" : cancelled ? "INFO" : "ERROR")
                .linkUrl(GovConstants.LINK_APPROVAL_TASKS + "/" + task.getId())
                .bizType(task.getBusinessType())
                .bizId(String.valueOf(task.getBusinessId()))
                .recipientName(directory.userName(task.getTenantId(), task.getApplicantId()))
                .build());
    }

    private List<ApprovalNodeSnapshot> nodesOf(GovApprovalTaskEntity task) {
        List<ApprovalNodeSnapshot> nodes = JsonUtils.parse(task.getApproverSnapshot(), NODE_LIST);
        return nodes == null ? new ArrayList<>() : new ArrayList<>(nodes);
    }

    private static Optional<ApprovalNodeSnapshot> nodeAt(List<ApprovalNodeSnapshot> nodes, Integer step) {
        if (nodes == null || step == null || step < 1 || step > nodes.size()) {
            return Optional.empty();
        }
        return Optional.ofNullable(nodes.get(step - 1));
    }

    private GovApprovalFlowEntity flowOf(GovApprovalTaskEntity task) {
        return task.getFlowId() == null ? null : flowMapper.selectById(task.getFlowId());
    }

    private ApprovalStep stepDefinition(GovApprovalFlowEntity flow, int step) {
        if (flow == null) {
            return null;
        }
        List<ApprovalStep> steps = flowService.stepsOf(flow);
        return step >= 1 && step <= steps.size() ? steps.get(step - 1) : null;
    }

    private static int timeoutMinutesOf(ApprovalStep step, GovApprovalFlowEntity flow) {
        if (step != null && step.getTimeoutMinutes() != null && step.getTimeoutMinutes() > 0) {
            return step.getTimeoutMinutes();
        }
        if (flow != null && flow.getTimeoutMinutes() != null && flow.getTimeoutMinutes() > 0) {
            return flow.getTimeoutMinutes();
        }
        return 1440;
    }

    private static String timeoutActionOf(ApprovalStep step, GovApprovalFlowEntity flow) {
        if (step != null && notBlank(step.getTimeoutAction())) {
            return upper(step.getTimeoutAction());
        }
        if (flow != null && notBlank(flow.getTimeoutAction())) {
            return upper(flow.getTimeoutAction());
        }
        return GovConstants.TIMEOUT_REJECT;
    }

    private String channelsOf(GovApprovalTaskEntity task) {
        return channelsOf(flowOf(task));
    }

    private static String channelsOf(GovApprovalFlowEntity flow) {
        return flow == null || flow.getNotifyChannels() == null ? GovConstants.CHANNEL_INBOX
                : flow.getNotifyChannels();
    }

    private String taskTitle(GovApprovalTaskEntity task) {
        return businessLabel(task.getBusinessType()) + " " + nullToEmpty(task.getBusinessNo());
    }

    private String taskSummary(GovApprovalTaskEntity task, Integer step) {
        String applicant = directory.userName(task.getTenantId(), task.getApplicantId());
        return (applicant == null ? "申请人" : applicant) + " 提交的" + businessLabel(task.getBusinessType())
                + "（单号 " + nullToEmpty(task.getBusinessNo()) + "）等待您在第 "
                + step + "/" + task.getTotalSteps() + " 级审批。";
    }

    private String stepName(GovApprovalFlowEntity flow, Integer step, Map<Long, String> flowNames) {
        ApprovalStep definition = flow == null ? null : stepDefinition(flow, step == null ? 0 : step);
        if (definition != null && notBlank(definition.getName())) {
            return definition.getName();
        }
        return flow == null ? null : flowNames.get(flow.getId());
    }

    private static String businessLabel(String businessType) {
        if (businessType == null) {
            return "审批";
        }
        return switch (businessType) {
            case GovConstants.BIZ_TEMP_PERMISSION -> "临时权限申请";
            case GovConstants.BIZ_ACCESS_REVIEW -> "访问审查";
            case GovConstants.BIZ_ROLE_CHANGE -> "角色变更申请";
            default -> businessType;
        };
    }

    private Map<Long, GovApprovalFlowEntity> flowsOf(Collection<GovApprovalTaskEntity> tasks) {
        Set<Long> flowIds = new LinkedHashSet<>();
        tasks.forEach(task -> {
            if (task.getFlowId() != null) {
                flowIds.add(task.getFlowId());
            }
        });
        if (flowIds.isEmpty()) {
            return Map.of();
        }
        Map<Long, GovApprovalFlowEntity> flows = new LinkedHashMap<>();
        flowMapper.selectBatchIds(flowIds).forEach(flow -> flows.put(flow.getId(), flow));
        return flows;
    }

    /** flowId → 流程名。审批节点自己没配名字时，stepName 用它兜底。 */
    private Map<Long, String> flowNames(Collection<GovApprovalTaskEntity> tasks) {
        Map<Long, String> names = new LinkedHashMap<>();
        flowsOf(tasks).forEach((flowId, flow) -> names.put(flowId, flow.getName()));
        return names;
    }

    private static Set<Long> applicantIds(Collection<GovApprovalTaskEntity> tasks) {
        Set<Long> ids = new LinkedHashSet<>();
        tasks.forEach(task -> {
            if (task.getApplicantId() != null) {
                ids.add(task.getApplicantId());
            }
        });
        return ids;
    }

    private static List<Long> limit(List<Long> approvers) {
        if (approvers == null) {
            return List.of();
        }
        if (approvers.size() <= MAX_TODOS_PER_STEP) {
            return approvers;
        }
        log.warn("审批节点解析出 {} 个审批人，截断到 {} 个，请收窄节点的审批人范围",
                approvers.size(), MAX_TODOS_PER_STEP);
        return new ArrayList<>(approvers.subList(0, MAX_TODOS_PER_STEP));
    }

    private static boolean notBlank(String value) {
        return value != null && !value.isBlank();
    }

    private static String upper(String value) {
        return value == null ? null : value.trim().toUpperCase();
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
