package com.nexusiam.governance.service;

import com.baomidou.mybatisplus.core.conditions.query.LambdaQueryWrapper;
import com.baomidou.mybatisplus.core.metadata.IPage;
import com.baomidou.mybatisplus.extension.plugins.pagination.Page;
import com.nexusiam.audit.AuditCategory;
import com.nexusiam.authz.entity.PermissionEntity;
import com.nexusiam.authz.entity.RoleEntity;
import com.nexusiam.authz.service.PermissionService;
import com.nexusiam.authz.service.RoleService;
import com.nexusiam.authz.support.AppScopes;
import com.nexusiam.authz.support.SubjectTypes;
import com.nexusiam.common.api.BizException;
import com.nexusiam.common.api.ErrorCode;
import com.nexusiam.common.api.PageResult;
import com.nexusiam.common.event.IdentityEvent;
import com.nexusiam.common.event.IdentityEventPublisher;
import com.nexusiam.common.event.IdentityEvents;
import com.nexusiam.common.security.SecurityUtils;
import com.nexusiam.common.util.CodecUtils;
import com.nexusiam.governance.dto.ApprovalActionRequest;
import com.nexusiam.governance.dto.ApprovalMatchContext;
import com.nexusiam.governance.dto.TempPermissionQuery;
import com.nexusiam.governance.dto.TempPermissionRenewRequest;
import com.nexusiam.governance.dto.TempPermissionRequest;
import com.nexusiam.governance.entity.GovApprovalFlowEntity;
import com.nexusiam.governance.entity.GovApprovalTaskEntity;
import com.nexusiam.governance.entity.TempPermissionEntity;
import com.nexusiam.governance.mapper.GovApprovalFlowMapper;
import com.nexusiam.governance.mapper.TempPermissionMapper;
import com.nexusiam.governance.support.GovAudit;
import com.nexusiam.governance.support.GovConstants;
import com.nexusiam.governance.support.GovNotice;
import com.nexusiam.governance.support.GovTenants;
import com.nexusiam.governance.vo.TempPermissionVO;
import com.nexusiam.identity.principal.UserPrincipal;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.dao.DuplicateKeyException;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Propagation;
import org.springframework.transaction.annotation.Transactional;

import java.time.Duration;
import java.time.LocalDateTime;
import java.time.format.DateTimeFormatter;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;

/**
 * 临时权限（JIT 时限授权）工单的受理、审批联动与回收。
 *
 * <p>本服务只负责工单层：校验申请、落库、把审批交给 {@link ApprovalTaskService}、
 * 把已批准的工单交给 {@link GovActivationService} 落成真实授权、到期时收回。
 * 多级审批、自动通过、超时升级全部在审批引擎里，此处不重复实现。</p>
 *
 * <p><b>事务边界。</b>{@code apply} 刻意不加 {@code @Transactional}：审批引擎命中自动通过规则时
 * 会在 {@code start} 的同一事务里同步回调 {@link JitApprovalHandler}，而回调里的授权落地跑在
 * {@code REQUIRES_NEW} 事务中，读不到尚未提交的工单行。工单必须先独立提交，审批才能发起。</p>
 */
@Slf4j
@Service
@RequiredArgsConstructor
public class TempPermissionService {

    /** 审计的目标类型，与 {@code nxi_audit_log.target_type} 的既有取值风格一致（大写下划线）。 */
    private static final String TARGET_TYPE = "TEMP_PERMISSION";

    /** 工单号前缀。同时作为 RESOURCE 型策略编码 {@code JIT-<ticketNo>} 的主体，必须短。 */
    private static final String TICKET_PREFIX = "TP";

    private static final DateTimeFormatter TICKET_STAMP = DateTimeFormatter.ofPattern("yyyyMMddHHmmss");

    /** 工单号唯一键冲突时的重试次数：秒级时间戳 + 8 位随机字符，正常情况下不会冲突。 */
    private static final int TICKET_NO_ATTEMPTS = 3;

    /** 申请理由 / 续期理由的列宽上限。 */
    private static final int REASON_MAX = 512;

    /** 撤销原因的列宽上限。 */
    private static final int REVOKE_REASON_MAX = 255;

    /** 代他人 / 用户组 / 服务账号 / Agent 申请 JIT 权限所需的管理权限点。自助申请不需要它。 */
    private static final String PERM_APPLY_FOR_OTHERS = "temp-perm:write";

    private final TempPermissionMapper mapper;
    private final GovApprovalFlowMapper flowMapper;
    private final ApprovalTaskService approvalTaskService;
    private final GovActivationService activationService;
    private final GovDirectory directory;
    private final GovNotifier notifier;
    private final GovAudit govAudit;
    private final RoleService roleService;
    private final PermissionService permissionService;
    private final IdentityEventPublisher eventPublisher;

    // ============================== 受理 ==============================

    /**
     * 申请入口（控制台侧）：先按「为自己申请还是替他人申请」定租户，再落到
     * {@link #apply(Long, TempPermissionRequest, String)}。
     *
     * <p><b>为自己申请必须落在归属租户。</b>平台管理员切到租户 B 期间，"/my" 按归属租户 A 列出工单，
     * 新申请若写进 B，提交成功后列表里没有它；且工单会带着 B 的租户 id 与 A 的用户 id 落地授权，
     * 而 B 里没有这个用户。代他人申请继续用生效租户：那是管理动作，目标主体也在目标租户里。</p>
     *
     * <p><b>代他人申请要求 {@code temp-perm:write}。</b>为支持全员自助申请，
     * {@code ApiAccessRules} 把整个 {@code POST /api/v1/temp-permissions} 登记为自助放行，
     * 过滤链无法约束「替谁申请」，该校验只能落在这里。</p>
     */
    public TempPermissionVO applyForActor(TempPermissionRequest request, String operator) {
        if (request == null) {
            throw new BizException(ErrorCode.BAD_REQUEST, "临时权限申请不能为空");
        }
        boolean self = isSelfSubject(request, SecurityUtils.requirePrincipal());
        if (!self) {
            // 缺这一句则任何登录用户都能替他人 / 用户组 / 服务账号 / Agent 建单。
            // 命中自动通过规则的单据会在本次调用内同步落地授权，构成不经人工审批的提权路径。
            // 与 NhiDelegationService 的自助升级同一处理方式。
            SecurityUtils.requirePermission(PERM_APPLY_FOR_OTHERS);
        }
        return apply(self ? SecurityUtils.homeTenantId() : SecurityUtils.currentTenantId(), request, operator);
    }

    /**
     * 被授权主体是不是登录本人。租户归属与代客权限闸门共用这一个判定，
     * 否则「按自助落归属租户」与「按管理动作要权限」会对同一次请求给出不同答案。
     */
    private static boolean isSelfSubject(TempPermissionRequest request, UserPrincipal principal) {
        // 必须 trim：SubjectTypes.normalize 会 trim + 转大写，不 trim 时 " user " 会被判成
        // 「替他人申请」→ 按生效租户建单，随后在建单校验里变成「目标用户不存在」
        String subjectType = request.getSubjectType() == null ? SubjectTypes.USER : request.getSubjectType().trim();
        Long subjectId = request.getSubjectId();
        return SubjectTypes.USER.equalsIgnoreCase(subjectType)
                && (subjectId == null || subjectId.equals(principal.getId()));
    }

    /**
     * 受理一次 JIT 申请并发起审批。
     *
     * <p>返回的工单可能已经不是 PENDING：命中自动通过规则时审批引擎会在本次调用内同步走完
     * 通过 → 落地，因此返回值一律重新从库里读，不假定状态。</p>
     */
    public TempPermissionVO apply(Long tenantId, TempPermissionRequest request, String operator) {
        long tenant = GovTenants.nullToPlatform(tenantId);
        UserPrincipal principal = SecurityUtils.requirePrincipal();
        LocalDateTime now = LocalDateTime.now();

        TempPermissionEntity ticket = buildTicket(tenant, request, principal, now);
        validateTarget(tenant, ticket, now);
        insertWithNewTicketNo(ticket);

        govAudit.record(tenant, AuditCategory.COMPLIANCE, "temp_permission.applied", operator,
                TARGET_TYPE, String.valueOf(ticket.getId()), ticket.getTicketNo(),
                auditResource(ticket),
                GovAudit.details("grantType", ticket.getGrantType(), "subjectType", ticket.getSubjectType(),
                        "subjectId", ticket.getSubjectId(), "roleId", ticket.getRoleId(),
                        "permissionId", ticket.getPermissionId(), "resource", ticket.getResource(),
                        "action", ticket.getAction(), "durationMinutes", ticket.getDurationMinutes(),
                        "effectiveAt", ticket.getEffectiveAt(), "expireAt", ticket.getExpireAt(),
                        "riskLevel", ticket.getRiskLevel(), "reason", ticket.getReason()));

        publishTicketEvent("temp_permission.applied", tenant, ticket, null);

        try {
            startApproval(ticket, operator);
        } catch (RuntimeException e) {
            // 审批没发起来就不能留下孤儿工单：它永远不会被回收，也不会有人审批
            mapper.deleteById(ticket.getId());
            govAudit.failure(tenant, AuditCategory.COMPLIANCE, "temp_permission.applied", operator,
                    TARGET_TYPE, String.valueOf(ticket.getId()), ticket.getTicketNo(), auditResource(ticket),
                    GovAudit.details("reason", ticket.getReason()), e.getClass().getSimpleName(), e.getMessage());
            throw e;
        }
        return detail(tenant, ticket.getId());
    }

    /**
     * 自助续期：按主键定位，再用工单自身的租户做归属校验。
     *
     * <p><b>不能用调用方的当前租户去查这张工单。</b>平台管理员切到租户 B 期间，"/my" 按归属租户 A
     * 列出工单，行内续期若按 B 查就会报「工单不存在」。</p>
     *
     * <p><b>也不能一律限定为归属租户。</b>续期同时承担租户管理员的兜底语义，限定后平台管理员
     * 无法续期目标租户的工单。因此先按 id 取实体、再校验归属：
     * {@link SecurityUtils#requireHomeTenantOrAdmin} 对平台管理员豁免，管理能力保留；
     * 跨租户一律视为不存在（404）：在自增主键上返回 403 会泄露该 id 在其他租户中存在。</p>
     */
    public TempPermissionVO renewAsSubject(Long id, TempPermissionRenewRequest request, String operator) {
        TempPermissionEntity origin = requireExistingTicket(id);
        SecurityUtils.requireHomeTenantOrAdmin(origin.getTenantId());
        return renew(origin.getTenantId(), id, request, operator);
    }

    /** 自助撤回：选址方式与 {@link #renewAsSubject} 一致，先按 id 定位再校验归属。 */
    public void withdrawAsSubject(Long id, String comment, String operator) {
        TempPermissionEntity ticket = requireExistingTicket(id);
        SecurityUtils.requireHomeTenantOrAdmin(ticket.getTenantId());
        withdraw(ticket.getTenantId(), id, comment, operator);
    }

    /**
     * 续期：另开一张工单重新走审批，不修改原工单的到期时刻。
     *
     * <p>每一次延长在审计里都是一条独立记录（延长时长、审批人、理由），而非只留最后结果。
     * 新工单的生效时刻接在原工单到期时刻上，审批期间授权不中断；原工单在新授权落地后由
     * {@link #markSuperseded} 收口，否则同一份授权会有两张 ACTIVE 工单，
     * 先到期的那张回收时会把续期后的权限一并回收。</p>
     */
    public TempPermissionVO renew(Long tenantId, Long id, TempPermissionRenewRequest request, String operator) {
        long tenant = GovTenants.nullToPlatform(tenantId);
        TempPermissionEntity origin = requireTicket(tenant, id);
        if (!GovConstants.TEMP_ACTIVE.equals(origin.getStatus())
                && !GovConstants.TEMP_APPROVED.equals(origin.getStatus())) {
            throw new BizException(ErrorCode.OPERATION_NOT_ALLOWED,
                    "只有已生效或已批准的临时授权可以续期，当前状态 " + origin.getStatus());
        }
        Long actorId = SecurityUtils.currentUserId();
        if (!isSelf(origin, actorId) && !SecurityUtils.isTenantAdmin()) {
            throw new BizException(ErrorCode.FORBIDDEN, "只有被授权主体本人或申请人可以发起续期");
        }
        if (origin.getExpireAt() == null) {
            throw new BizException(ErrorCode.OPERATION_NOT_ALLOWED, "原工单没有到期时间，无法续期，请重新申请");
        }

        LocalDateTime now = LocalDateTime.now();
        // 已过期但尚未被清扫的工单，续期窗口只能从现在开始，不能向前接
        LocalDateTime start = origin.getExpireAt().isAfter(now) ? origin.getExpireAt() : now;
        int additional = request.getAdditionalMinutes();

        TempPermissionEntity ticket = TempPermissionEntity.builder()
                .tenantId(tenant)
                .applicantId(actorId == null ? origin.getApplicantId() : actorId)
                .applicantType(origin.getApplicantType())
                .subjectType(origin.getSubjectType())
                .subjectId(origin.getSubjectId())
                .grantType(origin.getGrantType())
                .roleId(origin.getRoleId())
                .permissionId(origin.getPermissionId())
                .resource(origin.getResource())
                .action(origin.getAction())
                .reason(renewReason(origin, request))
                .durationMinutes(additional)
                .effectiveAt(start)
                .expireAt(start.plusMinutes(additional))
                .status(GovConstants.TEMP_PENDING)
                // 风险等级沿用原工单：validateTarget 见到已固定的值就不按目标固有风险重算。
                // 缺这一行会使 RESOURCE 型续期被重新判为 LOW 从而绕过审批
                .riskLevel(origin.getRiskLevel())
                .autoApproved(0)
                .notifiedBefore(0)
                .build();
        // 目标角色可能在原工单生效期间被停用或提权，续期必须重新校验一遍
        validateTarget(tenant, ticket, now);
        insertWithNewTicketNo(ticket);

        govAudit.record(tenant, AuditCategory.COMPLIANCE, "temp_permission.renewed", operator,
                TARGET_TYPE, String.valueOf(ticket.getId()), ticket.getTicketNo(), auditResource(ticket),
                GovAudit.details("originTicketId", origin.getId(), "originTicketNo", origin.getTicketNo(),
                        "additionalMinutes", additional, "newExpireAt", ticket.getExpireAt(),
                        "reason", request.getReason()));

        try {
            startApproval(ticket, operator);
        } catch (RuntimeException e) {
            mapper.deleteById(ticket.getId());
            govAudit.failure(tenant, AuditCategory.COMPLIANCE, "temp_permission.renewed", operator,
                    TARGET_TYPE, String.valueOf(ticket.getId()), ticket.getTicketNo(), auditResource(ticket),
                    GovAudit.details("originTicketNo", origin.getTicketNo()),
                    e.getClass().getSimpleName(), e.getMessage());
            throw e;
        }
        return detail(tenant, ticket.getId());
    }

    // ============================== 审批联动 ==============================

    /**
     * 发起审批。命中判定上下文由工单字段直接映射，为空的条件在引擎侧视为"不限制"。
     *
     * <p>没有「指定审批流」入参：审批流一律由引擎按 {@code match_conditions} 命中，
     * 申请人和管理员都不能挑一条更宽松的流程。理由见 {@link TempPermissionRequest} 的类注释。</p>
     */
    private GovApprovalTaskEntity startApproval(TempPermissionEntity ticket, String operator) {
        ApprovalMatchContext context = ApprovalMatchContext.builder()
                .riskLevel(ticket.getRiskLevel())
                .grantType(ticket.getGrantType())
                .subjectType(ticket.getSubjectType())
                .roleId(ticket.getRoleId())
                .durationMinutes(ticket.getDurationMinutes())
                .resource(ticket.getResource())
                .applicantId(ticket.getApplicantId())
                .subjectId(ticket.getSubjectId())
                .build();
        return approvalTaskService.start(ticket.getTenantId(), GovConstants.BIZ_TEMP_PERMISSION,
                ticket.getId(), ticket.getTicketNo(), ticket.getApplicantId(), context, operator);
    }

    /**
     * 审批通过后的落地：解析生效窗口 → 写真实授权 → 工单转 ACTIVE。
     *
     * <p>独立事务：落地失败只回滚落地本身，不回滚「审批已通过」这一既成事实。
     * 失败时工单留在 APPROVED，由 {@link #reconcile} 定时重试，状态也能直接反映卡在哪一步。</p>
     */
    @Transactional(propagation = Propagation.REQUIRES_NEW, rollbackFor = Exception.class)
    public TempPermissionEntity activateApproved(Long tenantId, Long ticketId, Long flowId, boolean autoApproved,
                                                 String operator) {
        TempPermissionEntity ticket = requireTicket(tenantId, ticketId);
        if (GovConstants.TEMP_ACTIVE.equals(ticket.getStatus())) {
            return ticket;
        }
        if (!GovConstants.TEMP_PENDING.equals(ticket.getStatus())
                && !GovConstants.TEMP_APPROVED.equals(ticket.getStatus())) {
            throw new BizException(ErrorCode.OPERATION_NOT_ALLOWED,
                    "工单已终结（当前状态 " + ticket.getStatus() + "），无法落地授权");
        }
        LocalDateTime now = LocalDateTime.now();
        resolveWindow(ticket, now);
        adoptFlowId(ticket, flowId);

        String grantRef = activationService.activate(tenantId, ticket, operator);
        markSuperseded(tenantId, ticket);

        TempPermissionEntity update = TempPermissionEntity.builder()
                .id(ticket.getId())
                .status(GovConstants.TEMP_ACTIVE)
                .effectiveAt(ticket.getEffectiveAt())
                .expireAt(ticket.getExpireAt())
                .approvalFlowId(ticket.getApprovalFlowId())
                .autoApproved(autoApproved ? 1
                        : (ticket.getAutoApproved() == null ? 0 : ticket.getAutoApproved()))
                .build();
        mapper.updateById(update);
        ticket.setStatus(GovConstants.TEMP_ACTIVE);

        govAudit.record(tenantId, AuditCategory.AUTHORIZATION, "temp_permission.activated", operator,
                TARGET_TYPE, String.valueOf(ticket.getId()), ticket.getTicketNo(), auditResource(ticket),
                GovAudit.details("grantRef", grantRef, "subjectType", ticket.getSubjectType(),
                        "subjectId", ticket.getSubjectId(), "effectiveAt", ticket.getEffectiveAt(),
                        "expireAt", ticket.getExpireAt(), "autoApproved", autoApproved));

        publishTicketEvent("temp_permission.activated", tenantId, ticket, null);
        notifyParties(tenantId, ticket, "临时授权已生效：" + ticket.getTicketNo(),
                "「" + describe(ticket) + "」已生效，将于 " + ticket.getExpireAt() + " 自动回收。", "SUCCESS");
        return ticket;
    }

    /** 落地失败后的兜底：把工单保持在 APPROVED，使失败可观测、可重试。 */
    @Transactional(propagation = Propagation.REQUIRES_NEW, rollbackFor = Exception.class)
    public void markActivationFailed(Long tenantId, Long ticketId, boolean approved, String comment,
                                     String operator, RuntimeException cause) {
        TempPermissionEntity ticket = mapper.selectById(ticketId);
        if (ticket == null || !GovTenants.writeScope(tenantId).contains(ticket.getTenantId())) {
            return;
        }
        if (!GovConstants.TEMP_PENDING.equals(ticket.getStatus())
                && !GovConstants.TEMP_APPROVED.equals(ticket.getStatus())) {
            return;
        }
        mapper.updateById(TempPermissionEntity.builder()
                .id(ticketId)
                .status(GovConstants.TEMP_APPROVED)
                .build());
        govAudit.failure(tenantId, AuditCategory.AUTHORIZATION, "temp_permission.activate_failed", operator,
                TARGET_TYPE, String.valueOf(ticketId), ticket.getTicketNo(), auditResource(ticket),
                GovAudit.details("approved", approved, "comment", comment, "grantType", ticket.getGrantType()),
                cause.getClass().getSimpleName(), cause.getMessage());
        log.error("临时授权落地失败，工单转 APPROVED 等待重试 ticket={} tenant={}: {}",
                ticket.getTicketNo(), tenantId, cause.getMessage());
    }

    /**
     * 审批未通过（驳回 / 超时 / 撤回）时的收口：确保没有授权残留，工单转终结态。
     *
     * <p>仍会调用一次 {@code deactivate}：落地重试与人工审批可能交错，
     * 对不存在的授权做一次幂等撤销优于留下一份无记录的权限。</p>
     */
    @Transactional(propagation = Propagation.REQUIRES_NEW, rollbackFor = Exception.class)
    public void closeWithoutGrant(Long tenantId, Long ticketId, Long flowId, String status, String reason,
                                  String operator) {
        TempPermissionEntity ticket = requireTicket(tenantId, ticketId);
        if (isTerminal(ticket.getStatus())) {
            return;
        }
        adoptFlowId(ticket, flowId);
        activationService.deactivate(tenantId, ticket, truncate("审批未通过，回收授权：" + nullToEmpty(reason),
                REVOKE_REASON_MAX), operator);
        LocalDateTime now = LocalDateTime.now();
        mapper.updateById(TempPermissionEntity.builder()
                .id(ticketId)
                .status(status)
                .approvalFlowId(ticket.getApprovalFlowId())
                .revokedAt(now)
                .revokeReason(truncate(trimToNull(reason), REVOKE_REASON_MAX))
                .build());
        govAudit.record(tenantId, AuditCategory.COMPLIANCE, auditEventOf(status), operator,
                TARGET_TYPE, String.valueOf(ticketId), ticket.getTicketNo(), auditResource(ticket),
                GovAudit.details("status", status, "reason", reason));

        publishTicketEvent(auditEventOf(status), tenantId, ticket, reason);
        notifyParties(tenantId, ticket, statusTitle(status) + "：" + ticket.getTicketNo(),
                "「" + describe(ticket) + "」" + statusBody(status) + "。原因：" + nullToEmpty(reason), "WARN");
    }

    // ============================== 撤回 / 撤销 ==============================

    /** 申请人撤回在途工单。撤回后不计为一次被拒绝的申请。 */
    public void withdraw(Long tenantId, Long id, String comment, String operator) {
        long tenant = GovTenants.nullToPlatform(tenantId);
        TempPermissionEntity ticket = requireTicket(tenant, id);
        Long actorId = SecurityUtils.currentUserId();
        if (!isSelf(ticket, actorId) && !SecurityUtils.isTenantAdmin()) {
            throw new BizException(ErrorCode.FORBIDDEN, "只有申请人本人或被授权主体可以撤回该工单");
        }
        if (!GovConstants.TEMP_PENDING.equals(ticket.getStatus())) {
            throw new BizException(ErrorCode.OPERATION_NOT_ALLOWED,
                    "工单已不在审批中（当前状态 " + ticket.getStatus() + "），无法撤回");
        }
        GovApprovalTaskEntity task = approvalTaskService
                .latestOf(ticket.getTenantId(), GovConstants.BIZ_TEMP_PERMISSION, ticket.getId()).orElse(null);
        if (task == null) {
            closeWithoutGrant(tenant, ticket.getId(), null, GovConstants.TEMP_CANCELLED,
                    nullToEmpty(comment), operator);
            return;
        }
        if (GovConstants.isTaskFinal(task.getStatus())) {
            // 审批已出结果但回调未落库：先补齐工单状态，再告知用户撤回已来不及
            reconcile(tenant, ticket.getId());
            throw new BizException(ErrorCode.OPERATION_NOT_ALLOWED,
                    "审批已结束（" + task.getStatus() + "），无法撤回");
        }
        ApprovalActionRequest request = new ApprovalActionRequest();
        request.setComment(comment);
        // 引擎的撤回会回调 onCancelled 收口工单，这里不重复改状态
        approvalTaskService.withdraw(tenant, task.getId(), request, operator);
        govAudit.record(tenant, AuditCategory.COMPLIANCE, "temp_permission.withdrawn", operator,
                TARGET_TYPE, String.valueOf(ticket.getId()), ticket.getTicketNo(), auditResource(ticket),
                GovAudit.details("taskId", task.getId(), "comment", comment));
    }

    /**
     * 管理员撤销工单。
     *
     * <p>在途工单走引擎的撤回（待办与审批轨迹一起收尾），因此撤销人必须是申请人本人或租户管理员；
     * 该限制在 {@code ApprovalTaskService#withdraw} 里，此处不重复实现。
     * 已生效的工单直接回收授权并置 REVOKED。</p>
     */
    public void cancel(Long tenantId, Long id, String reason, String operator) {
        long tenant = GovTenants.nullToPlatform(tenantId);
        TempPermissionEntity ticket = requireTicket(tenant, id);
        if (isTerminal(ticket.getStatus())) {
            throw new BizException(ErrorCode.OPERATION_NOT_ALLOWED,
                    "工单已终结（当前状态 " + ticket.getStatus() + "），无法撤销");
        }
        if (GovConstants.TEMP_PENDING.equals(ticket.getStatus())) {
            GovApprovalTaskEntity task = approvalTaskService
                    .latestOf(ticket.getTenantId(), GovConstants.BIZ_TEMP_PERMISSION, ticket.getId())
                    .orElse(null);
            if (task != null && !GovConstants.isTaskFinal(task.getStatus())) {
                ApprovalActionRequest request = new ApprovalActionRequest();
                request.setComment("管理员撤销：" + nullToEmpty(reason));
                approvalTaskService.withdraw(tenant, task.getId(), request, operator);
                return;
            }
            closeWithoutGrant(tenant, ticket.getId(), task == null ? null : task.getFlowId(),
                    GovConstants.TEMP_CANCELLED, "管理员撤销：" + nullToEmpty(reason), operator);
            return;
        }
        revoke(tenant, ticket, GovConstants.TEMP_REVOKED, "管理员撤销：" + nullToEmpty(reason), operator,
                "temp_permission.revoked");
    }

    // ============================== 回收（供定时任务调用） ==============================

    /**
     * 回收一张已到期的工单。
     *
     * @return 是否真的执行了回收；状态或到期时刻不符时返回 false，便于调度侧统计
     */
    @Transactional(rollbackFor = Exception.class)
    public boolean expireTicket(Long tenantId, Long ticketId, LocalDateTime now) {
        TempPermissionEntity ticket = mapper.selectById(ticketId);
        if (ticket == null || !GovTenants.writeScope(tenantId).contains(ticket.getTenantId())) {
            return false;
        }
        if (!GovConstants.TEMP_ACTIVE.equals(ticket.getStatus())) {
            return false;
        }
        if (ticket.getExpireAt() == null || ticket.getExpireAt().isAfter(now)) {
            return false;
        }
        revoke(tenantId, ticket, GovConstants.TEMP_EXPIRED, "临时授权到期自动回收",
                GovConstants.SYSTEM_OPERATOR, "temp_permission.expired");
        return true;
    }

    /** 到期前提醒，只发一次：{@code notified_before} 置位后不再打扰。 */
    @Transactional(rollbackFor = Exception.class)
    public boolean remindTicket(Long tenantId, Long ticketId, LocalDateTime now) {
        TempPermissionEntity ticket = mapper.selectById(ticketId);
        if (ticket == null || !GovTenants.writeScope(tenantId).contains(ticket.getTenantId())) {
            return false;
        }
        if (!GovConstants.TEMP_ACTIVE.equals(ticket.getStatus())
                || (ticket.getNotifiedBefore() != null && ticket.getNotifiedBefore() == 1)
                || ticket.getExpireAt() == null || !ticket.getExpireAt().isAfter(now)) {
            return false;
        }
        mapper.updateById(TempPermissionEntity.builder().id(ticketId).notifiedBefore(1).build());
        long minutes = Math.max(0L, Duration.between(now, ticket.getExpireAt()).toMinutes());
        notifyParties(tenantId, ticket, "临时授权即将到期：" + ticket.getTicketNo(),
                "「" + describe(ticket) + "」将在约 " + minutes + " 分钟后（" + ticket.getExpireAt()
                        + "）自动回收，如仍需使用请及时续期。", "WARN");
        govAudit.record(tenantId, AuditCategory.COMPLIANCE, "temp_permission.expiry_reminded",
                GovConstants.SYSTEM_OPERATOR, TARGET_TYPE, String.valueOf(ticketId), ticket.getTicketNo(),
                auditResource(ticket), GovAudit.details("expireAt", ticket.getExpireAt(),
                        "remainingMinutes", minutes));
        return true;
    }

    /**
     * 工单与审批实例的状态对账，补齐回调失败留下的不一致。
     *
     * <p>三类兜底情形：审批已终结但工单仍在 PENDING（回调异常）、工单停留在 APPROVED
     * （落地失败待重试）、没有审批实例的孤儿工单（发起阶段异常）。
     * 指向平台目录目标的工单不可重试，一律收口成 REJECTED。</p>
     */
    @Transactional(rollbackFor = Exception.class)
    public boolean reconcile(Long tenantId, Long ticketId) {
        TempPermissionEntity ticket = mapper.selectById(ticketId);
        if (ticket == null || !GovTenants.writeScope(tenantId).contains(ticket.getTenantId())) {
            return false;
        }
        boolean approved = GovConstants.TEMP_APPROVED.equals(ticket.getStatus());
        if (!approved && !GovConstants.TEMP_PENDING.equals(ticket.getStatus())) {
            return false;
        }
        GovApprovalTaskEntity task = approvalTaskService
                .latestOf(ticket.getTenantId(), GovConstants.BIZ_TEMP_PERMISSION, ticketId).orElse(null);
        Long flowId = task == null ? null : task.getFlowId();

        // 早期落库的工单可能指向平台目录角色。重试跑在平台身份下，再试一次就会落地成功，
        // 因此这类工单不重试，直接收口成终结态。
        if (activationService.isPlatformTarget(tenantId, ticket)) {
            closeWithoutGrant(tenantId, ticketId, flowId, GovConstants.TEMP_REJECTED,
                    "目标属于平台目录，时限授权不可落地", GovConstants.SYSTEM_OPERATOR);
            return true;
        }

        if (approved) {
            activateApproved(tenantId, ticketId, flowId, false, GovConstants.SYSTEM_OPERATOR);
            govAudit.record(tenantId, AuditCategory.COMPLIANCE, "temp_permission.reconciled",
                    GovConstants.SYSTEM_OPERATOR, TARGET_TYPE, String.valueOf(ticketId), ticket.getTicketNo(),
                    auditResource(ticket), GovAudit.details("from", GovConstants.TEMP_APPROVED,
                            "to", GovConstants.TEMP_ACTIVE, "reason", "落地重试"));
            return true;
        }
        if (task == null) {
            closeWithoutGrant(tenantId, ticketId, null, GovConstants.TEMP_CANCELLED,
                    "未找到审批实例，超时兜底关闭", GovConstants.SYSTEM_OPERATOR);
        } else if (!GovConstants.isTaskFinal(task.getStatus())) {
            // 审批仍在途，超时处置由 ApprovalTaskService#handleTimeouts 负责，此处不介入
            return false;
        } else if (GovConstants.TASK_APPROVED.equals(task.getStatus())) {
            activateApproved(tenantId, ticketId, flowId, false, GovConstants.SYSTEM_OPERATOR);
        } else {
            String target = GovConstants.TASK_CANCELLED.equals(task.getStatus())
                    ? GovConstants.TEMP_CANCELLED : GovConstants.TEMP_REJECTED;
            closeWithoutGrant(tenantId, ticketId, flowId, target,
                    "审批实例已终结（" + task.getStatus() + "），工单状态补齐", GovConstants.SYSTEM_OPERATOR);
        }
        govAudit.record(tenantId, AuditCategory.COMPLIANCE, "temp_permission.reconciled",
                GovConstants.SYSTEM_OPERATOR, TARGET_TYPE, String.valueOf(ticketId), ticket.getTicketNo(),
                auditResource(ticket), GovAudit.details("from", GovConstants.TEMP_PENDING,
                        "taskStatus", task == null ? null : task.getStatus()));
        return true;
    }

    /**
     * 卡在 APPROVED（落地失败）超过 {@code before} 的工单，供定时重试。
     *
     * <p>刻意不带租户条件：这是系统级清扫，调用方只有 {@link TempPermissionScheduler}，
     * 它会在处理每一张工单前切到该工单自己的租户上下文，服务层的租户校验仍然生效。</p>
     */
    public List<TempPermissionEntity> listStuckApproved(LocalDateTime before, int limit) {
        return mapper.selectList(new LambdaQueryWrapper<TempPermissionEntity>()
                .eq(TempPermissionEntity::getStatus, GovConstants.TEMP_APPROVED)
                .le(TempPermissionEntity::getUpdatedAt, before)
                .orderByAsc(TempPermissionEntity::getId)
                .last("LIMIT " + Math.max(1, limit)));
    }

    // ============================== 查询 ==============================

    /** 管理视角的分页查询：整个租户（含平台下发的审批流工单）范围。 */
    public PageResult<TempPermissionVO> page(Long tenantId, TempPermissionQuery query) {
        return doPage(tenantId, query, null);
    }

    /**
     * 自助视角的分页查询：申请人恒为传入的用户。
     *
     * <p>刻意忽略 {@code query.applicantId}：否则改一个参数就能翻到别人的申请事由与资源明细。</p>
     */
    public PageResult<TempPermissionVO> myPage(Long tenantId, Long userId, TempPermissionQuery query) {
        return doPage(tenantId, query, userId);
    }

    public TempPermissionVO detail(Long tenantId, Long id) {
        TempPermissionEntity ticket = requireTicket(GovTenants.nullToPlatform(tenantId), id);
        return enrich(List.of(ticket), ticket.getTenantId(), SecurityUtils.currentUserId()).get(0);
    }

    /** 自助视角的详情：只有申请人、被授权主体本人或租户管理员可以看。 */
    public TempPermissionVO myDetail(Long tenantId, Long userId, Long id) {
        TempPermissionEntity ticket = requireTicket(GovTenants.nullToPlatform(tenantId), id);
        if (!isSelf(ticket, userId) && !SecurityUtils.isTenantAdmin()) {
            throw new BizException(ErrorCode.FORBIDDEN, "无权查看他人的临时权限工单");
        }
        return enrich(List.of(ticket), ticket.getTenantId(), userId).get(0);
    }

    private PageResult<TempPermissionVO> doPage(Long tenantId, TempPermissionQuery query, Long forcedApplicantId) {
        TempPermissionQuery condition = query == null ? new TempPermissionQuery() : query;
        LambdaQueryWrapper<TempPermissionEntity> wrapper = new LambdaQueryWrapper<TempPermissionEntity>()
                .in(TempPermissionEntity::getTenantId, GovTenants.readScope(tenantId))
                .eq(notBlank(condition.getStatus()), TempPermissionEntity::getStatus, upper(condition.getStatus()))
                .eq(notBlank(condition.getGrantType()), TempPermissionEntity::getGrantType,
                        upper(condition.getGrantType()))
                .eq(notBlank(condition.getSubjectType()), TempPermissionEntity::getSubjectType,
                        upper(condition.getSubjectType()))
                .eq(condition.getSubjectId() != null, TempPermissionEntity::getSubjectId, condition.getSubjectId())
                .eq(condition.getApplicantId() != null && forcedApplicantId == null,
                        TempPermissionEntity::getApplicantId, condition.getApplicantId())
                .eq(forcedApplicantId != null, TempPermissionEntity::getApplicantId, forcedApplicantId)
                .eq(condition.getRoleId() != null, TempPermissionEntity::getRoleId, condition.getRoleId())
                .eq(condition.getApprovalFlowId() != null, TempPermissionEntity::getApprovalFlowId,
                        condition.getApprovalFlowId())
                .eq(notBlank(condition.getRiskLevel()), TempPermissionEntity::getRiskLevel,
                        upper(condition.getRiskLevel()))
                .le(condition.getExpireBefore() != null, TempPermissionEntity::getExpireAt,
                        condition.getExpireBefore())
                .ge(condition.getExpireAfter() != null, TempPermissionEntity::getExpireAt,
                        condition.getExpireAfter())
                .orderByDesc(TempPermissionEntity::getId);
        if (Boolean.TRUE.equals(condition.getAutoApproved())) {
            wrapper.eq(TempPermissionEntity::getAutoApproved, 1);
        } else if (Boolean.FALSE.equals(condition.getAutoApproved())) {
            wrapper.eq(TempPermissionEntity::getAutoApproved, 0);
        }
        if (notBlank(condition.getKeyword())) {
            String keyword = condition.getKeyword().trim();
            wrapper.and(w -> w.like(TempPermissionEntity::getTicketNo, keyword)
                    .or().like(TempPermissionEntity::getResource, keyword)
                    .or().like(TempPermissionEntity::getReason, keyword));
        }
        IPage<TempPermissionEntity> page = mapper.selectPage(
                Page.of(condition.getPageNum(), condition.getPageSize()), wrapper);
        List<TempPermissionVO> records = enrich(page.getRecords(), GovTenants.nullToPlatform(tenantId),
                SecurityUtils.currentUserId());
        return PageResult.of(records, page.getTotal(), page.getCurrent(), page.getSize());
    }

    /** 批量回填展示名与授权落点，避免整页 N+1。 */
    private List<TempPermissionVO> enrich(List<TempPermissionEntity> tickets, Long tenantId, Long currentUserId) {
        if (tickets.isEmpty()) {
            return List.of();
        }
        Set<Long> applicantIds = new LinkedHashSet<>();
        Set<Long> roleIds = new LinkedHashSet<>();
        Set<Long> permissionIds = new LinkedHashSet<>();
        Set<Long> flowIds = new LinkedHashSet<>();
        Map<String, Set<Long>> subjectIdsByType = new LinkedHashMap<>();
        for (TempPermissionEntity ticket : tickets) {
            if (ticket.getApplicantId() != null) {
                applicantIds.add(ticket.getApplicantId());
            }
            if (ticket.getRoleId() != null) {
                roleIds.add(ticket.getRoleId());
            }
            if (ticket.getPermissionId() != null) {
                permissionIds.add(ticket.getPermissionId());
            }
            if (ticket.getApprovalFlowId() != null) {
                flowIds.add(ticket.getApprovalFlowId());
            }
            if (ticket.getSubjectId() != null && ticket.getSubjectType() != null) {
                subjectIdsByType.computeIfAbsent(ticket.getSubjectType(), key -> new LinkedHashSet<>())
                        .add(ticket.getSubjectId());
            }
        }
        Map<Long, String> userNames = directory.userNames(tenantId, applicantIds);
        Map<Long, String> roleNames = directory.roleNames(tenantId, roleIds);
        Map<Long, String> permissionNames = directory.permissionNames(tenantId, permissionIds);
        Map<String, Map<Long, String>> subjectNames = new LinkedHashMap<>();
        subjectIdsByType.forEach((type, ids) -> subjectNames.put(type, directory.subjectNames(tenantId, type, ids)));
        Map<Long, String> flowNames = new LinkedHashMap<>();
        if (!flowIds.isEmpty()) {
            flowMapper.selectBatchIds(flowIds)
                    .forEach(flow -> flowNames.put(flow.getId(), flow.getName()));
        }

        List<TempPermissionVO> result = new ArrayList<>(tickets.size());
        for (TempPermissionEntity ticket : tickets) {
            TempPermissionVO vo = TempPermissionVO.from(ticket);
            vo.setApplicantName(userNames.get(ticket.getApplicantId()));
            vo.setSubjectName(subjectNames.getOrDefault(ticket.getSubjectType(), Map.of())
                    .get(ticket.getSubjectId()));
            vo.setRoleName(roleNames.get(ticket.getRoleId()));
            vo.setPermissionName(permissionNames.get(ticket.getPermissionId()));
            vo.setApprovalFlowName(flowNames.get(ticket.getApprovalFlowId()));
            vo.setGrantRef(grantRefOf(ticket));
            vo.setOwnGrant(isSelf(ticket, currentUserId));
            result.add(vo);
        }
        return result;
    }

    /** 授权真正落地的位置，与 {@link GovActivationService} 的编码规则保持一致。 */
    private String grantRefOf(TempPermissionEntity ticket) {
        return switch (nullToEmpty(ticket.getGrantType())) {
            case GovConstants.GRANT_PERMISSION ->
                    "ROLE:" + GovActivationService.carrierRoleCode(ticket.getPermissionId());
            case GovConstants.GRANT_RESOURCE ->
                    "POLICY:" + GovActivationService.jitPolicyCode(ticket.getTicketNo());
            default -> "ROLE:" + (ticket.getRoleId() == null ? "?" : ticket.getRoleId());
        };
    }

    // ============================== 内部工具 ==============================

    private TempPermissionEntity requireTicket(Long tenantId, Long id) {
        TempPermissionEntity ticket = id == null ? null : mapper.selectOne(
                new LambdaQueryWrapper<TempPermissionEntity>()
                        .eq(TempPermissionEntity::getId, id)
                        .in(TempPermissionEntity::getTenantId, GovTenants.readScope(tenantId))
                        .last("LIMIT 1"));
        if (ticket == null) {
            throw new BizException(ErrorCode.NOT_FOUND, "临时权限工单不存在: " + id);
        }
        return ticket;
    }

    /** 只按主键取，不套租户范围；校验方式由调用方决定。 */
    private TempPermissionEntity requireExistingTicket(Long id) {
        TempPermissionEntity ticket = id == null ? null : mapper.selectById(id);
        if (ticket == null) {
            throw new BizException(ErrorCode.NOT_FOUND, "临时权限工单不存在: " + id);
        }
        return ticket;
    }

    private TempPermissionEntity buildTicket(long tenant, TempPermissionRequest request, UserPrincipal principal,
                                             LocalDateTime now) {
        String subjectType = SubjectTypes.requireSubjectRoleType(
                request.getSubjectType() == null ? SubjectTypes.USER : request.getSubjectType());
        Long subjectId = request.getSubjectId();
        if (subjectId == null) {
            if (!SubjectTypes.USER.equals(subjectType)) {
                throw new BizException(ErrorCode.BAD_REQUEST, "为非用户主体申请时必须指定主体 ID");
            }
            subjectId = principal.getId();
        }
        String grantType = upper(request.getGrantType());
        String applicantType = principal.getPrincipalType() == null
                ? UserPrincipal.TYPE_USER : principal.getPrincipalType();
        LocalDateTime effectiveAt = request.getEffectiveAt();
        if (effectiveAt != null && !effectiveAt.isAfter(now)) {
            throw new BizException(ErrorCode.BAD_REQUEST, "预约生效时间必须晚于当前时刻");
        }
        return TempPermissionEntity.builder()
                .tenantId(tenant)
                .applicantId(principal.getId())
                .applicantType(applicantType)
                .subjectType(subjectType)
                .subjectId(subjectId)
                .grantType(grantType)
                .roleId(GovConstants.GRANT_ROLE.equals(grantType) ? request.getRoleId() : null)
                .permissionId(GovConstants.GRANT_PERMISSION.equals(grantType) ? request.getPermissionId() : null)
                .resource(GovConstants.GRANT_RESOURCE.equals(grantType) ? trimToNull(request.getResource()) : null)
                .action(GovConstants.GRANT_RESOURCE.equals(grantType) ? defaultAction(request.getAction()) : null)
                .reason(truncate(request.getReason().trim(), REASON_MAX))
                .durationMinutes(request.getDurationMinutes())
                .effectiveAt(effectiveAt)
                .expireAt(effectiveAt == null ? null : effectiveAt.plusMinutes(request.getDurationMinutes()))
                .status(GovConstants.TEMP_PENDING)
                // 刻意不给 risk_level 预设值。validateTarget 里的 resolveRiskLevel 把工单上任何
                // 合法等级都视为「调用方已固定」并直接返回，填 LOW 默认值会永久覆盖目标
                // 角色/权限点自身的 risk_level：申请 CRITICAL 角色被判成 LOW，
                // 命中零审批节点的自动审批流程。风险等级只能由 validateTarget 决定。
                .autoApproved(0)
                .notifiedBefore(0)
                .build();
    }

    /**
     * 受理期校验。
     *
     * <p>所有会导致落地失败的检查都必须在此完成：授权落地发生在审批通过之后，
     * 那时才发现角色不可授予，用户已完成一轮无效审批。风险等级也在这里确定，
     * 因为它决定命中哪条审批流与是否自动通过；但只接受工单已固定的值（续期）
     * 与目标角色/权限点自身的 {@code risk_level}，不接受申请人输入。</p>
     */
    private void validateTarget(Long tenantId, TempPermissionEntity ticket, LocalDateTime now) {
        if (ticket.getSubjectId() == null) {
            throw new BizException(ErrorCode.BAD_REQUEST, "被授权主体 ID 不能为空");
        }
        if (SubjectTypes.USER.equals(ticket.getSubjectType())
                && !directory.userExists(tenantId, ticket.getSubjectId())) {
            throw new BizException(ErrorCode.USER_NOT_FOUND, "被授权用户不存在: " + ticket.getSubjectId());
        }
        String risk = null;
        switch (nullToEmpty(ticket.getGrantType())) {
            case GovConstants.GRANT_ROLE -> {
                if (ticket.getRoleId() == null) {
                    throw new BizException(ErrorCode.BAD_REQUEST, "角色型临时授权必须指定角色");
                }
                RoleEntity role = roleService.requireGrantableRole(tenantId, ticket.getRoleId());
                activationService.rejectPlatformTarget(role.getTenantId(), role.getCode());
                risk = role.getRiskLevel();
            }
            case GovConstants.GRANT_PERMISSION -> {
                if (ticket.getPermissionId() == null) {
                    throw new BizException(ErrorCode.BAD_REQUEST, "权限点型临时授权必须指定权限点");
                }
                PermissionEntity permission = permissionService.requireVisible(tenantId, ticket.getPermissionId());
                requirePlatformPermission(permission);
                activationService.rejectPlatformTarget(permission.getTenantId(), permission.getCode());
                risk = permission.getRiskLevel();
            }
            case GovConstants.GRANT_RESOURCE -> activationService.validateResourceGrant(ticket);
            default -> throw new BizException(ErrorCode.BAD_REQUEST, "不支持的授权类型: " + ticket.getGrantType());
        }
        // 工单已固定风险等级则沿用（续期沿用原工单，见 renew 里 builder 的注释），
        // 否则取目标角色/权限点自身的 risk_level。申请路径上这里恒为 null，申请人无法干预。
        ticket.setRiskLevel(resolveRiskLevel(ticket.getRiskLevel(), risk));

        if (activationService.hasPermanentRole(tenantId, ticket)) {
            // 时限授权会 upsert 到同一条 (主体, 角色, 组织) 绑定并写入 expire_at，
            // 把永久授权降级成临时授权，到期回收时会连主体原有的权限一起收走
            throw new BizException(ErrorCode.OPERATION_NOT_ALLOWED,
                    "被授权主体已永久持有该角色，时限授权会导致到期时误收，请沿用现有授权");
        }
        List<String> conflicts = activationService.sodConflicts(tenantId, ticket);
        if (!conflicts.isEmpty()) {
            throw new BizException(ErrorCode.SEPARATION_OF_DUTY,
                    "违反职责分离约束，冲突角色：" + String.join("、", conflicts));
        }
        if (ticket.getEffectiveAt() != null && !ticket.getEffectiveAt().isAfter(now)) {
            throw new BizException(ErrorCode.BAD_REQUEST, "预约生效时间必须晚于当前时刻");
        }
    }

    /**
     * 权限点型临时授权只受理 IAM 平台自身的权限点（{@code app_id = 0}）。
     *
     * <p>这条边界由落地路径决定：{@link GovActivationService} 为权限点型工单生成一个 JIT 载体角色，
     * 载体角色建在平台档，再把工单上的权限点绑进去。{@link RoleService} 拒绝跨应用绑定
     * （角色与权限点的 {@code app_id} 必须一致），受理时不拦截则工单要等到审批通过、授权落地时才失败，
     * 用户完成一轮无效审批。{@code validateTarget} 的职责正是让所有会导致落地失败的检查在受理期完成。</p>
     *
     * <p><b>角色型（{@code GRANT_ROLE}）刻意没有这条守卫。</b>角色型落地只写 {@code nxi_subject_role}，
     * 不做权限点绑定，不存在跨应用失败；业务应用自身的角色正是时限授权的对象，
     * 为应用角色与平台角色设置到期时间是同一处理。</p>
     */
    private void requirePlatformPermission(PermissionEntity permission) {
        if (!AppScopes.isPlatform(permission.getAppId())) {
            throw new BizException(ErrorCode.OPERATION_NOT_ALLOWED,
                    "权限点 " + permission.getCode() + " 属于业务应用（app_id=" + permission.getAppId()
                            + "），时限授权只受理 IAM 平台自身的权限点，请走该应用的授权流程");
        }
    }

    /**
     * 风险等级：调用方已固定的值 &gt; 目标角色/权限点自带 &gt; LOW。取值必须落在 DDL 声明的四个等级内。
     *
     * <p>{@code pinned} <b>不是</b>申请人可填的覆盖值：否则申请 CRITICAL 角色时填 LOW
     * 即可命中零审批节点的自动审批流程，绕过整个审批环节。它只来自服务端固定的值，
     * 目前唯一来源是续期时沿用的原工单等级。</p>
     */
    private String resolveRiskLevel(String pinned, String inherent) {
        for (String candidate : new String[]{pinned, inherent}) {
            String value = upper(candidate);
            if (GovConstants.RISK_LOW.equals(value) || GovConstants.RISK_MEDIUM.equals(value)
                    || GovConstants.RISK_HIGH.equals(value) || GovConstants.RISK_CRITICAL.equals(value)) {
                return value;
            }
        }
        return GovConstants.RISK_LOW;
    }

    /**
     * 落地前确定生效窗口：未预约生效时间的工单以落地时刻为起点计时，
     * 使申请时长从真正拿到权限开始算，不被审批耗时占用。
     */
    private void resolveWindow(TempPermissionEntity ticket, LocalDateTime now) {
        if (ticket.getExpireAt() != null && ticket.getEffectiveAt() != null) {
            return;
        }
        int duration = ticket.getDurationMinutes() == null ? 0 : ticket.getDurationMinutes();
        LocalDateTime start = ticket.getEffectiveAt() == null || !ticket.getEffectiveAt().isAfter(now)
                ? now : ticket.getEffectiveAt();
        ticket.setEffectiveAt(start);
        ticket.setExpireAt(start.plusMinutes(Math.max(1, duration)));
    }

    /**
     * 同一主体、同一授权目标上，比本工单更早创建且到期时刻不晚于它的 ACTIVE 工单，全部收口为 EXPIRED。
     *
     * <p>它们指向同一份底层授权（同一条 {@code nxi_subject_role} 绑定或同一条 JIT 策略），
     * 留着两张 ACTIVE 工单会让先到期的那张回收时把续期后的权限一起收走。
     * 只收更早创建的，使更新且窗口更长的那张生效；否则原工单晚落地时会反过来收掉续期工单。</p>
     */
    private void markSuperseded(Long tenantId, TempPermissionEntity ticket) {
        if (ticket.getExpireAt() == null) {
            return;
        }
        LambdaQueryWrapper<TempPermissionEntity> wrapper = new LambdaQueryWrapper<TempPermissionEntity>()
                .eq(TempPermissionEntity::getTenantId, tenantId)
                .eq(TempPermissionEntity::getStatus, GovConstants.TEMP_ACTIVE)
                .eq(TempPermissionEntity::getSubjectType, ticket.getSubjectType())
                .eq(TempPermissionEntity::getSubjectId, ticket.getSubjectId())
                .eq(TempPermissionEntity::getGrantType, ticket.getGrantType())
                .lt(TempPermissionEntity::getId, ticket.getId())
                .isNotNull(TempPermissionEntity::getExpireAt)
                .le(TempPermissionEntity::getExpireAt, ticket.getExpireAt());
        switch (nullToEmpty(ticket.getGrantType())) {
            case GovConstants.GRANT_ROLE -> wrapper.eq(TempPermissionEntity::getRoleId, ticket.getRoleId());
            case GovConstants.GRANT_PERMISSION ->
                    wrapper.eq(TempPermissionEntity::getPermissionId, ticket.getPermissionId());
            case GovConstants.GRANT_RESOURCE -> wrapper
                    .eq(TempPermissionEntity::getResource, ticket.getResource())
                    .eq(TempPermissionEntity::getAction, ticket.getAction());
            default -> {
                return;
            }
        }
        LocalDateTime now = LocalDateTime.now();
        for (TempPermissionEntity older : mapper.selectList(wrapper)) {
            mapper.updateById(TempPermissionEntity.builder()
                    .id(older.getId())
                    .status(GovConstants.TEMP_EXPIRED)
                    .revokedAt(now)
                    .revokeReason(truncate("授权已由工单 " + ticket.getTicketNo() + " 接替，未中断", REVOKE_REASON_MAX))
                    .build());
            govAudit.record(tenantId, AuditCategory.COMPLIANCE, "temp_permission.superseded",
                    GovConstants.SYSTEM_OPERATOR, TARGET_TYPE, String.valueOf(older.getId()), older.getTicketNo(),
                    auditResource(older), GovAudit.details("supersededBy", ticket.getTicketNo(),
                            "oldExpireAt", older.getExpireAt(), "newExpireAt", ticket.getExpireAt()));
        }
    }

    /** 回收授权并把工单置为终结态，到期回收与人工撤销共用。 */
    private void revoke(Long tenantId, TempPermissionEntity ticket, String status, String reason,
                        String operator, String eventType) {
        activationService.deactivate(tenantId, ticket, truncate(reason, REVOKE_REASON_MAX), operator);
        LocalDateTime now = LocalDateTime.now();
        mapper.updateById(TempPermissionEntity.builder()
                .id(ticket.getId())
                .status(status)
                .revokedAt(now)
                .revokeReason(truncate(reason, REVOKE_REASON_MAX))
                .build());
        govAudit.record(tenantId, AuditCategory.AUTHORIZATION, eventType, operator,
                TARGET_TYPE, String.valueOf(ticket.getId()), ticket.getTicketNo(), auditResource(ticket),
                GovAudit.details("status", status, "reason", reason, "expireAt", ticket.getExpireAt(),
                        "subjectType", ticket.getSubjectType(), "subjectId", ticket.getSubjectId()));

        publishTicketEvent(eventType, tenantId, ticket, reason);
        notifyParties(tenantId, ticket, statusTitle(status) + "：" + ticket.getTicketNo(),
                "「" + describe(ticket) + "」" + statusBody(status) + "。原因：" + reason, "WARN");
    }

    /**
     * 把临时授权工单的状态变化发成身份事件。
     *
     * <p>只在四个节点发出：申请、审批通过、驳回、到期回收。撤回与人工撤销不发：
     * 事件词汇表里没有这两个事件，归入 rejected 或 expired 会使订阅方误判：
     * 「被驳回」是否定申请人，「被撤回」是申请人主动终止，合并会使驳回率统计包含主动撤回。</p>
     *
     * <p>入参是审计事件名而非状态：审计事件名已区分这四种情形，
     * 再维护一张状态到事件的映射表会多一处漂移来源。</p>
     */
    private void publishTicketEvent(String auditEventType, Long tenantId, TempPermissionEntity ticket,
                                    String reason) {
        String eventType = switch (auditEventType) {
            case "temp_permission.applied" -> IdentityEvents.TEMP_PERMISSION_REQUESTED;
            case "temp_permission.activated" -> IdentityEvents.TEMP_PERMISSION_APPROVED;
            case "temp_permission.rejected" -> IdentityEvents.TEMP_PERMISSION_REJECTED;
            case "temp_permission.expired" -> IdentityEvents.TEMP_PERMISSION_EXPIRED;
            default -> null;
        };
        if (eventType == null) {
            return;
        }
        eventPublisher.publish(IdentityEvent.of(eventType, tenantId)
                .with("ticketNo", ticket.getTicketNo())
                .with("subjectType", ticket.getSubjectType())
                .with("subjectId", ticket.getSubjectId())
                .with("roleId", ticket.getRoleId())
                .with("permissionId", ticket.getPermissionId())
                .with("resource", ticket.getResource())
                .with("action", ticket.getAction())
                .with("status", ticket.getStatus())
                .with("expireAt", ticket.getExpireAt())
                .with("reason", reason));
    }

    private void insertWithNewTicketNo(TempPermissionEntity ticket) {
        for (int attempt = 0; attempt < TICKET_NO_ATTEMPTS; attempt++) {
            ticket.setTicketNo(newTicketNo());
            try {
                mapper.insert(ticket);
                return;
            } catch (DuplicateKeyException e) {
                log.warn("工单号冲突，重新生成 ticketNo={}", ticket.getTicketNo());
            }
        }
        throw new BizException(ErrorCode.CONFLICT, "工单号生成失败，请重试");
    }

    private String newTicketNo() {
        return TICKET_PREFIX + LocalDateTime.now().format(TICKET_STAMP) + CodecUtils.randomAlphanumeric(8);
    }

    /** 当前用户是否就是这张工单的当事人（申请人或被授权的用户主体）。 */
    private boolean isSelf(TempPermissionEntity ticket, Long userId) {
        if (userId == null || ticket == null) {
            return false;
        }
        if (userId.equals(ticket.getApplicantId())) {
            return true;
        }
        return SubjectTypes.USER.equals(ticket.getSubjectType()) && userId.equals(ticket.getSubjectId());
    }

    /** 通知当事人：被授权主体（仅用户型）与申请人，去重后一次发出。 */
    private void notifyParties(Long tenantId, TempPermissionEntity ticket, String title, String body, String level) {
        Set<Long> recipients = new LinkedHashSet<>();
        if (SubjectTypes.USER.equals(ticket.getSubjectType()) && ticket.getSubjectId() != null) {
            recipients.add(ticket.getSubjectId());
        }
        if (ticket.getApplicantId() != null) {
            recipients.add(ticket.getApplicantId());
        }
        if (recipients.isEmpty()) {
            return;
        }
        notifier.send(tenantId, recipients, channelsOf(ticket), GovNotice.builder()
                .scene("NOTIFY")
                .title(title)
                .body(body)
                .level(level)
                .linkUrl(GovConstants.LINK_TEMP_PERMISSIONS + "/" + ticket.getId())
                .bizType(GovConstants.BIZ_TEMP_PERMISSION)
                .bizId(String.valueOf(ticket.getId()))
                .recipientName(directory.userName(tenantId, ticket.getApplicantId()))
                .build());
    }

    /** 工单尚未记录审批流时补上，通知渠道取自这条流的 {@code notify_channels}。 */
    private void adoptFlowId(TempPermissionEntity ticket, Long flowId) {
        if (ticket.getApprovalFlowId() == null && flowId != null) {
            ticket.setApprovalFlowId(flowId);
        }
    }

    private String channelsOf(TempPermissionEntity ticket) {
        if (ticket.getApprovalFlowId() == null) {
            return null;
        }
        GovApprovalFlowEntity flow = flowMapper.selectById(ticket.getApprovalFlowId());
        return flow == null ? null : flow.getNotifyChannels();
    }

    /** 工单的可读描述，进通知正文与审计明细。 */
    private String describe(TempPermissionEntity ticket) {
        String target = switch (nullToEmpty(ticket.getGrantType())) {
            case GovConstants.GRANT_ROLE -> "角色 " + (ticket.getRoleId() == null ? "?" : ticket.getRoleId());
            case GovConstants.GRANT_PERMISSION ->
                    "权限点 " + (ticket.getPermissionId() == null ? "?" : ticket.getPermissionId());
            case GovConstants.GRANT_RESOURCE ->
                    "资源 " + nullToEmpty(ticket.getResource()) + ":" + GovActivationService.actionOf(ticket);
            default -> nullToEmpty(ticket.getGrantType());
        };
        return target + " / " + ticket.getDurationMinutes() + " 分钟";
    }

    private String renewReason(TempPermissionEntity origin, TempPermissionRenewRequest request) {
        String extra = trimToNull(request.getReason());
        String reason = "续期工单 " + origin.getTicketNo() + (extra == null ? "" : "：" + extra);
        return truncate(reason, REASON_MAX);
    }

    private String auditResource(TempPermissionEntity ticket) {
        return GovConstants.BIZ_TEMP_PERMISSION + ":" + ticket.getId();
    }

    private static boolean isTerminal(String status) {
        return GovConstants.TEMP_REJECTED.equals(status)
                || GovConstants.TEMP_EXPIRED.equals(status)
                || GovConstants.TEMP_REVOKED.equals(status)
                || GovConstants.TEMP_CANCELLED.equals(status);
    }

    private static String auditEventOf(String status) {
        return switch (nullToEmpty(status)) {
            case GovConstants.TEMP_REJECTED -> "temp_permission.rejected";
            case GovConstants.TEMP_CANCELLED -> "temp_permission.cancelled";
            case GovConstants.TEMP_REVOKED -> "temp_permission.revoked";
            case GovConstants.TEMP_EXPIRED -> "temp_permission.expired";
            default -> "temp_permission.closed";
        };
    }

    private static String statusTitle(String status) {
        return switch (nullToEmpty(status)) {
            case GovConstants.TEMP_REJECTED -> "临时权限申请被驳回";
            case GovConstants.TEMP_CANCELLED -> "临时权限申请已撤回";
            case GovConstants.TEMP_REVOKED -> "临时授权已被撤销";
            case GovConstants.TEMP_EXPIRED -> "临时授权已到期回收";
            default -> "临时权限工单已关闭";
        };
    }

    private static String statusBody(String status) {
        return switch (nullToEmpty(status)) {
            case GovConstants.TEMP_REJECTED -> "未获批准，未授予任何权限";
            case GovConstants.TEMP_CANCELLED -> "已撤回，未授予任何权限";
            case GovConstants.TEMP_REVOKED -> "的授权已提前回收";
            case GovConstants.TEMP_EXPIRED -> "的授权已到期回收";
            default -> "已关闭";
        };
    }

    private static boolean notBlank(String value) {
        return value != null && !value.isBlank();
    }

    private static String upper(String value) {
        return value == null || value.isBlank() ? null : value.trim().toUpperCase();
    }

    private static String trimToNull(String value) {
        if (value == null) {
            return null;
        }
        String trimmed = value.trim();
        return trimmed.isEmpty() ? null : trimmed;
    }

    /** 与 {@link GovActivationService#actionOf} 保持一致：动作缺省为全动作，不落 NULL。 */
    private static String defaultAction(String value) {
        String trimmed = trimToNull(value);
        return trimmed == null ? "*" : trimmed;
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
