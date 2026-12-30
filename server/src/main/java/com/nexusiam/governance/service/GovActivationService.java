package com.nexusiam.governance.service;

import com.nexusiam.authz.dto.RoleSaveRequest;
import com.nexusiam.authz.entity.PermissionEntity;
import com.nexusiam.authz.entity.RoleEntity;
import com.nexusiam.authz.service.PermissionService;
import com.nexusiam.authz.service.RoleService;
import com.nexusiam.authz.service.SubjectRoleService;
import com.nexusiam.authz.support.SubjectTypes;
import com.nexusiam.common.api.BizException;
import com.nexusiam.common.api.ErrorCode;
import com.nexusiam.common.tenant.TenantContext;
import com.nexusiam.governance.entity.TempPermissionEntity;
import com.nexusiam.governance.support.GovConstants;
import com.nexusiam.governance.support.GovTenants;
import com.nexusiam.policy.dto.PolicyUpsertRequest;
import com.nexusiam.policy.entity.PolicyEntity;
import com.nexusiam.policy.mapper.PolicyMapper;
import com.nexusiam.policy.service.PolicyService;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import java.time.LocalDateTime;
import java.util.List;
import java.util.Optional;
import java.util.regex.Pattern;

/**
 * 临时授权的落地与撤销。
 *
 * <p>三种授权类型都必须落到实际影响鉴权结果的存储上，这是本模块的核心约束：</p>
 * <ul>
 *   <li><b>ROLE</b>：直接绑定目标角色，{@code nxi_subject_role.expire_at} 承载时限。</li>
 *   <li><b>PERMISSION</b>：绑定一个只含该权限点的 <em>JIT 载体角色</em>。权限点无法直接挂到主体上：
 *       {@code AuthzQueryService#loadPermissionCodes} 只有「主体 → 生效角色 → 角色权限」这一条链，
 *       绕过角色写的授权不会进入 {@code UserPrincipal.permissionCodes}，
 *       {@code SecurityUtils.requirePermission} 也读取不到它。</li>
 *   <li><b>RESOURCE</b>：生成一条 PBAC 策略。资源+动作这种细粒度表达在 RBAC 中没有对应结构，
 *       由 {@code PolicyEngine} 承载。</li>
 * </ul>
 *
 * <p>载体角色编码 {@code JIT_PERM_<permissionId>} 与策略编码 {@code JIT-<ticketNo>} 都由业务主键推导，
 * 因此落地天然幂等（重试不产生第二份授权），也能反查，无需额外的列记录工单用了哪个载体。</p>
 */
@Slf4j
@Service
@RequiredArgsConstructor
public class GovActivationService {

    /** 资源标识允许的字符集。RESOURCE 型授权要拼进策略 DSL，先用白名单挡住注入。 */
    private static final Pattern SAFE_RESOURCE = Pattern.compile("^[A-Za-z0-9:_.*/\\-]{1,255}$");

    /** 动作允许的字符集，同样参与 DSL 拼接。 */
    private static final Pattern SAFE_ACTION = Pattern.compile("^[A-Za-z0-9:_\\-]{1,64}$");

    private final SubjectRoleService subjectRoleService;
    private final RoleService roleService;
    private final PermissionService permissionService;
    private final PolicyService policyService;
    private final PolicyMapper policyMapper;

    // ============================== 提交前校验 ==============================

    /** 资源与动作的格式校验，必须在受理申请时就做，否则错误会推迟到审批通过后才暴露。 */
    public void validateResourceGrant(TempPermissionEntity ticket) {
        if (!GovConstants.GRANT_RESOURCE.equals(ticket.getGrantType())) {
            return;
        }
        String resource = ticket.getResource();
        if (resource == null || resource.isBlank()) {
            throw new BizException(ErrorCode.BAD_REQUEST, "资源型临时授权必须指定资源标识");
        }
        if (!SAFE_RESOURCE.matcher(resource).matches()) {
            throw new BizException(ErrorCode.BAD_REQUEST,
                    "资源标识只允许字母、数字与 : _ . * / - 字符：" + resource);
        }
        String action = actionOf(ticket);
        if (!SAFE_ACTION.matcher(action).matches()) {
            throw new BizException(ErrorCode.BAD_REQUEST,
                    "动作只允许字母、数字与 : _ - 字符：" + action);
        }
    }

    /**
     * 时限授权的目标必须落在租户自己的目录里，平台目录（{@code tenant_id = 0}）的角色与权限点一律拒绝，
     * 且<b>刻意不看调用方身份</b>：落地重试跑在 {@code TenantContext.runAs(tenant, true, true)} 下，
     * {@code SecurityUtils.isPlatformAdmin()} 恒为真，任何「平台管理员放行」的豁免在此都不构成守卫。
     */
    public void rejectPlatformTarget(Long ownerTenantId, String label) {
        if (isPlatformDirectory(ownerTenantId)) {
            throw new BizException(ErrorCode.OPERATION_NOT_ALLOWED,
                    "平台内置目标不可用于时限授权: " + label);
        }
    }

    /**
     * 工单目标是否指向平台目录，供 {@code TempPermissionService#reconcile} 把早期落库的 APPROVED 工单
     * 收口成终结态而不是重试落地；目标已被删除时返回 false，由落地路径按「不存在」处理。
     */
    public boolean isPlatformTarget(Long tenantId, TempPermissionEntity ticket) {
        if (GovConstants.GRANT_ROLE.equals(ticket.getGrantType()) && ticket.getRoleId() != null) {
            return roleService.rolesByIds(tenantId, List.of(ticket.getRoleId())).stream()
                    .anyMatch(role -> isPlatformDirectory(role.getTenantId()));
        }
        if (GovConstants.GRANT_PERMISSION.equals(ticket.getGrantType()) && ticket.getPermissionId() != null) {
            return permissionService.findByIds(tenantId, List.of(ticket.getPermissionId())).stream()
                    .anyMatch(permission -> isPlatformDirectory(permission.getTenantId()));
        }
        return false;
    }

    /**
     * 主体是否已经永久持有目标角色。
     *
     * <p>必须挡住这种申请：{@code nxi_subject_role} 的唯一键是 (主体, 角色, 组织范围)，
     * 时限授权会 upsert 到同一行并写入 expire_at，把永久授权降级成临时授权，
     * 到期回收时会连主体原有的权限一起收走。这是静默的数据破坏，只能在入口拦。</p>
     */
    public boolean hasPermanentRole(Long tenantId, TempPermissionEntity ticket) {
        Long roleId = resolveRoleId(tenantId, ticket);
        if (roleId == null) {
            return false;
        }
        return holdsPermanentRole(tenantId, ticket.getSubjectType(), ticket.getSubjectId(), roleId);
    }

    /** 主体当前生效的绑定里，是否有一条该角色的永久绑定（{@code expire_at} 为空）。 */
    private boolean holdsPermanentRole(Long tenantId, String subjectType, Long subjectId, Long roleId) {
        return subjectRoleService.listEffective(tenantId, subjectType, subjectId).stream()
                .anyMatch(vo -> roleId.equals(vo.getRoleId()) && vo.getExpireAt() == null);
    }

    /** 职责分离预检，返回冲突的角色编码列表；空表示无冲突。 */
    public List<String> sodConflicts(Long tenantId, TempPermissionEntity ticket) {
        Long roleId = resolveRoleId(tenantId, ticket);
        if (roleId == null) {
            return List.of();
        }
        return subjectRoleService.checkSeparationOfDuty(tenantId, ticket.getSubjectType(),
                ticket.getSubjectId(), roleId);
    }

    // ============================== 落地 ==============================

    /**
     * 把已批准的工单落成真实授权。
     *
     * @return 授权落点的可读描述，写入工单视图与审计明细
     * @throws BizException 目标角色不可授予、权限点不可见或策略语法非法时抛出，由调用方决定降级方式
     */
    @Transactional(rollbackFor = Exception.class)
    public String activate(Long tenantId, TempPermissionEntity ticket, String operator) {
        return switch (ticket.getGrantType()) {
            case GovConstants.GRANT_ROLE -> activateRole(tenantId, ticket, ticket.getRoleId(), operator);
            case GovConstants.GRANT_PERMISSION -> activatePermission(tenantId, ticket, operator);
            case GovConstants.GRANT_RESOURCE -> activateResource(tenantId, ticket, operator);
            default -> throw new BizException(ErrorCode.BAD_REQUEST,
                    "不支持的授权类型: " + ticket.getGrantType());
        };
    }

    private String activateRole(Long tenantId, TempPermissionEntity ticket, Long roleId, String operator) {
        if (roleId == null) {
            throw new BizException(ErrorCode.BAD_REQUEST, "角色型临时授权必须指定角色");
        }
        RoleEntity role = roleService.requireGrantableRole(tenantId, roleId);
        rejectPlatformTarget(role.getTenantId(), role.getCode());
        rejectPermanentConflict(tenantId, ticket, role.getId(), role.getCode());
        subjectRoleService.grant(tenantId, ticket.getSubjectType(), ticket.getSubjectId(), role.getId(), null,
                GovConstants.SOURCE_APPROVAL, ticket.getEffectiveAt(), ticket.getExpireAt(), ticket.getId(),
                ticket.getReason(), operator, false);
        return "ROLE:" + role.getCode();
    }

    private String activatePermission(Long tenantId, TempPermissionEntity ticket, String operator) {
        if (ticket.getPermissionId() == null) {
            throw new BizException(ErrorCode.BAD_REQUEST, "权限点型临时授权必须指定权限点");
        }
        PermissionEntity permission = permissionService.requireVisible(tenantId, ticket.getPermissionId());
        rejectPlatformTarget(permission.getTenantId(), permission.getCode());
        Long carrierRoleId = ensureCarrierRole(tenantId, permission);
        rejectPermanentConflict(tenantId, ticket, carrierRoleId, carrierRoleCode(permission.getId()));
        subjectRoleService.grant(tenantId, ticket.getSubjectType(), ticket.getSubjectId(), carrierRoleId, null,
                GovConstants.SOURCE_APPROVAL, ticket.getEffectiveAt(), ticket.getExpireAt(), ticket.getId(),
                ticket.getReason(), operator, false);
        return "ROLE:" + carrierRoleCode(permission.getId()) + "(权限点 " + permission.getCode() + ")";
    }

    /**
     * 落地前的最后一道闸：主体是不是在这张工单落地之前就已经永久持有要绑定的角色。
     *
     * <p>受理期那道闸（{@code TempPermissionService#validateTarget} → {@link #hasPermanentRole}）
     * 覆盖不到受理至审批通过这一段：管理员手工授予、组继承变更、同步任务下发都可能让主体
     * 在此期间拿到永久绑定。落地时再 upsert 会把该永久授权改写成带到期时间的临时绑定，
     * 到期连主体原有的权限一起收走，而报告上写的是「已按工单到期回收」。</p>
     *
     * <p>判据与受理期同口径（{@link #holdsPermanentRole}）：主体当前生效的绑定里
     * 只要有一条该角色的永久绑定就拒绝落地。</p>
     */
    private void rejectPermanentConflict(Long tenantId, TempPermissionEntity ticket, Long roleId, String roleLabel) {
        if (roleId == null) {
            return;
        }
        if (!holdsPermanentRole(tenantId, ticket.getSubjectType(), ticket.getSubjectId(), roleId)) {
            return;
        }
        throw new BizException(ErrorCode.OPERATION_NOT_ALLOWED,
                "主体已永久持有角色 " + roleLabel + "，这张工单不能落地："
                        + "落地会把那条永久授权改写成带到期时间的绑定，到期后连本来就有的权限一起被回收。"
                        + "请先回收该永久授权，或改用其他授权方式");
    }

    /**
     * 确保权限点的 JIT 载体角色存在且只绑定这一个权限点。
     *
     * <p>载体角色是系统生成的技术产物，因此显式标注「请勿手工绑定成员」：加入永久成员后到期回收会误回收，
     * 而该角色的编码无法体现它属于临时授权。</p>
     */
    private Long ensureCarrierRole(Long tenantId, PermissionEntity permission) {
        String code = carrierRoleCode(permission.getId());
        Optional<RoleEntity> existing = roleService.findByCode(tenantId, code);
        if (existing.isPresent()) {
            RoleEntity role = existing.get();
            List<Long> bound = roleService.permissionIdsOf(tenantId, role.getId());
            if (bound.size() != 1 || !permission.getId().equals(bound.get(0))) {
                // 载体角色被修改过（多绑了权限点）则纠正，否则时限授权会一并授予其他权限
                roleService.bindPermissions(tenantId, role.getId(), List.of(permission.getId()));
                log.warn("JIT 载体角色权限点被改动，已纠正 role={} tenant={}", code, tenantId);
            }
            if (!RoleService.STATUS_ACTIVE.equals(role.getStatus())) {
                if (GovTenants.canMutate(role.getTenantId(), tenantId)) {
                    roleService.changeStatus(tenantId, role.getId(), RoleService.STATUS_ACTIVE);
                } else {
                    log.warn("JIT 载体角色由平台下发且处于停用状态，租户无法启用 role={} tenant={}", code, tenantId);
                }
            }
            return role.getId();
        }
        RoleSaveRequest request = new RoleSaveRequest();
        request.setCode(code);
        request.setName("临时授权载体：" + permission.getName());
        request.setDescription("由临时权限模块自动生成，仅承载权限点 " + permission.getCode()
                + "，成员一律带到期时间，请勿手工绑定永久成员");
        request.setType(RoleService.TYPE_CUSTOM);
        request.setScopeType("TENANT");
        request.setMaxMembers(0);
        request.setRiskLevel(permission.getRiskLevel() == null ? GovConstants.RISK_LOW : permission.getRiskLevel());
        request.setReviewIntervalDays(0);
        request.setStatus(RoleService.STATUS_ACTIVE);
        request.setPermissionIds(List.of(permission.getId()));
        return roleService.create(tenantId, request);
    }

    private String activateResource(Long tenantId, TempPermissionEntity ticket, String operator) {
        validateResourceGrant(ticket);
        String policyCode = jitPolicyCode(ticket.getTicketNo());
        PolicyEntity existing = policyMapper.selectByCode(tenantId, policyCode);
        if (existing != null) {
            if (existing.getEnabled() == null || existing.getEnabled() != 1) {
                // 续期或重试场景：策略还在，只是被到期清扫停用了，重新启用即可
                withTenant(tenantId, () -> policyService.setEnabled(existing.getId(), true,
                        "临时权限工单 " + ticket.getTicketNo() + " 重新生效"));
            }
            return "POLICY:" + policyCode;
        }
        String subjectType = SubjectTypes.normalize(ticket.getSubjectType());
        String action = actionOf(ticket);
        String dsl = """
                policy "临时授权：%s" {
                  effect = ALLOW
                  priority = 50
                  description = "工单 %s 自动生成的时限授权，到期 %s 由治理模块自动停用"
                  subjectType = "%s"
                  resource = "%s"
                  action in ["%s"]

                  when {
                    subject.id == "%d"
                  }
                }""".formatted(
                escape(ticket.getTicketNo()),
                escape(ticket.getTicketNo()),
                ticket.getExpireAt() == null ? "未设置" : ticket.getExpireAt().toString(),
                escape(subjectType),
                escape(ticket.getResource()),
                escape(action),
                ticket.getSubjectId());

        PolicyUpsertRequest request = new PolicyUpsertRequest();
        request.setCode(policyCode);
        request.setName("临时授权：" + ticket.getTicketNo());
        request.setDescription("临时权限工单 " + ticket.getTicketNo() + " 自动生成；申请人 "
                + ticket.getApplicantId() + "，理由：" + truncate(ticket.getReason(), 200));
        request.setModel("PBAC");
        request.setDefinitionType("DSL");
        request.setDefinition(dsl);
        request.setResourceScope(ticket.getResource());
        request.setActionScope(action);
        request.setPriority(50);
        request.setEffectOnMatch("ALLOW");
        request.setEnabled(true);
        request.setDryRun(false);
        request.setValidate(true);
        request.setChangeSummary("临时权限工单 " + ticket.getTicketNo() + " 审批通过，操作者 " + operator);
        withTenant(tenantId, () -> policyService.create(request, tenantId, false));
        return "POLICY:" + policyCode;
    }

    // ============================== 撤销 ==============================

    /**
     * 撤销已落地的授权。幂等：授权已经不存在（被别的流程收走、策略被删）时静默返回，
     * 因为到期清扫、人工回收、审查回收三条链路可能同时指向同一份授权。
     *
     * <p>角色型只收本工单落地的那条绑定（按 {@code grant_ticket_id} 定位），不按「主体 + 角色」整片收：
     * 工单落地时 orgId 为 null，整片收会把该主体在各组织范围下的永久绑定一起带走。</p>
     */
    @Transactional(rollbackFor = Exception.class)
    public void deactivate(Long tenantId, TempPermissionEntity ticket, String reason, String operator) {
        switch (ticket.getGrantType()) {
            case GovConstants.GRANT_ROLE -> {
                if (ticket.getRoleId() != null) {
                    subjectRoleService.revokeByTicket(tenantId, ticket.getSubjectType(), ticket.getSubjectId(),
                            ticket.getRoleId(), ticket.getId(), reason, operator);
                }
            }
            case GovConstants.GRANT_PERMISSION -> {
                String code = carrierRoleCode(ticket.getPermissionId());
                Optional<Long> carrierRoleId = roleService.findRoleId(tenantId, code);
                if (carrierRoleId.isPresent()) {
                    subjectRoleService.revokeByTicket(tenantId, ticket.getSubjectType(), ticket.getSubjectId(),
                            carrierRoleId.get(), ticket.getId(), reason, operator);
                }
            }
            case GovConstants.GRANT_RESOURCE -> {
                String policyCode = jitPolicyCode(ticket.getTicketNo());
                PolicyEntity policy = policyMapper.selectByCode(tenantId, policyCode);
                if (policy != null && (policy.getEnabled() == null || policy.getEnabled() == 1)) {
                    withTenant(tenantId, () -> policyService.setEnabled(policy.getId(), false, reason));
                }
            }
            default -> throw new BizException(ErrorCode.BAD_REQUEST,
                    "不支持的授权类型: " + ticket.getGrantType());
        }
    }

    /**
     * 续期：改写已落地授权的到期时间。
     *
     * <p>角色型走 {@code SubjectRoleService#grant} 的 upsert 路径（同时刷新缓存、写审计、发事件）；
     * 资源型只改写策略正文里的到期说明并重新启用 —— 策略本身没有到期列，时限由工单驱动。</p>
     */
    @Transactional(rollbackFor = Exception.class)
    public void extend(Long tenantId, TempPermissionEntity ticket, LocalDateTime newExpireAt, String operator) {
        switch (ticket.getGrantType()) {
            case GovConstants.GRANT_ROLE, GovConstants.GRANT_PERMISSION -> {
                Long roleId = resolveRoleId(tenantId, ticket);
                if (roleId == null) {
                    throw new BizException(ErrorCode.NOT_FOUND, "原授权已不存在，无法续期，请重新申请");
                }
                subjectRoleService.grant(tenantId, ticket.getSubjectType(), ticket.getSubjectId(), roleId, null,
                        GovConstants.SOURCE_APPROVAL, ticket.getEffectiveAt(), newExpireAt, ticket.getId(),
                        "续期：" + truncate(ticket.getReason(), 200), operator, false);
            }
            case GovConstants.GRANT_RESOURCE -> {
                String policyCode = jitPolicyCode(ticket.getTicketNo());
                PolicyEntity policy = policyMapper.selectByCode(tenantId, policyCode);
                if (policy == null) {
                    // 策略被清理过，按新建处理，保证续期后授权确实存在
                    activateResource(tenantId, ticket, operator);
                    return;
                }
                if (policy.getEnabled() == null || policy.getEnabled() != 1) {
                    withTenant(tenantId, () -> policyService.setEnabled(policy.getId(), true,
                            "临时权限工单 " + ticket.getTicketNo() + " 续期至 " + newExpireAt));
                }
            }
            default -> throw new BizException(ErrorCode.BAD_REQUEST,
                    "不支持的授权类型: " + ticket.getGrantType());
        }
    }

    /** 工单对应的角色 ID：ROLE 型是目标角色本身，PERMISSION 型是载体角色，RESOURCE 型为 null。 */
    public Long resolveRoleId(Long tenantId, TempPermissionEntity ticket) {
        if (GovConstants.GRANT_ROLE.equals(ticket.getGrantType())) {
            return ticket.getRoleId();
        }
        if (GovConstants.GRANT_PERMISSION.equals(ticket.getGrantType())) {
            return ticket.getPermissionId() == null ? null
                    : roleService.findRoleId(tenantId, carrierRoleCode(ticket.getPermissionId())).orElse(null);
        }
        return null;
    }

    public static String carrierRoleCode(Long permissionId) {
        return GovConstants.JIT_ROLE_PREFIX + permissionId;
    }

    public static String jitPolicyCode(String ticketNo) {
        return GovConstants.JIT_POLICY_PREFIX + ticketNo;
    }

    public static String actionOf(TempPermissionEntity ticket) {
        return ticket.getAction() == null || ticket.getAction().isBlank() ? "*" : ticket.getAction().trim();
    }

    // ============================== 内部工具 ==============================

    private static boolean isPlatformDirectory(Long ownerTenantId) {
        return ownerTenantId != null && ownerTenantId == TenantContext.PLATFORM_TENANT_ID;
    }

    /**
     * 在指定租户上下文中执行策略写入。
     *
     * <p>{@code PolicyService} 的写路径会调 {@code SecurityUtils.requireSameTenant}，
     * 定时任务线程既无 SecurityContext 也无 TenantContext，不显式切换会被自己的租户校验拒绝。</p>
     */
    private static <T> T withTenant(Long tenantId, java.util.function.Supplier<T> action) {
        return TenantContext.runAs(tenantId, true, true, action);
    }

    /** DSL 字符串字面量转义：资源标识与工单号都来自用户输入，不能让它们提前闭合引号。 */
    private static String escape(String raw) {
        if (raw == null) {
            return "";
        }
        return raw.replace("\\", "\\\\")
                .replace("\"", "\\\"")
                .replace("\r", " ")
                .replace("\n", " ")
                .replace("\t", " ");
    }

    private static String truncate(String value, int max) {
        if (value == null) {
            return null;
        }
        return value.length() <= max ? value : value.substring(0, max);
    }
}
