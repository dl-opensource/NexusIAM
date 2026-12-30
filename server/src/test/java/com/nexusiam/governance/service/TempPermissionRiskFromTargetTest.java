package com.nexusiam.governance.service;

import com.nexusiam.authz.entity.PermissionEntity;
import com.nexusiam.authz.entity.RoleEntity;
import com.nexusiam.authz.service.PermissionService;
import com.nexusiam.authz.service.RoleService;
import com.nexusiam.authz.support.AppScopes;
import com.nexusiam.common.api.BizException;
import com.nexusiam.common.api.ErrorCode;
import com.nexusiam.common.event.IdentityEventPublisher;
import com.nexusiam.governance.dto.ApprovalMatchContext;
import com.nexusiam.governance.dto.TempPermissionRenewRequest;
import com.nexusiam.governance.dto.TempPermissionRequest;
import com.nexusiam.governance.entity.TempPermissionEntity;
import com.nexusiam.governance.mapper.GovApprovalFlowMapper;
import com.nexusiam.governance.mapper.TempPermissionMapper;
import com.nexusiam.governance.support.GovAudit;
import com.nexusiam.governance.support.GovConstants;
import com.nexusiam.identity.principal.UserPrincipal;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.mockito.ArgumentCaptor;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.core.context.SecurityContextHolder;

import java.lang.reflect.Field;
import java.lang.reflect.Method;
import java.lang.reflect.Modifier;
import java.time.LocalDateTime;
import java.util.Arrays;
import java.util.List;
import java.util.concurrent.atomic.AtomicReference;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

/**
 * 临时权限的风险等级只能由目标自身的 {@code risk_level} 决定（纯 Mockito，无 Spring 上下文/DB）。
 *
 * <p>约束是风险等级默认按目标角色的风险匹配。第一条缺陷链：申请入参里若有一个
 * {@code riskLevel}，申请人为一个 CRITICAL 角色填 LOW，即命中零审批节点的 {@code FLOW_LOW_RISK}，
 * {@code ApprovalTaskService.finishWithoutApprover} 见 LOW 即直接 APPROVED，全程没有人工审批人。</p>
 *
 * <p>移除该入参后仍存在一条方向相反、后果相同的路径：{@code resolveRiskLevel(pinned, inherent)} 把工单上
 * 任何合法等级都视为「服务端已固定」并直接返回，因此 {@code buildTicket} 里一个
 * {@code .riskLevel(RISK_LOW)} 的默认值即可永久覆盖目标的固有风险，每一张工单都变 LOW，
 * 绕过条件从「申请人主动填写」变为「无条件生效」。{@link #buildTicketLeavesRiskUnsetBeforeValidation()}
 * 与 {@link #applyTakesRiskFromTargetRole()} 一前一后断言这一条。</p>
 *
 * <p>本类断言的是 {@code validateTarget} 的<b>受理期守卫</b>这一整层，不止风险等级：应用命名空间边界
 * （{@link #applyRejectsAnApplicationScopedPermission()}）也在这里，理由相同：所有会使授权落地
 * 失败的检查都必须在受理期完成，否则用户完成一轮审批后才发现取不到权限。</p>
 */
class TempPermissionRiskFromTargetTest {

    private static final Long TENANT = 7L;
    private static final Long ACTOR = 9L;
    private static final Long ROLE_ID = 41L;
    private static final Long PERMISSION_ID = 42L;
    private static final String OPERATOR = "alice";

    private TempPermissionMapper mapper;
    private ApprovalTaskService approvalTaskService;
    private GovActivationService activationService;
    private RoleService roleService;
    private PermissionService permissionService;
    private TempPermissionService service;

    /** {@code mapper.insert} 收到的工单。断言的对象是它，不是 apply 返回的 VO。 */
    private final AtomicReference<TempPermissionEntity> inserted = new AtomicReference<>();

    @BeforeEach
    void setUp() {
        mapper = mock(TempPermissionMapper.class);
        approvalTaskService = mock(ApprovalTaskService.class);
        activationService = mock(GovActivationService.class);
        roleService = mock(RoleService.class);
        permissionService = mock(PermissionService.class);
        GovDirectory directory = mock(GovDirectory.class);
        service = new TempPermissionService(mapper, mock(GovApprovalFlowMapper.class),
                approvalTaskService, activationService, directory, mock(GovNotifier.class),
                mock(GovAudit.class), roleService, permissionService, mock(IdentityEventPublisher.class));

        when(mapper.insert(any(TempPermissionEntity.class))).thenAnswer(invocation -> {
            TempPermissionEntity ticket = invocation.getArgument(0);
            // 真实环境由数据库回填主键。不回填的话 apply 末尾的 detail() 会拿着 id=null 去
            // requireTicket，直接抛 NOT_FOUND，测试就永远走不到风险等级的断言
            ticket.setId(77L);
            inserted.set(ticket);
            return 1;
        });
        when(mapper.selectOne(any())).thenAnswer(invocation -> inserted.get());
        when(directory.userExists(TENANT, ACTOR)).thenReturn(true);
        when(activationService.hasPermanentRole(any(), any())).thenReturn(false);
        when(activationService.sodConflicts(any(), any())).thenReturn(List.of());

        SecurityContextHolder.getContext().setAuthentication(
                new UsernamePasswordAuthenticationToken(principal(), null, List.of()));
    }

    @AfterEach
    void tearDown() {
        SecurityContextHolder.clearContext();
    }

    // ============================== 申请 ==============================

    @Test
    @DisplayName("申请 CRITICAL 角色：工单与送进审批引擎的上下文都必须是 CRITICAL，不是 LOW")
    void applyTakesRiskFromTargetRole() {
        when(roleService.requireGrantableRole(TENANT, ROLE_ID)).thenReturn(role(GovConstants.RISK_CRITICAL));

        service.apply(TENANT, roleRequest(), OPERATOR);

        assertEquals(GovConstants.RISK_CRITICAL, inserted.get().getRiskLevel(),
                "落库的风险等级必须取目标角色自身的 risk_level；落成 LOW 就会命中零审批节点的"
                        + " FLOW_LOW_RISK，被 finishWithoutApprover 直接自动批准");
        assertEquals(GovConstants.RISK_CRITICAL, capturedContext().getRiskLevel(),
                "送进审批引擎做命中判定的上下文必须与工单同源，否则引擎按 LOW 匹配到宽松流程");
    }

    @Test
    @DisplayName("申请 HIGH 权限点：走 PERMISSION 分支，同样只认权限点自身的 risk_level")
    void applyTakesRiskFromTargetPermission() {
        when(permissionService.requireVisible(TENANT, PERMISSION_ID))
                .thenReturn(permission(GovConstants.RISK_HIGH));

        service.apply(TENANT, permissionRequest(), OPERATOR);

        assertEquals(GovConstants.RISK_HIGH, inserted.get().getRiskLevel(),
                "权限点型申请的风险等级同样只能来自目标自身");
        assertEquals(GovConstants.RISK_HIGH, capturedContext().getRiskLevel());
    }

    // ============================== 应用命名空间边界 ==============================

    @Test
    @DisplayName("拒绝业务应用的权限点在受理期即被：落地时才失败会使用户完成一轮无效审批")
    void applyRejectsAnApplicationScopedPermission() {
        when(permissionService.requireVisible(TENANT, PERMISSION_ID))
                .thenReturn(permission(GovConstants.RISK_HIGH, 5L));

        BizException exception = assertThrows(BizException.class,
                () -> service.apply(TENANT, permissionRequest(), OPERATOR));

        assertEquals(ErrorCode.OPERATION_NOT_ALLOWED, exception.getErrorCode());
        assertTrue(exception.getMessage().contains("user:export"),
                "错误信息必须点名是哪个权限点，否则管理员无从判断该走哪条授权路径：" + exception.getMessage());
        verify(mapper, never()).insert(any(TempPermissionEntity.class));
        verify(approvalTaskService, never()).start(any(), any(), any(), any(), any(), any(), any());
    }

    @Test
    @DisplayName("平台档的权限点照常受理——边界只挡业务应用，不挡 IAM 自己")
    void applyAcceptsAPlatformScopedPermission() {
        when(permissionService.requireVisible(TENANT, PERMISSION_ID))
                .thenReturn(permission(GovConstants.RISK_HIGH, AppScopes.PLATFORM_APP_ID));

        service.apply(TENANT, permissionRequest(), OPERATOR);

        assertEquals(GovConstants.RISK_HIGH, inserted.get().getRiskLevel());
    }

    @Test
    @DisplayName("角色型刻意不受这条边界约束：业务应用的角色正是时限授权该管的对象")
    void applyStillAcceptsAnApplicationScopedRole() {
        // 角色型落地只写 nxi_subject_role，不做权限点绑定，不存在跨应用失败；
        // 而「给某应用的角色加到期时间」与「给平台角色加到期时间」本来就是同一件事
        when(roleService.requireGrantableRole(TENANT, ROLE_ID)).thenReturn(role(GovConstants.RISK_HIGH, 5L));

        service.apply(TENANT, roleRequest(), OPERATOR);

        assertEquals(GovConstants.RISK_HIGH, inserted.get().getRiskLevel(),
                "应用角色被受理时，风险等级同样只能取目标角色自身的 risk_level");
    }

    // ============================== 续期 ==============================

    @Test
    @DisplayName("续期沿用原工单等级：目标角色事后降到 LOW，也不能把 CRITICAL 续成 LOW")
    void renewKeepsOriginRiskWhenTargetHasSinceDropped() {
        TempPermissionEntity origin = activeOriginTicket(GovConstants.RISK_CRITICAL);
        // renew 先用 selectOne 读原工单，setUp 里那条「回读刚插入的工单」的桩必须让位
        when(mapper.selectOne(any())).thenReturn(origin);
        // 原工单生效期间角色被降险：续期若按目标重算就会拿到 LOW
        when(roleService.requireGrantableRole(TENANT, ROLE_ID)).thenReturn(role(GovConstants.RISK_LOW));

        service.renew(TENANT, origin.getId(), renewRequest(), OPERATOR);

        assertEquals(GovConstants.RISK_CRITICAL, inserted.get().getRiskLevel(),
                "续期必须沿用原工单的风险等级：重算成 LOW 会让延长授权命中零审批节点的自动审批流程");
        assertEquals(GovConstants.RISK_CRITICAL, capturedContext().getRiskLevel());
    }

    // ============================== 机制本身 ==============================

    @Test
    @DisplayName("buildTicket 出来的工单在 validateTarget 之前不带风险等级")
    void buildTicketLeavesRiskUnsetBeforeValidation() throws Exception {
        Method buildTicket = TempPermissionService.class.getDeclaredMethod("buildTicket",
                long.class, TempPermissionRequest.class, UserPrincipal.class, LocalDateTime.class);
        buildTicket.setAccessible(true);
        TempPermissionEntity ticket = (TempPermissionEntity) buildTicket.invoke(
                service, TENANT, roleRequest(), principal(), LocalDateTime.now());

        assertNull(ticket.getRiskLevel(),
                "buildTicket 必须把风险等级留空，交给 validateTarget 按目标自身的 risk_level 定。"
                        + "在这里预设任何合法等级都会被 resolveRiskLevel 视为「已固定」而永久覆盖固有风险");
        assertEquals(GovConstants.GRANT_ROLE, ticket.getGrantType());
        assertEquals(ROLE_ID, ticket.getRoleId());
    }

    @Test
    @DisplayName("resolveRiskLevel 的优先级为「已固定 > 固有 > LOW」，非法取值不算已固定")
    void resolveRiskLevelPrefersPinnedThenInherent() throws Exception {
        Method resolve = TempPermissionService.class.getDeclaredMethod("resolveRiskLevel",
                String.class, String.class);
        resolve.setAccessible(true);

        assertEquals(GovConstants.RISK_CRITICAL, resolve.invoke(service, null, GovConstants.RISK_CRITICAL),
                "没有固定值时必须取目标固有风险");
        assertEquals(GovConstants.RISK_CRITICAL,
                resolve.invoke(service, GovConstants.RISK_CRITICAL, GovConstants.RISK_LOW),
                "已固定时沿用该固定值（续期依据这一条）");
        assertEquals(GovConstants.RISK_LOW, resolve.invoke(service, null, null),
                "两者都没有才回落 LOW");
        assertEquals(GovConstants.RISK_LOW, resolve.invoke(service, "申请人乱填的", GovConstants.RISK_LOW),
                "不在四个等级之内的取值不得被视为固定值");
    }

    // ============================== 绕过把手必须真的不存在 ==============================

    @Test
    @DisplayName("申请入参里不许再有 flowId / riskLevel：这两个字段就是绕过审批的把手")
    void requestCarriesNoFlowOrRiskOverride() {
        List<String> fields = declaredFieldNames(TempPermissionRequest.class);
        // 先证明反射读到了东西，否则字段被整体改名时下面那条断言会静默通过
        assertTrue(fields.contains("grantType") && fields.contains("roleId"),
                "反射不到 TempPermissionRequest 的字段，本断言已经空转：" + fields);

        List<String> banned = fields.stream()
                .filter(name -> name.equalsIgnoreCase("flowId") || name.equalsIgnoreCase("riskLevel"))
                .toList();
        assertTrue(banned.isEmpty(),
                "TempPermissionRequest 又出现了 " + banned + "：申请人填 riskLevel=LOW、或挑一条零审批节点"
                        + "的流程，都能让高风险申请被自动批准。风险等级只由目标自身的 risk_level 决定，"
                        + "审批流只由 match_conditions 命中决定");
    }

    @Test
    @DisplayName("审批引擎不许再留「指定流程」这个入口")
    void approvalEngineExposesNoFlowPinningEntry() {
        List<Method> starts = Arrays.stream(ApprovalTaskService.class.getDeclaredMethods())
                .filter(method -> "start".equals(method.getName()))
                .toList();
        assertEquals(1, starts.size(), "审批引擎只能有一个发起入口，多一个重载就多一条绕过命中判定的路");
        assertEquals(7, starts.get(0).getParameterCount(),
                "start 的参数个数变了。额外的 requestedFlowId 参数会短路 match_conditions 命中判定、"
                        + "只校验流程的 status 与 businessType，等于让申请人自己挑审批流");
        assertTrue(Arrays.stream(ApprovalTaskService.class.getDeclaredMethods())
                        .noneMatch(method -> "resolveFlow".equals(method.getName())),
                "resolveFlow 就是那个短路命中判定的方法。删掉它才叫修好——留一个永远传 null 的参数，"
                        + "只是把绕过机制留在引擎里等下一个业务处理器接线");
    }

    // ============================== 桩与断言辅助 ==============================

    private static UserPrincipal principal() {
        return UserPrincipal.builder()
                .id(ACTOR)
                .tenantId(TENANT)
                .username(OPERATOR)
                .principalType(UserPrincipal.TYPE_USER)
                .build();
    }

    private static TempPermissionRequest roleRequest() {
        TempPermissionRequest request = new TempPermissionRequest();
        request.setGrantType(GovConstants.GRANT_ROLE);
        request.setRoleId(ROLE_ID);
        request.setReason("季度审计需要只读生产库");
        request.setDurationMinutes(120);
        return request;
    }

    private static TempPermissionRequest permissionRequest() {
        TempPermissionRequest request = new TempPermissionRequest();
        request.setGrantType(GovConstants.GRANT_PERMISSION);
        request.setPermissionId(PERMISSION_ID);
        request.setReason("临时导出用户清单");
        request.setDurationMinutes(120);
        return request;
    }

    private static TempPermissionRenewRequest renewRequest() {
        TempPermissionRenewRequest request = new TempPermissionRenewRequest();
        request.setAdditionalMinutes(480);
        request.setReason("审计还没做完，再延一天");
        return request;
    }

    private static RoleEntity role(String riskLevel) {
        return role(riskLevel, AppScopes.PLATFORM_APP_ID);
    }

    private static RoleEntity role(String riskLevel, Long appId) {
        return RoleEntity.builder()
                .id(ROLE_ID)
                .tenantId(TENANT)
                .code("DBA_READONLY")
                .name("数据库只读管理员")
                .appId(appId)
                .riskLevel(riskLevel)
                .status("ACTIVE")
                .build();
    }

    private static PermissionEntity permission(String riskLevel) {
        return permission(riskLevel, AppScopes.PLATFORM_APP_ID);
    }

    private static PermissionEntity permission(String riskLevel, Long appId) {
        return PermissionEntity.builder()
                .id(PERMISSION_ID)
                .tenantId(TENANT)
                .code("user:export")
                .name("导出用户")
                .appId(appId)
                .riskLevel(riskLevel)
                .status("ACTIVE")
                .build();
    }

    /** 一张已生效、由本人申请、目标是一个角色的原工单——续期的全部前置条件。 */
    private static TempPermissionEntity activeOriginTicket(String riskLevel) {
        return TempPermissionEntity.builder()
                .id(55L)
                .tenantId(TENANT)
                .ticketNo("TP20260101000000abcd1234")
                .applicantId(ACTOR)
                .applicantType(UserPrincipal.TYPE_USER)
                .subjectType("USER")
                .subjectId(ACTOR)
                .grantType(GovConstants.GRANT_ROLE)
                .roleId(ROLE_ID)
                .reason("季度审计需要只读生产库")
                .durationMinutes(120)
                .effectiveAt(LocalDateTime.now().minusHours(1))
                .expireAt(LocalDateTime.now().plusHours(1))
                .status(GovConstants.TEMP_ACTIVE)
                .riskLevel(riskLevel)
                .autoApproved(0)
                .notifiedBefore(0)
                .build();
    }

    private ApprovalMatchContext capturedContext() {
        ArgumentCaptor<ApprovalMatchContext> captor = ArgumentCaptor.forClass(ApprovalMatchContext.class);
        verify(approvalTaskService).start(any(), any(), any(), any(), any(), captor.capture(), any());
        return captor.getValue();
    }

    private static List<String> declaredFieldNames(Class<?> type) {
        return Arrays.stream(type.getDeclaredFields())
                .filter(field -> !field.isSynthetic() && !Modifier.isStatic(field.getModifiers()))
                .map(Field::getName)
                .toList();
    }
}
