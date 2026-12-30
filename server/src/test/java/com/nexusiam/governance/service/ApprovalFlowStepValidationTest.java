package com.nexusiam.governance.service;

import com.nexusiam.common.api.BizException;
import com.nexusiam.common.api.ErrorCode;
import com.nexusiam.common.tenant.TenantContext;
import com.nexusiam.governance.dto.ApprovalFlowSaveRequest;
import com.nexusiam.governance.dto.ApprovalStep;
import com.nexusiam.governance.entity.GovApprovalFlowEntity;
import com.nexusiam.governance.mapper.GovApprovalFlowMapper;
import com.nexusiam.governance.mapper.GovApprovalTaskMapper;
import com.nexusiam.identity.principal.UserPrincipal;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.mockito.ArgumentCaptor;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.core.context.SecurityContextHolder;

import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;

import static org.junit.jupiter.api.Assertions.assertDoesNotThrow;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyLong;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.verifyNoInteractions;
import static org.mockito.Mockito.when;

/**
 * 审批节点的审批人字段在保存期的校验（纯 Mockito，无 Spring 容器/DB；
 * 平台管理员那一组用例会自己铺 SecurityContext，见 {@link #runAsPlatformAdmin}）。
 *
 * <p>本类断言的是「配置能保存、运行时静默失效」这一缺陷：节点上的 approverIds / roleId / orgId
 * 若不校验，管理员填错一个 id 也能保存成功。运行时 {@code GovDirectory.resolveApprovers}
 * 按 {@code approverType} 分派字段（不是三个字段依次兜底），解析不出审批人即返回空集合，
 * 引擎把该节点标成 SKIPPED 跳过，十几个节点的流程里少一级审批，界面上看不出任何异常。</p>
 *
 * <p>三类断言各自对应一种失效方式：</p>
 * <ol>
 *   <li><b>该类型要读的字段是空的</b>：节点必然解析成空集合，整级审批被跳过。</li>
 *   <li><b>填了不存在的用户 id</b>：比空值更隐蔽，待办仍会写入，但分配给不存在的用户，
 *       没有任何主体能在待办列表里看到该单据，只能等超时按流程配置自动处置。</li>
 *   <li><b>填了其他租户的真实 id</b>：解析审批人的运行时查询都不带 {@code tenant_id}，
 *       只有保存期这一道能拦截跨租户引用。</li>
 * </ol>
 *
 * <p>最后一组针对 {@code tenant_id = 0} 的<b>平台下发流程</b>，它需要一套不同的规则：
 * 平台行是每个租户都会消费的模板，因此它不能合法地引用任何一个租户的自增主键。
 * 若两套规则共用一套校验，作用域取的是流程行自身的租户 0，而平台租户下没有任何用户/组织行，
 * 平台管理员修改内置流程时选择任何对象都被拒绝，且报「用户不存在或不属于本租户」，
 * 指向一条无法定位问题的核查路径。</p>
 */
class ApprovalFlowStepValidationTest {

    private static final Long TENANT = 7L;
    private static final Long OTHER_TENANT = 999L;
    private static final Long FLOW_ID = 61L;

    private static final Long EXISTING_USER = 42L;
    /** 库里不存在该用户：待办会分配给不存在的用户。 */
    private static final Long GHOST_USER = 424242L;
    /** 这个用户真实存在，但属于 {@link #OTHER_TENANT}。 */
    private static final Long FOREIGN_USER = 88L;

    private static final Long EXISTING_ROLE = 501L;
    private static final Long FOREIGN_ROLE = 502L;
    /** 库里根本没有这个角色。 */
    private static final Long GHOST_ROLE = 900501L;
    private static final String EXISTING_ROLE_CODE = "SECURITY_ADMIN";
    private static final String GHOST_ROLE_CODE = "NOT_A_ROLE";

    private static final Long EXISTING_ORG = 30L;
    private static final Long FOREIGN_ORG = 31L;
    /** 库里根本没有这个组织。 */
    private static final Long GHOST_ORG = 900030L;

    private GovApprovalFlowMapper flowMapper;
    private GovDirectory directory;
    private ApprovalFlowService service;

    @BeforeEach
    void setUp() {
        flowMapper = mock(GovApprovalFlowMapper.class);
        directory = mock(GovDirectory.class);
        service = new ApprovalFlowService(flowMapper, mock(GovApprovalTaskMapper.class), directory);
        // 默认全放行，每个用例只把要考的那一个引用改成查不到
        when(directory.userExists(eq(TENANT), anyLong())).thenReturn(true);
        when(directory.roleExists(eq(TENANT), anyLong())).thenReturn(true);
        when(directory.roleCodeExists(eq(TENANT), anyString())).thenReturn(true);
        when(directory.orgExists(eq(TENANT), anyLong())).thenReturn(true);
    }

    /** 平台管理员用例会往 SecurityContext 里写身份；漏清会改变后续用例 {@code canMutate} 的结果。 */
    @AfterEach
    void tearDown() {
        SecurityContextHolder.clearContext();
    }

    // ============================== 节点解析不出审批人 ==============================

    @Test
    @DisplayName("USER 节点三个审批人字段全空：拒绝，且不用查库就能判出来")
    void userStepWithoutAnyApproverIsRejected() {
        ApprovalStep empty = new ApprovalStep();
        empty.setName("指定审批人");
        empty.setApproverType("USER");

        BizException e = assertThrows(BizException.class, () -> service.create(TENANT, request(empty)));

        assertEquals(ErrorCode.BAD_REQUEST, e.getErrorCode());
        assertTrue(e.getMessage().contains("第 1 个节点"), e.getMessage());
        assertTrue(e.getMessage().contains("指定审批人"), e.getMessage());
        assertTrue(e.getMessage().contains("approverIds"), e.getMessage());
        // 结构性缺陷不必打库：字段全空时连存在性都不需要问
        verifyNoInteractions(directory);
        verify(flowMapper, never()).insert(any(GovApprovalFlowEntity.class));
    }

    @Test
    @DisplayName("控制台提交的是空数组而不是 null：同样拒绝")
    void emptyApproverArrayIsRejectedToo() {
        ApprovalStep empty = userStep("指定审批人");
        empty.setApproverIds(List.of());

        assertEquals(ErrorCode.BAD_REQUEST,
                assertThrows(BizException.class, () -> service.create(TENANT, request(empty))).getErrorCode());
        verify(flowMapper, never()).insert(any(GovApprovalFlowEntity.class));
    }

    @Test
    @DisplayName("approverIds 里全是 null 元素：等于没填，拒绝")
    void allNullApproverIdsAreRejected() {
        ApprovalStep step = userStep("指定审批人");
        step.setApproverIds(Arrays.<Long>asList(null, null));

        assertEquals(ErrorCode.BAD_REQUEST,
                assertThrows(BizException.class, () -> service.create(TENANT, request(step))).getErrorCode());
    }

    @Test
    @DisplayName("DELEGATE 节点没有名义审批人：拒绝，没有名义人就换不出受托人")
    void delegateStepNeedsNominalApprovers() {
        ApprovalStep step = new ApprovalStep();
        step.setName("委派代办");
        step.setApproverType("DELEGATE");

        BizException e = assertThrows(BizException.class, () -> service.create(TENANT, request(step)));

        assertEquals(ErrorCode.BAD_REQUEST, e.getErrorCode());
        assertTrue(e.getMessage().contains("DELEGATE"), e.getMessage());
    }

    @Test
    @DisplayName("ROLE 节点 roleId 与 roleCode 都没填：拒绝")
    void roleStepNeedsRoleIdOrCode() {
        ApprovalStep step = new ApprovalStep();
        step.setName("安全管理员");
        step.setApproverType("ROLE");

        BizException e = assertThrows(BizException.class, () -> service.create(TENANT, request(step)));

        assertEquals(ErrorCode.BAD_REQUEST, e.getErrorCode());
        assertTrue(e.getMessage().contains("roleId"), e.getMessage());
        assertTrue(e.getMessage().contains("roleCode"), e.getMessage());
    }

    @Test
    @DisplayName("ORG_LEADER 不填 orgId 是合法的：运行时沿申请人组织链找负责人，这就是「直属主管审批」")
    void orgLeaderStepMayOmitOrgId() {
        ApprovalStep step = new ApprovalStep();
        step.setName("直属主管");
        step.setApproverType("ORG_LEADER");

        assertDoesNotThrow(() -> service.create(TENANT, request(step)));
        verifyNoInteractions(directory);
    }

    @Test
    @DisplayName("未知审批人类型（种子数据里的 RESOURCE_OWNER）在保存期就拒，不留给运行时静默跳过")
    void unknownApproverTypeIsRejected() {
        ApprovalStep step = new ApprovalStep();
        step.setName("资源负责人");
        step.setApproverType("RESOURCE_OWNER");

        BizException e = assertThrows(BizException.class, () -> service.create(TENANT, request(step)));

        assertEquals(ErrorCode.BAD_REQUEST, e.getErrorCode());
        assertTrue(e.getMessage().contains("RESOURCE_OWNER"), e.getMessage());
    }

    // ============================== 引用不存在 ==============================

    @Test
    @DisplayName("不存在的用户 id：拒绝，消息点名第几个节点、哪个字段、哪个 id")
    void ghostApproverIsRejectedWithNodeIndex() {
        when(directory.userExists(TENANT, GHOST_USER)).thenReturn(false);

        BizException e = assertThrows(BizException.class, () -> service.create(TENANT, request(
                userStep("指定审批人", EXISTING_USER),
                userStep("安全复核", EXISTING_USER, GHOST_USER),
                orgStep("直属主管", EXISTING_ORG))));

        assertEquals(ErrorCode.USER_NOT_FOUND, e.getErrorCode());
        // 坏的是第 2 个节点：消息里写死「第 1 个」的话，管理员会去改一个本来没问题的节点
        assertTrue(e.getMessage().contains("第 2 个节点"), e.getMessage());
        assertTrue(e.getMessage().contains("安全复核"), e.getMessage());
        assertTrue(e.getMessage().contains("approverIds"), e.getMessage());
        assertTrue(e.getMessage().contains(String.valueOf(GHOST_USER)), e.getMessage());
        verify(flowMapper, never()).insert(any(GovApprovalFlowEntity.class));
    }

    @Test
    @DisplayName("不存在的角色 id / 角色编码 / 组织 id：各自点名到字段")
    void ghostRoleAndOrgAreRejected() {
        when(directory.roleExists(TENANT, GHOST_ROLE)).thenReturn(false);
        when(directory.roleCodeExists(TENANT, GHOST_ROLE_CODE)).thenReturn(false);
        when(directory.orgExists(TENANT, GHOST_ORG)).thenReturn(false);

        BizException role = assertThrows(BizException.class,
                () -> service.create(TENANT, request(roleStep("安全管理员", GHOST_ROLE))));
        BizException code = assertThrows(BizException.class,
                () -> service.create(TENANT, request(roleCodeStep("安全管理员", GHOST_ROLE_CODE))));
        BizException org = assertThrows(BizException.class,
                () -> service.create(TENANT, request(orgStep("直属主管", GHOST_ORG))));

        assertEquals(ErrorCode.NOT_FOUND, role.getErrorCode());
        assertTrue(role.getMessage().contains("roleId"), role.getMessage());
        assertEquals(ErrorCode.NOT_FOUND, code.getErrorCode());
        assertTrue(code.getMessage().contains(GHOST_ROLE_CODE), code.getMessage());
        assertEquals(ErrorCode.ORG_NOT_FOUND, org.getErrorCode());
        assertTrue(org.getMessage().contains("orgId"), org.getMessage());
    }

    @Test
    @DisplayName("角色编码解析得出来就放行：跨环境导入的配置只有编码、没有 id")
    void resolvableRoleCodeIsAccepted() {
        assertDoesNotThrow(() -> service.create(TENANT, request(roleCodeStep("安全管理员", EXISTING_ROLE_CODE))));

        verify(directory).roleCodeExists(TENANT, EXISTING_ROLE_CODE);
    }

    // ============================== 跨租户引用 ==============================

    @Test
    @DisplayName("别的租户的真实用户 id 被拒：存在性查询必须带着流程自己的租户")
    void foreignTenantUserIsRejected() {
        // FOREIGN_USER 在 OTHER_TENANT 下确实存在。查询一旦漏掉租户条件、或用了别的租户，
        // 这条桩就会让保存通过，本用例随即变红——这正是它要证明的事
        when(directory.userExists(OTHER_TENANT, FOREIGN_USER)).thenReturn(true);
        when(directory.userExists(TENANT, FOREIGN_USER)).thenReturn(false);

        BizException e = assertThrows(BizException.class,
                () -> service.create(TENANT, request(userStep("指定审批人", FOREIGN_USER))));

        assertEquals(ErrorCode.USER_NOT_FOUND, e.getErrorCode());
        assertTrue(e.getMessage().contains(String.valueOf(FOREIGN_USER)), e.getMessage());
        verify(directory, never()).userExists(eq(OTHER_TENANT), anyLong());
        verify(flowMapper, never()).insert(any(GovApprovalFlowEntity.class));
    }

    @Test
    @DisplayName("别的租户的真实角色与组织 id 同样被拒")
    void foreignTenantRoleAndOrgAreRejected() {
        when(directory.roleExists(OTHER_TENANT, FOREIGN_ROLE)).thenReturn(true);
        when(directory.roleExists(TENANT, FOREIGN_ROLE)).thenReturn(false);
        when(directory.orgExists(OTHER_TENANT, FOREIGN_ORG)).thenReturn(true);
        when(directory.orgExists(TENANT, FOREIGN_ORG)).thenReturn(false);

        BizException role = assertThrows(BizException.class,
                () -> service.create(TENANT, request(roleStep("安全管理员", FOREIGN_ROLE))));
        BizException org = assertThrows(BizException.class,
                () -> service.create(TENANT, request(orgStep("直属主管", FOREIGN_ORG))));

        assertEquals(ErrorCode.NOT_FOUND, role.getErrorCode());
        assertEquals(ErrorCode.ORG_NOT_FOUND, org.getErrorCode());
        verify(directory, never()).roleExists(eq(OTHER_TENANT), anyLong());
        verify(directory, never()).orgExists(eq(OTHER_TENANT), anyLong());
    }

    // ============================== 合法配置照常保存 ==============================

    @Test
    @DisplayName("三种类型的节点都填了本租户真实存在的引用：照常落库，节点按规范化结果写进 steps")
    void validReferencesArePersisted() {
        when(flowMapper.insert(any(GovApprovalFlowEntity.class))).thenAnswer(call -> {
            call.getArgument(0, GovApprovalFlowEntity.class).setId(FLOW_ID);
            return 1;
        });

        Long id = service.create(TENANT, request(
                userStep("指定审批人", EXISTING_USER),
                roleStep("安全管理员", EXISTING_ROLE),
                orgStep("直属主管", EXISTING_ORG)));

        assertEquals(FLOW_ID, id);
        GovApprovalFlowEntity saved = capturedInsert();
        assertEquals(TENANT, saved.getTenantId());
        List<ApprovalStep> steps = service.stepsOf(saved);
        assertEquals(List.of(1, 2, 3), steps.stream().map(ApprovalStep::getStep).toList());
        assertEquals(List.of("指定审批人", "安全管理员", "直属主管"),
                steps.stream().map(ApprovalStep::getName).toList());
        assertEquals(List.of(EXISTING_USER), steps.get(0).getApproverIds());
        assertEquals(EXISTING_ROLE, steps.get(1).getRoleId());
        assertEquals(EXISTING_ORG, steps.get(2).getOrgId());
        verify(directory).userExists(TENANT, EXISTING_USER);
        verify(directory).roleExists(TENANT, EXISTING_ROLE);
        verify(directory).orgExists(TENANT, EXISTING_ORG);
    }

    @Test
    @DisplayName("角色暂时没有成员、组织暂时没有负责人也允许保存：成员是以后才加进来的")
    void emptyRoleAndLeaderlessOrgAreSavable() {
        assertDoesNotThrow(() -> service.create(TENANT, request(
                roleStep("还没进人的角色", EXISTING_ROLE),
                orgStep("还没设负责人的组织", EXISTING_ORG))));

        // 保存期不许偷看当前成员：一看就会把「暂时没人」当成「配置错了」，
        // 而运行时本来就容忍节点解析成空（标 SKIPPED 跳过）
        verify(directory, never()).resolveApprovers(any(), any(), any(), any());
    }

    // ============================== 更新路径 ==============================

    @Test
    @DisplayName("更新时同样校验：把节点改坏之后一行都不能写库")
    void updateIsGuardedAsWell() {
        when(flowMapper.selectOne(any())).thenReturn(ownedFlow());
        when(directory.userExists(TENANT, GHOST_USER)).thenReturn(false);

        BizException e = assertThrows(BizException.class, () -> service.update(TENANT, FLOW_ID,
                request(userStep("指定审批人", GHOST_USER))));

        assertEquals(ErrorCode.USER_NOT_FOUND, e.getErrorCode());
        assertTrue(e.getMessage().contains("第 1 个节点"), e.getMessage());
        // BaseMapper 的 updateById 是重载方法，裸 any() 编译不过，必须带实体类型
        verify(flowMapper, never()).updateById(any(GovApprovalFlowEntity.class));
    }

    @Test
    @DisplayName("更新按流程行自己的租户校验，不是按调用方的上下文租户")
    void updateValidatesAgainstTheFlowTenant() {
        when(flowMapper.selectOne(any())).thenReturn(ownedFlow());
        when(directory.userExists(OTHER_TENANT, FOREIGN_USER)).thenReturn(true);
        when(directory.userExists(TENANT, FOREIGN_USER)).thenReturn(false);

        assertThrows(BizException.class,
                () -> service.update(TENANT, FLOW_ID, request(userStep("指定审批人", FOREIGN_USER))));

        verify(directory).userExists(TENANT, FOREIGN_USER);
        verify(directory, never()).userExists(eq(OTHER_TENANT), anyLong());
    }

    // ============================== 平台下发的流程（tenant_id = 0） ==============================

    @Test
    @DisplayName("平台管理员修改平台下发的流程、节点填用户 ID：说明不能填的原因，不再误报「不属于本租户」")
    void platformFlowRejectsUserIdApproverWithAnActionableMessage() {
        runAsPlatformAdmin();
        when(flowMapper.selectOne(any())).thenReturn(platformFlow());

        BizException e = assertThrows(BizException.class, () -> service.update(TENANT, FLOW_ID,
                request(userStep("指定审批人", EXISTING_USER))));

        assertEquals(ErrorCode.BAD_REQUEST, e.getErrorCode());
        assertTrue(e.getMessage().contains("第 1 个节点"), e.getMessage());
        assertTrue(e.getMessage().contains("指定审批人"), e.getMessage());
        assertTrue(e.getMessage().contains("平台下发"), e.getMessage());
        assertTrue(e.getMessage().contains("角色编码"), e.getMessage());
        assertFalse(e.getMessage().contains("不存在或不属于本租户"),
                "该文案把「平台级流程不能引用某一个租户的用户」表述为「该用户不存在」，"
                                        + "管理员据此核查用户表与租户归属无法定位问题。实际报错=" + e.getMessage());
        // 平台分支根本不该去问用户存在性：平台租户下没有用户行，问了一定是 false，
        // 错误码于是退化成 USER_NOT_FOUND，即上面那句误报的来源
        verify(directory, never()).userExists(any(), anyLong());
        verify(flowMapper, never()).updateById(any(GovApprovalFlowEntity.class));
    }

    @Test
    @DisplayName("平台流程引用角色 ID 或组织 ID 同样被拒：两者都是某个租户里的自增主键")
    void platformFlowRejectsPinnedRoleAndOrgIds() {
        BizException role = assertThrows(BizException.class, () -> service.create(
                TenantContext.PLATFORM_TENANT_ID, request(roleStep("安全管理员", EXISTING_ROLE))));
        BizException org = assertThrows(BizException.class, () -> service.create(
                TenantContext.PLATFORM_TENANT_ID, request(orgStep("直属主管", EXISTING_ORG))));

        assertEquals(ErrorCode.BAD_REQUEST, role.getErrorCode());
        assertTrue(role.getMessage().contains("角色编码"), role.getMessage());
        assertEquals(ErrorCode.BAD_REQUEST, org.getErrorCode());
        assertTrue(org.getMessage().contains("留空"), org.getMessage());
        // 把校验放宽到编辑者自己的租户能让这两条通过，但运行时解析审批人拿的是「工单」的租户，
        // 而 resolveApprovers 的 USER/ROLE 分支对配好的 id 不做任何租户过滤。放宽之后只有两种结局：
        // 要么把 A 租户的角色成员派去审 B 租户的单，要么给运行时补上租户过滤、
        // 于是这条配置只对编辑者那个租户有效——正是 requireExistingReferences 点名要防的「存下来了但没用上」
        verify(directory, never()).roleExists(any(), anyLong());
        verify(directory, never()).orgExists(any(), anyLong());
        verify(flowMapper, never()).insert(any(GovApprovalFlowEntity.class));
    }

    @Test
    @DisplayName("平台流程的角色编码必须在平台级反查得出来：某租户自建的编码在别的租户里查不到")
    void platformFlowRequiresAPlatformLevelRoleCode() {
        // 刻意不给 GHOST_ROLE_CODE 铺桩：Mockito 对 boolean 的默认回答就是 false，
        // 这样「忘了铺桩」与「真的查不到」是同一种失败方式
        BizException e = assertThrows(BizException.class, () -> service.create(
                TenantContext.PLATFORM_TENANT_ID, request(roleCodeStep("安全管理员", GHOST_ROLE_CODE))));

        assertEquals(ErrorCode.NOT_FOUND, e.getErrorCode());
        assertTrue(e.getMessage().contains("平台级不存在"), e.getMessage());
        assertTrue(e.getMessage().contains(GHOST_ROLE_CODE), e.getMessage());
        verify(directory).roleCodeExists(TenantContext.PLATFORM_TENANT_ID, GHOST_ROLE_CODE);
        // setUp 给 TENANT 铺了「编码一律存在」的桩：真走到那条桩上，本用例就会变成放行
        verify(directory, never()).roleCodeExists(eq(TENANT), anyString());
    }

    @Test
    @DisplayName("平台流程放行两种跨租户自洽的引用：平台级角色编码 + 不指定组织的负责人")
    void platformFlowAcceptsTheTwoTenantAgnosticShapes() {
        when(directory.roleCodeExists(TenantContext.PLATFORM_TENANT_ID, EXISTING_ROLE_CODE)).thenReturn(true);
        when(flowMapper.insert(any(GovApprovalFlowEntity.class))).thenAnswer(call -> {
            call.getArgument(0, GovApprovalFlowEntity.class).setId(FLOW_ID);
            return 1;
        });

        // 正是种子里 FLOW_ONE_LEVEL / FLOW_TWO_LEVEL 用的两种形状
        Long id = service.create(TenantContext.PLATFORM_TENANT_ID, request(
                roleCodeStep("安全管理员", EXISTING_ROLE_CODE),
                orgStep("直属主管", null)));

        assertEquals(FLOW_ID, id);
        List<ApprovalStep> steps = service.stepsOf(capturedInsert());
        assertEquals(List.of("ROLE", "ORG_LEADER"), steps.stream().map(ApprovalStep::getApproverType).toList());
        assertEquals(EXISTING_ROLE_CODE, steps.get(0).getRoleCode());
        assertNull(steps.get(0).getRoleId(), "平台流程的 ROLE 节点只能带编码，不能带 id");
        assertNull(steps.get(1).getOrgId(), "orgId 留空即「直属主管审批」，运行时沿申请人自己的组织链上溯");
    }

    @Test
    @DisplayName("create 的租户参数为空时回落平台租户，且校验与落库用的是同一个值")
    void createWithNullTenantSharesOneRowTenant() {
        when(directory.roleCodeExists(TenantContext.PLATFORM_TENANT_ID, EXISTING_ROLE_CODE)).thenReturn(true);
        when(flowMapper.insert(any(GovApprovalFlowEntity.class))).thenAnswer(call -> {
            call.getArgument(0, GovApprovalFlowEntity.class).setId(FLOW_ID);
            return 1;
        });

        service.create(null, request(roleCodeStep("安全管理员", EXISTING_ROLE_CODE)));

        // 用装箱比较：真回落失败时 tenantId 是 null，拆箱会报一个光秃秃的 NullPointerException，
        // 使下面这句解释被丢弃
        assertEquals(Long.valueOf(TenantContext.PLATFORM_TENANT_ID), capturedInsert().getTenantId(),
                "落库租户必须就是校验时用的那个：两者一旦分别推导，就可能出现「按 A 租户校验、落到 B 租户」，"
                        + "那时保存期查出来的存在性与租户归属对运行时毫无意义");
        verify(flowMapper).selectByCode(TenantContext.PLATFORM_TENANT_ID, "FLOW_STEP_VALIDATION");
    }

    // ============================== 夹具 ==============================

    private static ApprovalFlowSaveRequest request(ApprovalStep... steps) {
        ApprovalFlowSaveRequest body = new ApprovalFlowSaveRequest();
        body.setCode("FLOW_STEP_VALIDATION");
        body.setName("节点审批人校验用流程");
        body.setSteps(new ArrayList<>(List.of(steps)));
        return body;
    }

    private static ApprovalStep userStep(String name, Long... approverIds) {
        ApprovalStep step = new ApprovalStep();
        step.setName(name);
        step.setApproverType("USER");
        step.setApproverIds(new ArrayList<>(List.of(approverIds)));
        return step;
    }

    private static ApprovalStep roleStep(String name, Long roleId) {
        ApprovalStep step = new ApprovalStep();
        step.setName(name);
        step.setApproverType("ROLE");
        step.setRoleId(roleId);
        return step;
    }

    private static ApprovalStep roleCodeStep(String name, String roleCode) {
        ApprovalStep step = new ApprovalStep();
        step.setName(name);
        step.setApproverType("ROLE");
        step.setRoleCode(roleCode);
        return step;
    }

    private static ApprovalStep orgStep(String name, Long orgId) {
        ApprovalStep step = new ApprovalStep();
        step.setName(name);
        step.setApproverType("ORG_LEADER");
        step.setOrgId(orgId);
        return step;
    }

    private static GovApprovalFlowEntity ownedFlow() {
        return GovApprovalFlowEntity.builder()
                .id(FLOW_ID)
                .tenantId(TENANT)
                .code("FLOW_STEP_VALIDATION")
                .name("节点审批人校验用流程")
                .businessType("TEMP_PERMISSION")
                .priority(100)
                .status("ACTIVE")
                .build();
    }

    /** 平台下发的流程行：种子里 FLOW_LOW_RISK / FLOW_ONE_LEVEL / FLOW_TWO_LEVEL 都是这个形状。 */
    private static GovApprovalFlowEntity platformFlow() {
        return GovApprovalFlowEntity.builder()
                .id(FLOW_ID)
                .tenantId(TenantContext.PLATFORM_TENANT_ID)
                .code("FLOW_STEP_VALIDATION")
                .name("节点审批人校验用流程")
                .businessType("TEMP_PERMISSION")
                .priority(100)
                .status("ACTIVE")
                .build();
    }

    /**
     * 平台管理员——正是负责人报的那个触发者。
     *
     * <p>他的上下文租户是自己的种子租户（引导流程建的是<b>真实</b>租户行，再翻 is_platform_admin 标记），
     * 而流程行的租户是 0，所以必须靠 {@code isPlatformAdmin} 才过得了 {@code requireOwned}。
     * 不铺这个上下文，用例会在 TENANT_FORBIDDEN 上就返回，永远走不到审批人校验那一行。</p>
     */
    private static void runAsPlatformAdmin() {
        SecurityContextHolder.getContext().setAuthentication(new UsernamePasswordAuthenticationToken(
                UserPrincipal.builder()
                        .id(1L)
                        .tenantId(TENANT)
                        .username("platform-admin")
                        .principalType(UserPrincipal.TYPE_USER)
                        .platformAdmin(true)
                        .build(),
                null, List.of()));
    }

    private GovApprovalFlowEntity capturedInsert() {
        ArgumentCaptor<GovApprovalFlowEntity> captor = ArgumentCaptor.forClass(GovApprovalFlowEntity.class);
        verify(flowMapper).insert(captor.capture());
        return captor.getValue();
    }
}
