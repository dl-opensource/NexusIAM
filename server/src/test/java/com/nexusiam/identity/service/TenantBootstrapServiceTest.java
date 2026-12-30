package com.nexusiam.identity.service;

import com.nexusiam.audit.AuditEvent;
import com.nexusiam.audit.AuditService;
import com.nexusiam.authz.entity.RoleEntity;
import com.nexusiam.authz.service.RoleService;
import com.nexusiam.authz.service.SubjectRoleService;
import com.nexusiam.authz.support.SubjectTypes;
import com.nexusiam.bootstrap.BuiltInCatalog;
import com.nexusiam.common.api.BizException;
import com.nexusiam.common.api.ErrorCode;
import com.nexusiam.common.tenant.TenantContext;
import com.nexusiam.common.util.JsonUtils;
import com.nexusiam.identity.dto.OrgSaveRequest;
import com.nexusiam.identity.dto.TenantAdminBootstrapRequest;
import com.nexusiam.identity.dto.TenantAdminBootstrapVO;
import com.nexusiam.identity.dto.UserCreateRequest;
import com.nexusiam.identity.entity.OrgEntity;
import com.nexusiam.identity.entity.TenantEntity;
import com.nexusiam.identity.mapper.OrgMapper;
import com.nexusiam.identity.support.UserStatusFlow;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.mockito.ArgumentCaptor;

import java.lang.reflect.Field;
import java.util.Arrays;
import java.util.List;
import java.util.Optional;
import java.util.Set;
import java.util.concurrent.atomic.AtomicLong;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyBoolean;
import static org.mockito.ArgumentMatchers.anyLong;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.ArgumentMatchers.isNull;
import static org.mockito.Mockito.doThrow;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.times;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.verifyNoInteractions;
import static org.mockito.Mockito.when;

/**
 * 租户首个管理员初始化（{@link TenantBootstrapService}，纯 Mockito，无 Spring / 无 DB）。
 *
 * <p>该端点消除一处初始化死锁：{@code TenantService.create} 只插入一行 {@code nxi_tenant}，
 * 新租户没有任何用户，而租户管理员角色只能由本租户的管理员授予，因此无人可以登录。
 * 该路径是平台管理员<b>跨租户写</b>的唯一入口，需固定的四项事实均与越权及泄露有关：</p>
 * <ol>
 *   <li><b>写入目标租户，而非操作人自身租户。</b>建号与绑角色都必须在
 *       {@code TenantContext.runAs(目标租户)} 内执行，否则平台管理员（tenant_id = 0）
 *       会在平台租户中创建账号，新租户仍为空，且界面无异常表现。</li>
 *   <li><b>明文口令只出现在返回值中。</b>不落库、不进审计 detail、不进日志，
 *       也不因 VO 上的 {@code @ToString} 随异常栈输出。</li>
 *   <li><b>系统生成的口令同样必须通过策略校验。</b>跳过校验会使生成路径成为绕过密码策略的入口。</li>
 *   <li><b>部分完成必须失败。</b>角色绑定失败即抛出异常，不返回处处返回 403 的管理员账号。</li>
 * </ol>
 */
class TenantBootstrapServiceTest {

    private static final Long TARGET_TENANT = 42L;
    private static final Long NEW_USER_ID = 900L;
    private static final Long ROLE_ID = 55L;
    private static final Long ROOT_ORG_ID = 77L;
    private static final String USERNAME = "acme.admin";
    private static final String REASON = "客户现场交付，租户 acme 尚无管理员";
    /** 固定成一个可读的字面量，这样「口令有没有泄进审计/日志」的断言才有确定的比对对象。 */
    private static final String GENERATED_PASSWORD = "g3nerAted-Pass!word-7Qx";

    private TenantService tenantService;
    private UserService userService;
    private OrgService orgService;
    private OrgMapper orgMapper;
    private PasswordService passwordService;
    private PasswordPolicyService policyService;
    private RoleService roleService;
    private SubjectRoleService subjectRoleService;
    private AuditService auditService;
    private TenantBootstrapService service;

    /**
     * 默认铺一条完整的成功路径，各测试只改自己关心的那一环。
     *
     * <p>{@code requirePlatformAdmin()} 是 {@code void}，Mockito 默认就是什么都不做，
     * 正好等于「当前调用方是平台管理员」——要测拒绝的那条分支得用 {@code doThrow} 显式打开。</p>
     */
    @BeforeEach
    void setUp() {
        tenantService = mock(TenantService.class);
        userService = mock(UserService.class);
        orgService = mock(OrgService.class);
        orgMapper = mock(OrgMapper.class);
        passwordService = mock(PasswordService.class);
        policyService = mock(PasswordPolicyService.class);
        roleService = mock(RoleService.class);
        subjectRoleService = mock(SubjectRoleService.class);
        auditService = mock(AuditService.class);
        // 九个参数类型互不相同：调整字段声明顺序会在此直接编译失败，而不是静默错位
        service = new TenantBootstrapService(tenantService, userService, orgService, orgMapper,
                passwordService, policyService, roleService, subjectRoleService, auditService);

        when(tenantService.requireTenant(TARGET_TENANT)).thenReturn(tenant(TenantService.STATUS_ACTIVE));
        when(passwordService.generateStrongPassword()).thenReturn(GENERATED_PASSWORD);
        when(policyService.validate(anyLong(), anyString(), any())).thenReturn(List.of());
        when(orgMapper.selectOne(any())).thenReturn(null);
        when(orgService.create(eq(TARGET_TENANT), any(OrgSaveRequest.class))).thenReturn(ROOT_ORG_ID);
        when(userService.create(eq(TARGET_TENANT), any(UserCreateRequest.class))).thenReturn(NEW_USER_ID);
        RoleEntity role = new RoleEntity();
        role.setId(ROLE_ID);
        // 刻意按「任意角色码」铺设：生产端本地常量变更时，断言该常量的用例自身失败，
        // 而不是因 stub 不匹配使整条路径改抛「找不到角色」并在其它位置失败
        when(roleService.findByCode(eq(TARGET_TENANT), anyString())).thenReturn(Optional.of(role));
        when(subjectRoleService.effectiveRoleIds(TARGET_TENANT, SubjectTypes.USER, NEW_USER_ID)).thenReturn(Set.of());

        // 操作人是平台管理员，本身活在平台租户（tenant_id = 0）里
        TenantContext.set(TenantContext.Ctx.builder()
                .tenantId(TenantContext.PLATFORM_TENANT_ID)
                .username("root")
                .platformAdmin(true)
                .build());
    }

    @AfterEach
    void tearDown() {
        TenantContext.clear();
    }

    @Test
    @DisplayName("角色码与出厂目录同值：本地常量是为了避开包环，不是为了另立一套")
    void tenantAdminRoleCodeMatchesBuiltInCatalog() {
        TenantAdminBootstrapVO vo = service.bootstrapAdmin(TARGET_TENANT, request());

        ArgumentCaptor<String> code = ArgumentCaptor.forClass(String.class);
        verify(roleService).findByCode(eq(TARGET_TENANT), code.capture());
        assertEquals(BuiltInCatalog.TENANT_ADMIN.code(), code.getValue(),
                () -> "查询角色使用的码必须等于出厂目录中 TENANT_ADMIN 的码：本类刻意不引用 BuiltInCatalog（会与 bootstrap 包成环），"
                        + "因此该字面量是唯一可能静默漂移的位置。漂移后 findByCode 恒不命中，"
                        + "所有租户的首个管理员都无法创建，且错误信息为「出厂角色目录没播种」，与真实原因不符");
        assertEquals(BuiltInCatalog.TENANT_ADMIN.code(), vo.getRoleCode(),
                "回给控制台的 roleCode 必须就是实际绑上去的那个角色，否则弹窗会骗人");
    }

    @Test
    @DisplayName("非平台管理员：在任何写入之前拒绝")
    void nonPlatformAdminIsRejectedBeforeAnythingIsWritten() {
        doThrow(new BizException(ErrorCode.FORBIDDEN, "只有平台管理员能执行该操作"))
                .when(tenantService).requirePlatformAdmin();

        BizException ex = assertThrows(BizException.class, () -> service.bootstrapAdmin(TARGET_TENANT, request()));

        assertEquals(ErrorCode.FORBIDDEN.getCode(), ex.getCode());
        // 全部未调用：权限判定必须在生成口令、建组织、建号之前，否则拒绝也会留下副作用
        verifyNoInteractions(userService, orgService, orgMapper, subjectRoleService, auditService, passwordService);
    }

    @Test
    @DisplayName("租户不是启用中：拒绝，并把当前状态如实说出来")
    void nonActiveTenantIsRejected() {
        when(tenantService.requireTenant(TARGET_TENANT)).thenReturn(tenant("SUSPENDED"));

        BizException ex = assertThrows(BizException.class, () -> service.bootstrapAdmin(TARGET_TENANT, request()));

        assertEquals(ErrorCode.OPERATION_NOT_ALLOWED.getCode(), ex.getCode());
        assertTrue(ex.getMessage().contains("SUSPENDED"),
                () -> "错误信息要带上真实状态，否则管理员分不清是自己点错了还是租户被停了。实际：" + ex.getMessage());
        verifyNoInteractions(userService, orgService, subjectRoleService, auditService);
    }

    @Test
    @DisplayName("建号与绑角色都发生在目标租户的上下文里，跑完还原")
    void bootstrapWritesIntoTheTargetTenantNotTheOperatorTenant() {
        AtomicLong tenantSeenByCreate = new AtomicLong(-1L);
        when(userService.create(anyLong(), any(UserCreateRequest.class))).thenAnswer(invocation -> {
            // 必须在调用时读取：runAs 在 finally 中还原上下文，离开该方法后无法读取当时的值
            tenantSeenByCreate.set(TenantContext.tenantId());
            return NEW_USER_ID;
        });

        service.bootstrapAdmin(TARGET_TENANT, request());

        assertEquals(TARGET_TENANT.longValue(), tenantSeenByCreate.get(),
                () -> "建号必须在 runAs(目标租户) 里跑：操作人是平台管理员（tenant_id = 0），"
                        + "上下文未切换时账号会建入平台租户，新租户仍为空，且界面无异常表现");
        // 绑角色的租户范围是实参，直接断言
        verify(subjectRoleService).grant(eq(TARGET_TENANT), eq(SubjectTypes.USER), eq(NEW_USER_ID), eq(ROLE_ID),
                isNull(), isNull(), isNull(), isNull(), isNull(),
                eq("租户首个管理员初始化"), eq("root"), eq(false));
        assertEquals(TenantContext.PLATFORM_TENANT_ID, TenantContext.tenantId(),
                "runAs 跑完必须还原上下文：本方法在 @Transactional 里，还原不干净会污染同一线程后续的审计写入");
    }

    @Test
    @DisplayName("建出来的号强制首登改密，且结构上不可能被提成平台管理员")
    void createdAdminMustChangePasswordAndIsNeverPlatformAdmin() {
        service.bootstrapAdmin(TARGET_TENANT, request());

        ArgumentCaptor<UserCreateRequest> captor = ArgumentCaptor.forClass(UserCreateRequest.class);
        verify(userService).create(eq(TARGET_TENANT), captor.capture());
        UserCreateRequest create = captor.getValue();

        assertEquals(USERNAME, create.getUsername());
        assertEquals(GENERATED_PASSWORD, create.getRawPassword());
        assertEquals(Boolean.TRUE, create.getMustChangePassword(),
                "系统生成的口令没有经过任何人的脑子，必须逼着首登改掉");
        assertEquals(UserStatusFlow.ACTIVE, create.getStatus());
        assertEquals("EMPLOYEE", create.getUserType());
        assertEquals(ROOT_ORG_ID, create.getPrimaryOrgId());
        assertEquals(List.of(ROOT_ORG_ID), create.getOrgIds());
        assertEquals("zh-CN", create.getLocale(), "语言跟随租户默认，不能落成平台默认");
    }

    @Test
    @DisplayName("入参里没有平台管理员开关——这条边界不靠自觉")
    void createRequestHasNoPlatformAdminKnob() {
        List<String> platformFields = Arrays.stream(UserCreateRequest.class.getDeclaredFields())
                .map(Field::getName)
                .filter(name -> name.toLowerCase().contains("platform"))
                .toList();

        assertTrue(platformFields.isEmpty(),
                () -> "UserCreateRequest 出现了平台管理员相关字段：" + platformFields
                        + "。租户的首个管理员不得是平台管理员，否则其可管理所有租户。"
                        + "本类刻意不设置该字段，DTO 新增该字段时必须在此显式决定是否使用，不得默认赋值");
    }

    @Test
    @DisplayName("审计只记「口令由系统生成」，不记口令本身")
    void auditDetailRecordsThatAPasswordWasGeneratedButNeverThePassword() {
        service.bootstrapAdmin(TARGET_TENANT, request());

        ArgumentCaptor<AuditEvent> captor = ArgumentCaptor.forClass(AuditEvent.class);
        verify(auditService).record(captor.capture());
        AuditEvent event = captor.getValue();

        assertEquals(Long.valueOf(TenantContext.PLATFORM_TENANT_ID), event.getTenantId(),
                "与其它租户管理事件同一条平台级哈希链");
        assertEquals("tenant.admin_bootstrapped", event.getEventType());
        assertEquals("TENANT", event.getTargetType());
        assertEquals(String.valueOf(TARGET_TENANT), event.getTargetId());
        assertEquals(Boolean.TRUE, event.getDetail().get("passwordGenerated"));
        assertEquals(Boolean.TRUE, event.getDetail().get("mustChangePassword"));
        assertEquals(REASON, event.getDetail().get("reason"), "跨租户写入的理由必须留痕");

        // 该记录进入哈希链、被审计导出并在控制台列表展开：明文出现在任何一处即构成长期泄露
        String persisted = JsonUtils.toJson(event);
        assertFalse(persisted.contains(GENERATED_PASSWORD),
                () -> "审计事件序列化后含有明文口令。审计是长期留存且可导出的，"
                        + "一次性口令进了审计就等于永久泄露。序列化结果：" + persisted);
        assertFalse(event.getDetail().containsValue(GENERATED_PASSWORD));
    }

    @Test
    @DisplayName("明文口令只在这一次返回值里，VO 不会顺着 toString 泄出去")
    void plaintextPasswordLivesOnlyInTheReturnedVo() {
        TenantAdminBootstrapVO vo = service.bootstrapAdmin(TARGET_TENANT, request());

        assertEquals(GENERATED_PASSWORD, vo.getPassword());
        assertTrue(vo.isMustChangePassword());
        assertEquals(TARGET_TENANT, vo.getTenantId());
        assertEquals("acme", vo.getTenantCode());
        assertEquals(USERNAME, vo.getUsername());
        assertFalse(vo.toString().contains(GENERATED_PASSWORD),
                () -> "VO 的 toString 含有明文口令。这个类刻意只有 @Getter @Builder，"
                        + "加上 @Data / @ToString 之后它就会顺着异常栈、日志参数、调试输出到处跑。toString=" + vo);
    }

    @Test
    @DisplayName("显示名留空时回落成登录名，不留一个空字符串在用户行上")
    void blankDisplayNameFallsBackToUsername() {
        TenantAdminBootstrapRequest request = request();
        request.setDisplayName("   ");

        TenantAdminBootstrapVO vo = service.bootstrapAdmin(TARGET_TENANT, request);

        assertEquals(USERNAME, vo.getDisplayName());
        ArgumentCaptor<UserCreateRequest> captor = ArgumentCaptor.forClass(UserCreateRequest.class);
        verify(userService).create(eq(TARGET_TENANT), captor.capture());
        assertEquals(USERNAME, captor.getValue().getDisplayName());
        assertEquals(USERNAME, captor.getValue().getNickname());
    }

    @Test
    @DisplayName("策略不放行时有界重试，报出违规项但绝不报出口令")
    void policyViolationReportsViolationsButNeverTheCandidate() {
        when(policyService.validate(anyLong(), anyString(), any()))
                .thenReturn(List.of("不能包含用户名", "长度不得少于 12 位"));

        BizException ex = assertThrows(BizException.class, () -> service.bootstrapAdmin(TARGET_TENANT, request()));

        assertEquals(ErrorCode.PASSWORD_POLICY_VIOLATION.getCode(), ex.getCode());
        assertTrue(ex.getMessage().contains("不能包含用户名"),
                () -> "要把违规项如实说清楚，管理员才知道该改策略还是该换用户名。实际：" + ex.getMessage());
        assertFalse(ex.getMessage().contains(GENERATED_PASSWORD),
                "错误信息里绝不能出现候选口令：它会被前端弹出来、被网关记进访问日志、被写进审计");
        // 3 = PASSWORD_ATTEMPTS。关键约束是次数有界，而非具体次数：
        // 用户名恰为生成器固定后缀的子串时（a1 / 1@）任何次数的重试都不会通过，无界重试会长时间占用请求线程
        verify(passwordService, times(3)).generateStrongPassword();
        verifyNoInteractions(userService, orgService, subjectRoleService, auditService);
    }

    @Test
    @DisplayName("第二次生成才合规时用合规的那一个，不多建号")
    void retriesUntilTheGeneratedPasswordComplies() {
        when(passwordService.generateStrongPassword()).thenReturn("bad-1", "bad-2", GENERATED_PASSWORD);
        when(policyService.validate(anyLong(), anyString(), any()))
                .thenReturn(List.of("长度不得少于 12 位"), List.of("长度不得少于 12 位"), List.of());

        TenantAdminBootstrapVO vo = service.bootstrapAdmin(TARGET_TENANT, request());

        assertEquals(GENERATED_PASSWORD, vo.getPassword());
        verify(userService, times(1)).create(eq(TARGET_TENANT), any(UserCreateRequest.class));
    }

    @Test
    @DisplayName("出厂角色目录缺失时失败，不留一个处处 403 的半成品管理员")
    void missingTenantAdminRoleFailsLoudlyInsteadOfLeavingAHalfAdmin() {
        when(roleService.findByCode(TARGET_TENANT, BuiltInCatalog.TENANT_ADMIN.code())).thenReturn(Optional.empty());

        BizException ex = assertThrows(BizException.class, () -> service.bootstrapAdmin(TARGET_TENANT, request()));

        assertEquals(ErrorCode.OPERATION_NOT_ALLOWED.getCode(), ex.getCode());
        assertTrue(ex.getMessage().contains("BOOTSTRAP_ENABLED"),
                () -> "错误信息要指出真正该修的地方（出厂目录没播种），而不是让人以为是权限不够。实际：" + ex.getMessage());
        verify(subjectRoleService, never()).grant(anyLong(), anyString(), anyLong(), anyLong(), any(), any(),
                any(), any(), any(), anyString(), any(), anyBoolean());
        // 抛出之后上下文同样要还原：@Transactional 会回滚建号，但 ThreadLocal 不归事务管
        assertEquals(TenantContext.PLATFORM_TENANT_ID, TenantContext.tenantId());
    }

    @Test
    @DisplayName("已有根组织就复用，重复调用不会撞上组织编码唯一约束")
    void existingRootOrgIsReusedSoTheOperationStaysIdempotent() {
        OrgEntity existing = new OrgEntity();
        existing.setId(ROOT_ORG_ID);
        when(orgMapper.selectOne(any())).thenReturn(existing);

        service.bootstrapAdmin(TARGET_TENANT, request());

        verify(orgService, never()).create(anyLong(), any(OrgSaveRequest.class));
        ArgumentCaptor<UserCreateRequest> captor = ArgumentCaptor.forClass(UserCreateRequest.class);
        verify(userService).create(eq(TARGET_TENANT), captor.capture());
        assertEquals(ROOT_ORG_ID, captor.getValue().getPrimaryOrgId());
    }

    @Test
    @DisplayName("没有根组织时补一个 ROOT 公司组织，探测口径与 DataBootstrap 一致")
    void missingRootOrgIsCreated() {
        service.bootstrapAdmin(TARGET_TENANT, request());

        ArgumentCaptor<OrgSaveRequest> captor = ArgumentCaptor.forClass(OrgSaveRequest.class);
        verify(orgService).create(eq(TARGET_TENANT), captor.capture());
        OrgSaveRequest org = captor.getValue();
        assertEquals("ROOT", org.getCode());
        assertEquals("COMPANY", org.getType());
        assertEquals("Acme 测试租户", org.getName());
        assertEquals("ACTIVE", org.getStatus());
    }

    @Test
    @DisplayName("已经绑过 TENANT_ADMIN 就不重复授予，也不报错")
    void alreadyGrantedRoleIsNotGrantedTwice() {
        when(subjectRoleService.effectiveRoleIds(TARGET_TENANT, SubjectTypes.USER, NEW_USER_ID))
                .thenReturn(Set.of(ROLE_ID));

        TenantAdminBootstrapVO vo = service.bootstrapAdmin(TARGET_TENANT, request());

        assertEquals(NEW_USER_ID, vo.getUserId());
        verify(subjectRoleService, never()).grant(anyLong(), anyString(), anyLong(), anyLong(), any(), any(),
                any(), any(), any(), anyString(), any(), anyBoolean());
    }

    private static TenantEntity tenant(String status) {
        TenantEntity tenant = new TenantEntity();
        tenant.setId(TARGET_TENANT);
        tenant.setCode("acme");
        tenant.setName("Acme 测试租户");
        tenant.setStatus(status);
        tenant.setDefaultLocale("zh-CN");
        return tenant;
    }

    private static TenantAdminBootstrapRequest request() {
        TenantAdminBootstrapRequest request = new TenantAdminBootstrapRequest();
        request.setUsername(USERNAME);
        request.setDisplayName("Acme 管理员");
        request.setEmail("admin@acme.example.com");
        request.setReason(REASON);
        return request;
    }
}
