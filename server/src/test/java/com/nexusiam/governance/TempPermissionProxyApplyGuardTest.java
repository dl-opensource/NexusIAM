package com.nexusiam.governance;

import com.nexusiam.authz.service.PermissionService;
import com.nexusiam.authz.service.RoleService;
import com.nexusiam.authz.support.SubjectTypes;
import com.nexusiam.common.api.BizException;
import com.nexusiam.common.api.ErrorCode;
import com.nexusiam.common.event.IdentityEventPublisher;
import com.nexusiam.common.tenant.TenantContext;
import com.nexusiam.governance.dto.TempPermissionRequest;
import com.nexusiam.governance.mapper.GovApprovalFlowMapper;
import com.nexusiam.governance.mapper.TempPermissionMapper;
import com.nexusiam.governance.service.ApprovalTaskService;
import com.nexusiam.governance.service.GovActivationService;
import com.nexusiam.governance.service.GovDirectory;
import com.nexusiam.governance.service.GovNotifier;
import com.nexusiam.governance.service.TempPermissionService;
import com.nexusiam.governance.support.GovAudit;
import com.nexusiam.identity.principal.UserPrincipal;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.core.context.SecurityContextHolder;

import java.util.List;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyLong;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.Mockito.doReturn;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.spy;
import static org.mockito.Mockito.verify;

/**
 * 代客申请 JIT 权限的授权闸门。
 *
 * <p><b>为什么这道闸必须在服务层。</b>{@code POST /api/v1/temp-permissions} 在
 * {@code ApiAccessRules} 里整条登记为自助放行——普通员工要能给自己申请时限权限，
 * 这是 JIT 的全部意义。过滤链因此看不到「替谁申请」，只有服务层能分辨。
 *
 * <p><b>为什么它不只是「多几条待办」。</b>命中自动通过规则的工单会在受理的同一次调用里
 * 同步完成审批与授权落地（{@code TempPermissionService.apply} 的类注释）。少了这道闸，
 * 任何登录用户都能替一个自己控制的用户组 / 服务账号 / Agent 建单，并让授权当场生效——
 * 一条不经人审批的提权路径。
 */
class TempPermissionProxyApplyGuardTest {

    private static final long HOME = 7L;
    private static final long EFFECTIVE = 42L;
    private static final long SELF_ID = 9L;
    private static final long OTHER_ID = 10L;

    private final TempPermissionService service = spy(new TempPermissionService(
            mock(TempPermissionMapper.class),
            mock(GovApprovalFlowMapper.class),
            mock(ApprovalTaskService.class),
            mock(GovActivationService.class),
            mock(GovDirectory.class),
            mock(GovNotifier.class),
            mock(GovAudit.class),
            mock(RoleService.class),
            mock(PermissionService.class),
            mock(IdentityEventPublisher.class)));

    @AfterEach
    void tearDown() {
        TenantContext.clear();
        SecurityContextHolder.clearContext();
    }

    @Test
    @DisplayName("普通员工替另一个用户申请：拒绝，且工单一张都不建")
    void ordinaryUserCannotApplyForAnotherUser() {
        login(List.of());
        TempPermissionRequest request = request(SubjectTypes.USER, OTHER_ID);

        BizException error = assertThrows(BizException.class, () -> service.applyForActor(request, "alice"));

        assertEquals(ErrorCode.FORBIDDEN, error.getErrorCode());
        verify(service, never()).apply(anyLong(), any(), anyString());
    }

    @ParameterizedTest
    @ValueSource(strings = {SubjectTypes.GROUP, SubjectTypes.ORG, SubjectTypes.SERVICE_ACCOUNT, SubjectTypes.AGENT})
    @DisplayName("普通员工替非用户主体申请：同样拒绝——自动通过规则会把这些单据当场落地")
    void ordinaryUserCannotApplyForNonUserSubjects(String subjectType) {
        login(List.of());
        TempPermissionRequest request = request(subjectType, OTHER_ID);

        BizException error = assertThrows(BizException.class, () -> service.applyForActor(request, "alice"));

        assertEquals(ErrorCode.FORBIDDEN, error.getErrorCode());
        verify(service, never()).apply(anyLong(), any(), anyString());
    }

    @Test
    @DisplayName("主体类型是 USER 但 id 留空不算代客：自助申请不能被自己的闸门挡住")
    void selfApplyWithoutSubjectIdNeedsNoPermission() {
        login(List.of());
        TempPermissionRequest request = request(SubjectTypes.USER, null);
        doReturn(null).when(service).apply(anyLong(), any(), anyString());

        service.applyForActor(request, "alice");

        verify(service).apply(HOME, request, "alice");
    }

    @Test
    @DisplayName("显式填自己的 id 仍算自助：多填一个字段不该把本人申请变成管理动作")
    void selfApplyWithOwnIdNeedsNoPermission() {
        login(List.of());
        TempPermissionRequest request = request(SubjectTypes.USER, SELF_ID);
        doReturn(null).when(service).apply(anyLong(), any(), anyString());

        service.applyForActor(request, "alice");

        verify(service).apply(HOME, request, "alice");
    }

    @Test
    @DisplayName("主体类型带空白仍算自助：闸门与租户归属共用同一个判据，不能两处不同口径")
    void paddedSubjectTypeIsStillSelf() {
        login(List.of());
        TempPermissionRequest request = request(" user ", SELF_ID);
        doReturn(null).when(service).apply(anyLong(), any(), anyString());

        service.applyForActor(request, "alice");

        verify(service).apply(HOME, request, "alice");
    }

    @Test
    @DisplayName("持有 temp-perm:write 的服务台可以代客申请：闸门放行，工单落在生效租户")
    void granteeOfProxyPermissionCanApplyForOthers() {
        login(List.of("temp-perm:write"));
        TempPermissionRequest request = request(SubjectTypes.USER, OTHER_ID);
        doReturn(null).when(service).apply(anyLong(), any(), anyString());

        service.applyForActor(request, "helpdesk");

        // 非平台管理员的 currentTenantId() 恒等于主体归属租户（只有平台超管才跟随切换），
        // 所以这里就是 HOME。「平台超管切到 B 之后代客申请落在 B」由
        // TempPermissionSubjectTenantTest.proxyApplyStaysOnEffectiveTenant 断言 ——
        // 那条用例必须用 platformAdmin，而 platformAdmin 会让 hasPermission 恒真，测不出本闸门
        verify(service).apply(HOME, request, "helpdesk");
    }

    @Test
    @DisplayName("只有 temp-perm:read 的审计员不能代客申请：读权限不等于替人提权")
    void readOnlyAuditorCannotApplyForOthers() {
        login(List.of("temp-perm:read", "temp-perm:delete"));
        TempPermissionRequest request = request(SubjectTypes.USER, OTHER_ID);

        BizException error = assertThrows(BizException.class, () -> service.applyForActor(request, "auditor"));

        assertEquals(ErrorCode.FORBIDDEN, error.getErrorCode());
        verify(service, never()).apply(anyLong(), any(), anyString());
    }

    @Test
    @DisplayName("空请求先回参数错误：不该拿一个空载荷去触发权限判定")
    void nullRequestIsBadRequestBeforeAnyPermissionCheck() {
        login(List.of());

        BizException error = assertThrows(BizException.class, () -> service.applyForActor(null, "alice"));

        assertEquals(ErrorCode.BAD_REQUEST, error.getErrorCode());
        verify(service, never()).apply(anyLong(), any(), anyString());
    }

    private TempPermissionRequest request(String subjectType, Long subjectId) {
        TempPermissionRequest request = new TempPermissionRequest();
        request.setSubjectType(subjectType);
        request.setSubjectId(subjectId);
        request.setReason("测试申请");
        return request;
    }

    /** 非平台非租户管理员：platformAdmin 会让 hasPermission 恒真，那样测不出闸门。 */
    private void login(List<String> permissionCodes) {
        UserPrincipal principal = UserPrincipal.builder()
                .id(SELF_ID)
                .tenantId(HOME)
                .tenantCode("default")
                .username("alice")
                .status("ACTIVE")
                .principalType(UserPrincipal.TYPE_USER)
                .permissionCodes(permissionCodes)
                .platformAdmin(false)
                .tenantAdmin(false)
                .build();
        SecurityContextHolder.getContext().setAuthentication(
                UsernamePasswordAuthenticationToken.authenticated(principal, null, principal.getAuthorities()));
        TenantContext.set(TenantContext.Ctx.builder()
                .tenantId(HOME)
                .actingTenantId(EFFECTIVE)
                .actingTenantCode("acme")
                .userId(SELF_ID)
                .build());
    }
}