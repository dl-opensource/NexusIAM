package com.nexusiam.governance;

import com.nexusiam.authz.service.PermissionService;
import com.nexusiam.authz.service.RoleService;
import com.nexusiam.authz.support.SubjectTypes;
import com.nexusiam.common.api.BizException;
import com.nexusiam.common.api.ErrorCode;
import com.nexusiam.common.api.PageResult;
import com.nexusiam.common.event.IdentityEventPublisher;
import com.nexusiam.common.tenant.TenantContext;
import com.nexusiam.governance.controller.TempPermissionController;
import com.nexusiam.governance.dto.TempPermissionQuery;
import com.nexusiam.governance.dto.TempPermissionRenewRequest;
import com.nexusiam.governance.dto.TempPermissionRequest;
import com.nexusiam.governance.entity.TempPermissionEntity;
import com.nexusiam.governance.mapper.GovApprovalFlowMapper;
import com.nexusiam.governance.mapper.TempPermissionMapper;
import com.nexusiam.governance.service.ApprovalTaskService;
import com.nexusiam.governance.service.GovActivationService;
import com.nexusiam.governance.service.GovDirectory;
import com.nexusiam.governance.service.GovNotifier;
import com.nexusiam.governance.service.TempPermissionService;
import com.nexusiam.governance.support.GovAudit;
import com.nexusiam.governance.vo.TempPermissionVO;
import com.nexusiam.identity.principal.UserPrincipal;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.core.context.SecurityContextHolder;

import java.util.List;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyLong;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.Mockito.doNothing;
import static org.mockito.Mockito.doReturn;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.spy;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

/**
 * 临时权限自助入口的租户口径。
 *
 * <p>「我的工单」的键是 {@code (tenantId, applicantId)}，租户必须取归属租户；申请/续期/撤回同时
 * 承担代他人办理的管理语义，不能被归属租户限定，否则平台管理员切换到 B 之后
 * 无法续期 B 的工单。</p>
 */
class TempPermissionSubjectTenantTest {

    private static final long HOME = 7L;
    private static final long TARGET = 42L;
    private static final long OPERATOR = 9L;
    private static final long TICKET_ID = 800L;

    private final TempPermissionMapper mapper = mock(TempPermissionMapper.class);
    private final TempPermissionService service = spy(new TempPermissionService(
            mapper,
            mock(GovApprovalFlowMapper.class),
            mock(ApprovalTaskService.class),
            mock(GovActivationService.class),
            mock(GovDirectory.class),
            mock(GovNotifier.class),
            mock(GovAudit.class),
            mock(RoleService.class),
            mock(PermissionService.class), mock(IdentityEventPublisher.class)));
    private final TempPermissionController controller = new TempPermissionController(service);

    @AfterEach
    void tearDown() {
        TenantContext.clear();
        SecurityContextHolder.clearContext();
    }

    @Test
    @DisplayName("切换租户期间：「我的工单」按归属租户取，不跟着切换走")
    void myPageStaysOnHomeTenant() {
        actingAsPlatformAdmin();
        PageResult<TempPermissionVO> empty = PageResult.<TempPermissionVO>of(List.of(), 0L, 1L, 20L);
        // spy 的 stub 必须用 doReturn：when(spy.myPage(...)) 会先执行一次真实方法
        doReturn(empty).when(service).myPage(HOME, OPERATOR, null);

        controller.myPage((TempPermissionQuery) null);

        verify(service).myPage(HOME, OPERATOR, null);
        verify(service, never()).myPage(TARGET, OPERATOR, null);
    }

    @Test
    @DisplayName("切换租户期间：我的工单详情同样按归属租户定位")
    void myDetailStaysOnHomeTenant() {
        actingAsPlatformAdmin();
        doReturn(null).when(service).myDetail(HOME, OPERATOR, TICKET_ID);

        controller.myDetail(TICKET_ID);

        verify(service).myDetail(HOME, OPERATOR, TICKET_ID);
        verify(service, never()).myDetail(TARGET, OPERATOR, TICKET_ID);
    }

    @Test
    @DisplayName("为自己申请落在归属租户：否则工单会是「B 的租户 id + A 的用户 id」")
    void selfApplyLandsOnHomeTenant() {
        actingAsPlatformAdmin();
        TempPermissionRequest self = applyRequest(null);
        doReturn(null).when(service).apply(anyLong(), any(), anyString());

        service.applyForActor(self, "root");

        verify(service).apply(HOME, self, "root");
        verify(service, never()).apply(TARGET, self, "root");
    }

    @Test
    @DisplayName("显式填上自己的用户 id 也按自助处理：多填一个字段不该把本人申请变成管理动作")
    void selfApplyWithOwnIdLandsOnHomeTenant() {
        actingAsPlatformAdmin();
        TempPermissionRequest self = applyRequest(OPERATOR);
        doReturn(null).when(service).apply(anyLong(), any(), anyString());

        service.applyForActor(self, "root");

        verify(service).apply(HOME, self, "root");
        verify(service, never()).apply(TARGET, self, "root");
    }

    @Test
    @DisplayName("主体类型带空白仍按自助处理：外层判据必须与内层 normalize 同口径")
    void paddedSubjectTypeIsStillTreatedAsSelf() {
        actingAsPlatformAdmin();
        TempPermissionRequest self = applyRequest(null);
        self.setSubjectType(" user ");
        doReturn(null).when(service).apply(anyLong(), any(), anyString());

        service.applyForActor(self, "root");

        verify(service).apply(HOME, self, "root");
        verify(service, never()).apply(TARGET, self, "root");
    }

    @Test
    @DisplayName("替他人申请仍落在生效租户：那是管理动作，目标主体就在目标租户里")
    void proxyApplyStaysOnEffectiveTenant() {
        actingAsPlatformAdmin();
        TempPermissionRequest proxy = applyRequest(OPERATOR + 1);
        doReturn(null).when(service).apply(anyLong(), any(), anyString());

        service.applyForActor(proxy, "root");

        verify(service).apply(TARGET, proxy, "root");
    }

    @Test
    @DisplayName("平台管理员切到 B 仍能续期 B 的工单：归属校验豁免，管理能力不受归属租户限制")
    void platformAdminRenewUsesEntityTenant() {
        actingAsPlatformAdmin();
        TempPermissionRenewRequest request = new TempPermissionRenewRequest();
        request.setAdditionalMinutes(30);
        when(mapper.selectById(TICKET_ID)).thenReturn(ticket(TARGET));
        doReturn(null).when(service).renew(TARGET, TICKET_ID, request, "root");

        service.renewAsSubject(TICKET_ID, request, "root");

        verify(service).renew(TARGET, TICKET_ID, request, "root");
    }

    @Test
    @DisplayName("非平台管理员不能续期别的租户的工单：按实体租户校验，越界直接拒绝")
    void crossTenantRenewIsRejected() {
        authenticate(false);
        TenantContext.set(TenantContext.Ctx.builder().tenantId(HOME).userId(OPERATOR).build());
        when(mapper.selectById(TICKET_ID)).thenReturn(ticket(TARGET));

        BizException error = assertThrows(BizException.class,
                () -> service.renewAsSubject(TICKET_ID, new TempPermissionRenewRequest(), "operator"));

        assertEquals(ErrorCode.NOT_FOUND.getCode(), error.getCode(),
                "跨租户必须回 404 而不是 403：工单主键是自增的，403 等于确认这个 id 在别的租户里确实存在");
        verify(service, never()).renew(anyLong(), anyLong(), any(), anyString());
    }

    @Test
    @DisplayName("切换租户期间：撤回按实体自己的租户继续，不看生效租户")
    void withdrawUsesEntityTenant() {
        actingAsPlatformAdmin();
        when(mapper.selectById(TICKET_ID)).thenReturn(ticket(HOME));
        doNothing().when(service).withdraw(HOME, TICKET_ID, "不要了", "root");

        service.withdrawAsSubject(TICKET_ID, "不要了", "root");

        verify(service).withdraw(HOME, TICKET_ID, "不要了", "root");
        verify(service, never()).withdraw(TARGET, TICKET_ID, "不要了", "root");
    }

    private TempPermissionRequest applyRequest(Long subjectId) {
        TempPermissionRequest request = new TempPermissionRequest();
        request.setSubjectType(SubjectTypes.USER);
        request.setSubjectId(subjectId);
        request.setReason("测试申请");
        return request;
    }

    private TempPermissionEntity ticket(long tenantId) {
        return TempPermissionEntity.builder()
                .id(TICKET_ID)
                .tenantId(tenantId)
                .applicantId(OPERATOR)
                .status("PENDING")
                .build();
    }

    private void actingAsPlatformAdmin() {
        authenticate(true);
        TenantContext.set(TenantContext.Ctx.builder()
                .tenantId(HOME)
                .actingTenantId(TARGET)
                .actingTenantCode("acme")
                .userId(OPERATOR)
                .build());
    }

    private void authenticate(boolean platformAdmin) {
        UserPrincipal principal = UserPrincipal.builder()
                .id(OPERATOR)
                .tenantId(HOME)
                .tenantCode("default")
                .username("root")
                .status("ACTIVE")
                .principalType(UserPrincipal.TYPE_USER)
                .platformAdmin(platformAdmin)
                .tenantAdmin(platformAdmin)
                .build();
        SecurityContextHolder.getContext().setAuthentication(
                UsernamePasswordAuthenticationToken.authenticated(principal, null, principal.getAuthorities()));
    }
}
