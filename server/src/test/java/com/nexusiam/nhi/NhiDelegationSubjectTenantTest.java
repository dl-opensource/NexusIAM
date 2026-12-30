package com.nexusiam.nhi;

import com.nexusiam.audit.AuditService;
import com.nexusiam.common.api.BizException;
import com.nexusiam.common.api.ErrorCode;
import com.nexusiam.common.api.PageResult;
import com.nexusiam.common.event.IdentityEventPublisher;
import com.nexusiam.common.tenant.TenantContext;
import com.nexusiam.identity.principal.UserPrincipal;
import com.nexusiam.nhi.controller.NhiDelegationController;
import com.nexusiam.nhi.dto.DelegationGrantRequest;
import com.nexusiam.nhi.dto.DelegationQuery;
import com.nexusiam.nhi.dto.DelegationRevokeRequest;
import com.nexusiam.nhi.entity.NhiDelegationEntity;
import com.nexusiam.nhi.mapper.NhiAgentMapper;
import com.nexusiam.nhi.mapper.NhiDelegationMapper;
import com.nexusiam.nhi.mapper.NhiServiceAccountMapper;
import com.nexusiam.nhi.service.NhiDelegationService;
import com.nexusiam.nhi.service.NhiPrincipalAssembler;
import com.nexusiam.nhi.vo.DelegationVO;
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
import static org.mockito.Mockito.doReturn;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.spy;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

/**
 * 委派接口里「我的」与「管理」两类入口的租户口径。
 *
 * <p>平台管理员切换租户期间，物理租户（A）与生效租户（B）不同。「我发出的委派」必须按归属租户 A
 * 取，否则个人中心里永远是空表；而「撤销他人的委派」是管理动作，不能被归属租户限定。</p>
 */
class NhiDelegationSubjectTenantTest {

    /** 主体自己的租户 */
    private static final long HOME = 7L;
    /** 切换目标 */
    private static final long TARGET = 42L;
    private static final long OPERATOR = 9L;
    private static final long DELEGATION_ID = 300L;

    private final NhiDelegationMapper delegationMapper = mock(NhiDelegationMapper.class);
    private final NhiDelegationService service = spy(new NhiDelegationService(
            delegationMapper,
            mock(NhiAgentMapper.class),
            mock(NhiServiceAccountMapper.class),
            mock(NhiPrincipalAssembler.class),
            mock(AuditService.class),
            mock(IdentityEventPublisher.class),
            2));
    private final NhiDelegationController controller = new NhiDelegationController(service);

    @AfterEach
    void tearDown() {
        TenantContext.clear();
        SecurityContextHolder.clearContext();
    }

    @Test
    @DisplayName("切换租户期间：「我发出的委派」按归属租户取，不跟着切换走")
    void mineStaysOnHomeTenant() {
        actingAsPlatformAdmin();
        PageResult<DelegationVO> empty = PageResult.<DelegationVO>of(List.of(), 0L, 1L, 20L);
        // spy 的 stub 必须用 doReturn：when(spy.mine(...)) 会先执行一次真实方法
        doReturn(empty).when(service).mine(HOME, OPERATOR, null);

        controller.mine(null);

        verify(service).mine(HOME, OPERATOR, null);
        verify(service, never()).mine(TARGET, OPERATOR, null);
    }

    @Test
    @DisplayName("切换租户期间：撤销走「按 id 取实体」，调用方不再决定查哪个租户")
    void revokeDelegatesTenantChoiceToService() {
        actingAsPlatformAdmin();
        DelegationRevokeRequest request = request();
        doReturn(null).when(service).changeStatusBySubject(anyLong(), any(), anyString());
        doReturn(null).when(service).changeStatus(anyLong(), anyLong(), any(), anyString());

        controller.revoke(DELEGATION_ID, request);

        verify(service).changeStatusBySubject(DELEGATION_ID, request, "root");
        verify(service, never()).changeStatus(anyLong(), anyLong(), any(), anyString());
    }

    @Test
    @DisplayName("切换租户期间：撤销「我发出的委派」按实体自己的租户继续，不看生效租户")
    void platformAdminRevokeUsesEntityTenant() {
        actingAsPlatformAdmin();
        DelegationRevokeRequest request = request();
        when(delegationMapper.selectById(DELEGATION_ID)).thenReturn(delegation(HOME));
        doReturn(null).when(service).changeStatus(HOME, DELEGATION_ID, request, "root");

        service.changeStatusBySubject(DELEGATION_ID, request, "root");

        verify(service).changeStatus(HOME, DELEGATION_ID, request, "root");
        verify(service, never()).changeStatus(TARGET, DELEGATION_ID, request, "root");
    }

    @Test
    @DisplayName("平台管理员切到 B 仍能撤销 B 里的委派：归属校验豁免，管理能力不受归属租户限制")
    void platformAdminCanStillRevokeTargetTenantDelegation() {
        actingAsPlatformAdmin();
        DelegationRevokeRequest request = request();
        when(delegationMapper.selectById(DELEGATION_ID)).thenReturn(delegation(TARGET));
        doReturn(null).when(service).changeStatus(TARGET, DELEGATION_ID, request, "root");

        service.changeStatusBySubject(DELEGATION_ID, request, "root");

        verify(service).changeStatus(TARGET, DELEGATION_ID, request, "root");
    }

    @Test
    @DisplayName("非平台管理员不能撤销别的租户的委派：按实体租户校验，越界直接拒绝")
    void crossTenantRevokeIsRejected() {
        authenticate(false);
        TenantContext.set(TenantContext.Ctx.builder().tenantId(HOME).userId(OPERATOR).build());
        when(delegationMapper.selectById(DELEGATION_ID)).thenReturn(delegation(TARGET));

        BizException error = assertThrows(BizException.class,
                () -> service.changeStatusBySubject(DELEGATION_ID, request(), "operator"));

        assertEquals(ErrorCode.NOT_FOUND.getCode(), error.getCode(),
                "跨租户必须回 404 而不是 403：委派主键是自增的，403 等于确认这个 id 在别的租户里确实存在");
        verify(service, never()).changeStatus(anyLong(), anyLong(), any(), anyString());
    }

    @Test
    @DisplayName("授予的租户随「授权方是谁」而变：自助落到归属租户，代他人仍用生效租户")
    void grantPicksTenantByDelegator() {
        actingAsPlatformAdmin();
        DelegationGrantRequest self = grantRequest(OPERATOR);
        DelegationGrantRequest other = grantRequest(OPERATOR + 1);
        doReturn(null).when(service).grant(anyLong(), any(), anyString());

        service.grant(self, "root");
        service.grant(other, "root");

        verify(service).grant(HOME, self, "root");
        verify(service).grant(TARGET, other, "root");
    }

    @Test
    @DisplayName("授权方类型带空白仍按自助处理：外层判据必须与内层 normalize 同口径")
    void paddedDelegatorTypeIsStillTreatedAsSelf() {
        actingAsPlatformAdmin();
        DelegationGrantRequest self = grantRequest(OPERATOR);
        self.setDelegatorType(" user ");
        doReturn(null).when(service).grant(anyLong(), any(), anyString());

        service.grant(self, "root");

        verify(service).grant(HOME, self, "root");
        verify(service, never()).grant(TARGET, self, "root");
    }

    private DelegationRevokeRequest request() {
        DelegationRevokeRequest request = new DelegationRevokeRequest();
        request.setStatus("REVOKED");
        request.setReason("测试撤销");
        return request;
    }

    private DelegationGrantRequest grantRequest(long delegatorId) {
        DelegationGrantRequest request = new DelegationGrantRequest();
        request.setDelegatorType(UserPrincipal.TYPE_USER);
        request.setDelegatorId(delegatorId);
        request.setDelegateType(UserPrincipal.TYPE_AGENT);
        request.setDelegateId(88L);
        request.setScopeType("ROLE");
        request.setReason("测试授予");
        return request;
    }

    private NhiDelegationEntity delegation(long tenantId) {
        return NhiDelegationEntity.builder()
                .id(DELEGATION_ID)
                .tenantId(tenantId)
                .delegationId("d-1")
                .delegatorType(UserPrincipal.TYPE_USER)
                .delegatorId(OPERATOR)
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
                .tenantAdmin(true)
                .build();
        SecurityContextHolder.getContext().setAuthentication(
                UsernamePasswordAuthenticationToken.authenticated(principal, null, principal.getAuthorities()));
    }
}
