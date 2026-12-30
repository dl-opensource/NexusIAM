package com.nexusiam.governance;

import com.nexusiam.authz.service.AppGrantService;
import com.nexusiam.authz.service.RoleService;
import com.nexusiam.authz.service.SubjectRoleService;
import com.nexusiam.common.api.BizException;
import com.nexusiam.common.api.ErrorCode;
import com.nexusiam.common.api.PageResult;
import com.nexusiam.common.event.IdentityEventPublisher;
import com.nexusiam.common.tenant.TenantContext;
import com.nexusiam.governance.controller.AccessReviewController;
import com.nexusiam.governance.dto.ReviewItemDecisionRequest;
import com.nexusiam.governance.entity.GovAccessReviewItemEntity;
import com.nexusiam.governance.mapper.GovAccessReviewItemMapper;
import com.nexusiam.governance.mapper.GovAccessReviewMapper;
import com.nexusiam.governance.mapper.GovDirectoryMapper;
import com.nexusiam.governance.service.AccessReviewService;
import com.nexusiam.governance.service.GovDirectory;
import com.nexusiam.governance.service.GovNotifier;
import com.nexusiam.governance.support.GovAudit;
import com.nexusiam.governance.vo.AccessReviewItemVO;
import com.nexusiam.identity.principal.UserPrincipal;
import com.nexusiam.session.impl.RedisLockSupport;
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
 * 审查人门户的租户口径。
 *
 * <p>「我的待审查明细」是审查人自身的待办，键是 {@code (tenantId, reviewerId)}，租户必须取归属租户；
 * 而处置接口同时承担合规官代他人收尾的兜底语义，不能把租户固定为归属租户。</p>
 */
class AccessReviewSubjectTenantTest {

    private static final long HOME = 7L;
    private static final long TARGET = 42L;
    private static final long OPERATOR = 9L;
    private static final long ITEM_ID = 700L;

    private final GovAccessReviewItemMapper itemMapper = mock(GovAccessReviewItemMapper.class);
    private final AccessReviewService service = spy(new AccessReviewService(
            mock(GovAccessReviewMapper.class),
            itemMapper,
            mock(GovDirectoryMapper.class),
            mock(GovDirectory.class),
            mock(GovNotifier.class),
            mock(GovAudit.class),
            mock(RoleService.class),
            mock(SubjectRoleService.class),
            mock(AppGrantService.class),
            mock(RedisLockSupport.class), mock(IdentityEventPublisher.class)));
    private final AccessReviewController controller = new AccessReviewController(service);

    @AfterEach
    void tearDown() {
        TenantContext.clear();
        SecurityContextHolder.clearContext();
    }

    @Test
    @DisplayName("切换租户期间：「我的待审查明细」按归属租户取，不跟着切换走")
    void myItemsStayOnHomeTenant() {
        actingAsPlatformAdmin();
        PageResult<AccessReviewItemVO> empty = PageResult.<AccessReviewItemVO>of(List.of(), 0L, 1L, 20L);
        // spy 的 stub 必须用 doReturn：when(spy.myItems(...)) 会先执行一次真实方法
        doReturn(empty).when(service).myItems(HOME, OPERATOR, null);

        controller.myItems(null);

        verify(service).myItems(HOME, OPERATOR, null);
        verify(service, never()).myItems(TARGET, OPERATOR, null);
    }

    @Test
    @DisplayName("切换租户期间：待办角标同样按归属租户统计")
    void myItemCountStaysOnHomeTenant() {
        actingAsPlatformAdmin();
        doReturn(3L).when(service).myPendingCount(HOME, OPERATOR);

        controller.myItemCount();

        verify(service).myPendingCount(HOME, OPERATOR);
        verify(service, never()).myPendingCount(TARGET, OPERATOR);
    }

    @Test
    @DisplayName("切换租户期间：处置「我队列里的明细」按实体自己的租户继续，不看生效租户")
    void platformAdminDecideUsesEntityTenant() {
        actingAsPlatformAdmin();
        ReviewItemDecisionRequest request = request();
        when(itemMapper.selectById(ITEM_ID)).thenReturn(item(HOME));
        doReturn(null).when(service).decide(HOME, ITEM_ID, request, OPERATOR, "root");

        service.decideAsReviewer(ITEM_ID, request, OPERATOR, "root");

        verify(service).decide(HOME, ITEM_ID, request, OPERATOR, "root");
        verify(service, never()).decide(TARGET, ITEM_ID, request, OPERATOR, "root");
    }

    @Test
    @DisplayName("平台管理员切到 B 仍能代 B 的审查人收尾：归属校验豁免，管理能力不受归属租户限制")
    void platformAdminCanStillDecideTargetTenantItem() {
        actingAsPlatformAdmin();
        ReviewItemDecisionRequest request = request();
        when(itemMapper.selectById(ITEM_ID)).thenReturn(item(TARGET));
        doReturn(null).when(service).decide(TARGET, ITEM_ID, request, OPERATOR, "root");

        service.decideAsReviewer(ITEM_ID, request, OPERATOR, "root");

        verify(service).decide(TARGET, ITEM_ID, request, OPERATOR, "root");
    }

    @Test
    @DisplayName("非平台管理员不能处置别的租户的明细：按实体租户校验，越界直接拒绝")
    void crossTenantDecideIsRejected() {
        authenticate(false);
        TenantContext.set(TenantContext.Ctx.builder().tenantId(HOME).userId(OPERATOR).build());
        when(itemMapper.selectById(ITEM_ID)).thenReturn(item(TARGET));

        BizException error = assertThrows(BizException.class,
                () -> service.decideAsReviewer(ITEM_ID, request(), OPERATOR, "operator"));

        assertEquals(ErrorCode.NOT_FOUND.getCode(), error.getCode(),
                "跨租户必须回 404 而不是 403：明细主键是自增的，403 等于确认这个 id 在别的租户里确实存在");
        verify(service, never()).decide(anyLong(), anyLong(), any(), anyLong(), anyString());
    }

    private ReviewItemDecisionRequest request() {
        ReviewItemDecisionRequest request = new ReviewItemDecisionRequest();
        request.setDecision("KEEP");
        return request;
    }

    private GovAccessReviewItemEntity item(long tenantId) {
        return GovAccessReviewItemEntity.builder()
                .id(ITEM_ID)
                .tenantId(tenantId)
                .reviewId(1L)
                .reviewerId(OPERATOR)
                .decision("PENDING")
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
