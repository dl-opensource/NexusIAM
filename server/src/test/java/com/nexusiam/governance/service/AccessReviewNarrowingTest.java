package com.nexusiam.governance.service;

import com.baomidou.mybatisplus.core.MybatisConfiguration;
import com.baomidou.mybatisplus.core.metadata.TableInfoHelper;
import com.nexusiam.authz.service.AppGrantService;
import com.nexusiam.authz.service.RoleService;
import com.nexusiam.authz.service.SubjectRoleService;
import com.nexusiam.common.api.BizException;
import com.nexusiam.common.api.ErrorCode;
import com.nexusiam.common.event.IdentityEventPublisher;
import com.nexusiam.governance.dto.GovGrantSnapshot;
import com.nexusiam.governance.dto.ReviewItemDecisionRequest;
import com.nexusiam.governance.entity.GovAccessReviewEntity;
import com.nexusiam.governance.entity.GovAccessReviewItemEntity;
import com.nexusiam.governance.mapper.GovAccessReviewItemMapper;
import com.nexusiam.governance.mapper.GovAccessReviewMapper;
import com.nexusiam.governance.mapper.GovDirectoryMapper;
import com.nexusiam.governance.support.GovAudit;
import com.nexusiam.governance.support.GovConstants;
import com.nexusiam.session.impl.RedisLockSupport;
import org.apache.ibatis.annotations.Select;
import org.apache.ibatis.builder.MapperBuilderAssistant;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.mockito.ArgumentCaptor;

import java.lang.reflect.Method;
import java.time.LocalDateTime;
import java.util.Collection;
import java.util.List;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyBoolean;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.ArgumentMatchers.isNull;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

/**
 * 访问审查的「收窄保留」必须真的是收窄（纯 Mockito，无 Spring 上下文/DB）。
 *
 * <p>三条缺陷都在这里收口：一是 {@code grant_ticket_id} 被抹掉——它是落地工单对这条绑定的所有权凭据，
 * 抹掉之后 {@code revokeByTicket} 一行也匹配不到，一次「收窄」把时限授权变成了永久授权；
 * 二是到期时间只校验「晚于现在」，审查人能把一小时的 JIT 授权改成几年后，而界面上写的是收窄；
 * 三是组织范围不校验归属与子集关系，且 SoD 无条件跳过。</p>
 */
class AccessReviewNarrowingTest {

    private static final Long TENANT = 7L;
    private static final Long REVIEW_ID = 60L;
    private static final Long ITEM_ID = 700L;
    private static final Long BINDING_ID = 800L;
    private static final Long ROLE_ID = 41L;
    private static final Long SUBJECT_ID = 9L;
    private static final Long REVIEWER_ID = 9L;
    private static final Long TICKET_ID = 55L;
    private static final Long ORG_ID = 20L;
    private static final Long CHILD_ORG_ID = 21L;
    private static final Long FOREIGN_ORG_ID = 99L;
    private static final String OPERATOR = "alice";

    private GovAccessReviewMapper reviewMapper;
    private GovAccessReviewItemMapper itemMapper;
    private GovDirectoryMapper directoryMapper;
    private GovDirectory directory;
    private SubjectRoleService subjectRoleService;
    private AccessReviewService service;

    private GovAccessReviewItemEntity item;
    private GovGrantSnapshot live;

    /** Lambda 条件构造器即时解析列名，脱离 Spring/MyBatis 时需手工初始化表元数据缓存。 */
    @BeforeAll
    static void initMybatisPlusTableInfo() {
        MapperBuilderAssistant assistant = new MapperBuilderAssistant(new MybatisConfiguration(), "");
        TableInfoHelper.initTableInfo(assistant, GovAccessReviewEntity.class);
        TableInfoHelper.initTableInfo(assistant, GovAccessReviewItemEntity.class);
    }

    @BeforeEach
    void setUp() {
        reviewMapper = mock(GovAccessReviewMapper.class);
        itemMapper = mock(GovAccessReviewItemMapper.class);
        directoryMapper = mock(GovDirectoryMapper.class);
        directory = mock(GovDirectory.class);
        subjectRoleService = mock(SubjectRoleService.class);
        service = new AccessReviewService(reviewMapper, itemMapper, directoryMapper, directory,
                mock(GovNotifier.class), mock(GovAudit.class), mock(RoleService.class), subjectRoleService,
                mock(AppGrantService.class), mock(RedisLockSupport.class), mock(IdentityEventPublisher.class));

        item = GovAccessReviewItemEntity.builder()
                .id(ITEM_ID)
                .tenantId(TENANT)
                .reviewId(REVIEW_ID)
                .subjectType("USER")
                .subjectId(SUBJECT_ID)
                .grantType(GovConstants.GRANT_ROLE)
                .grantId(BINDING_ID)
                .grantName("DBA_READONLY")
                .reviewerId(REVIEWER_ID)
                .decision(GovConstants.DECISION_PENDING)
                .build();
        live = snapshot(null, LocalDateTime.now().plusHours(1));
        when(itemMapper.selectById(ITEM_ID)).thenReturn(item);
        when(reviewMapper.selectOne(any())).thenReturn(review());
        when(directoryMapper.selectRoleBindingsByIds(any())).thenReturn(List.of(live));
    }

    // ============================== 工单归属凭据 ==============================

    @Test
    @DisplayName("收窄保留必须原样带上 grant_ticket_id，否则到期回收一行也收不到，临时授权变永久")
    void modifyPreservesGrantTicketId() {
        LocalDateTime narrowed = LocalDateTime.now().plusMinutes(30);

        service.decide(TENANT, ITEM_ID, modifyRequest(narrowed, null), REVIEWER_ID, OPERATOR);

        verifyNarrowingGrant(null, narrowed, true);
        assertEquals(GovConstants.DECISION_MODIFY, capturedItem().getDecision());
        assertEquals(1, capturedItem().getApplied().intValue());
    }

    @Test
    @DisplayName("快照投影必须实际查出 grant_ticket_id：投影里没有这一列时，上面的断言只验证了一个 null")
    void snapshotProjectionSelectsGrantTicketId() throws Exception {
        Method method = GovDirectoryMapper.class.getMethod("selectRoleBindingsByIds", Collection.class);
        String sql = String.join(" ", method.getAnnotation(Select.class).value());

        assertTrue(sql.contains("grant_ticket_id"),
                "selectRoleBindingsByIds 的投影里没有 grant_ticket_id，liveGrant 拿到的永远是 null，"
                        + "收窄保留就会把工单归属抹掉：" + sql);
    }

    // ============================== 到期时间只能提前 ==============================

    @Test
    @DisplayName("把一小时的 JIT 授权改成两年后：拒绝。延长有效期要走临时权限续期审批，不是审查处置")
    void modifyCannotExtendExpiry() {
        BizException exception = assertThrows(BizException.class, () -> service.decide(TENANT, ITEM_ID,
                modifyRequest(LocalDateTime.now().plusYears(2), null), REVIEWER_ID, OPERATOR));

        assertEquals(ErrorCode.BAD_REQUEST, exception.getErrorCode());
        assertTrue(exception.getMessage().contains("续期"), exception.getMessage());
        verifyNoGrantWritten();
    }

    @Test
    @DisplayName("新到期时间与原到期时间相同：同样拒绝，收窄必须严格早于原值")
    void modifyCannotKeepTheSameExpiry() {
        BizException exception = assertThrows(BizException.class, () -> service.decide(TENANT, ITEM_ID,
                modifyRequest(live.getExpireAt(), null), REVIEWER_ID, OPERATOR));

        assertEquals(ErrorCode.BAD_REQUEST, exception.getErrorCode());
        verifyNoGrantWritten();
    }

    @Test
    @DisplayName("永久授权改成有限期是真收窄：放行，并保留工单归属")
    void permanentGrantCanBeNarrowedToFinite() {
        live = snapshot(null, null);
        when(directoryMapper.selectRoleBindingsByIds(any())).thenReturn(List.of(live));
        LocalDateTime narrowed = LocalDateTime.now().plusMinutes(30);

        service.decide(TENANT, ITEM_ID, modifyRequest(narrowed, null), REVIEWER_ID, OPERATOR);

        verifyNarrowingGrant(null, narrowed, true);
    }

    // ============================== 组织范围只能落在原范围之内 ==============================

    @Test
    @DisplayName("组织范围改到原范围之外：拒绝，审查处置不能把授权放大到别的组织")
    void modifyOrgMustStayWithinOriginalSubtree() {
        live = snapshot(ORG_ID, LocalDateTime.now().plusHours(1));
        when(directoryMapper.selectRoleBindingsByIds(any())).thenReturn(List.of(live));
        when(directory.subtreeOrgIds(TENANT, ORG_ID)).thenReturn(List.of(ORG_ID, CHILD_ORG_ID));

        BizException exception = assertThrows(BizException.class, () -> service.decide(TENANT, ITEM_ID,
                modifyRequest(LocalDateTime.now().plusMinutes(30), FOREIGN_ORG_ID), REVIEWER_ID, OPERATOR));

        assertEquals(ErrorCode.BAD_REQUEST, exception.getErrorCode());
        verifyNoGrantWritten();
    }

    @Test
    @DisplayName("从子组织放大到父组织：同样是放权，拒绝")
    void modifyCannotWidenOrgFromChildToParent() {
        live = snapshot(CHILD_ORG_ID, LocalDateTime.now().plusHours(1));
        when(directoryMapper.selectRoleBindingsByIds(any())).thenReturn(List.of(live));
        when(directory.subtreeOrgIds(TENANT, CHILD_ORG_ID)).thenReturn(List.of(CHILD_ORG_ID));

        BizException exception = assertThrows(BizException.class, () -> service.decide(TENANT, ITEM_ID,
                modifyRequest(LocalDateTime.now().plusMinutes(30), ORG_ID), REVIEWER_ID, OPERATOR));

        assertEquals(ErrorCode.BAD_REQUEST, exception.getErrorCode());
        verifyNoGrantWritten();
    }

    @Test
    @DisplayName("原范围为全租户时，目标组织仍必须属于本租户：外租户的组织 id 一律拒绝")
    void modifyOrgMustBelongToTheReviewTenant() {
        when(directory.orgExists(TENANT, FOREIGN_ORG_ID)).thenReturn(false);

        BizException exception = assertThrows(BizException.class, () -> service.decide(TENANT, ITEM_ID,
                modifyRequest(LocalDateTime.now().plusMinutes(30), FOREIGN_ORG_ID), REVIEWER_ID, OPERATOR));

        assertEquals(ErrorCode.BAD_REQUEST, exception.getErrorCode());
        verify(directory).orgExists(TENANT, FOREIGN_ORG_ID);
        verifyNoGrantWritten();
    }

    @Test
    @DisplayName("收窄到子组织：新范围授权 + 旧范围回收两步都落地，工单归属仍保留")
    void narrowingOrgToChildRewritesAndRevokesOldScope() {
        live = snapshot(ORG_ID, LocalDateTime.now().plusHours(1));
        when(directoryMapper.selectRoleBindingsByIds(any())).thenReturn(List.of(live));
        when(directory.subtreeOrgIds(TENANT, ORG_ID)).thenReturn(List.of(ORG_ID, CHILD_ORG_ID));
        LocalDateTime narrowed = LocalDateTime.now().plusMinutes(30);

        service.decide(TENANT, ITEM_ID, modifyRequest(narrowed, CHILD_ORG_ID), REVIEWER_ID, OPERATOR);

        verifyNarrowingGrant(CHILD_ORG_ID, narrowed, true);
        ArgumentCaptor<String> reason = ArgumentCaptor.forClass(String.class);
        verify(subjectRoleService).revoke(eq(TENANT), eq("USER"), eq(SUBJECT_ID), eq(ROLE_ID), eq(ORG_ID),
                reason.capture(), eq(OPERATOR));
        assertTrue(reason.getValue().contains("组织范围已收窄至 " + CHILD_ORG_ID), reason.getValue());
    }

    // ============================== 桩与断言辅助 ==============================

    private void verifyNarrowingGrant(Long expectedOrgId, LocalDateTime expectedExpireAt, boolean expectedSkipSod) {
        verify(subjectRoleService).grant(eq(TENANT), eq("USER"), eq(SUBJECT_ID), eq(ROLE_ID),
                expectedOrgId == null ? isNull() : eq(expectedOrgId),
                eq(GovConstants.SOURCE_MANUAL), isNull(), eq(expectedExpireAt), eq(TICKET_ID),
                anyString(), eq(OPERATOR), eq(expectedSkipSod));
    }

    private void verifyNoGrantWritten() {
        verify(subjectRoleService, never()).grant(any(), any(), any(), any(), any(), any(), any(), any(), any(),
                any(), any(), anyBoolean());
        verify(subjectRoleService, never()).revoke(any(), any(), any(), any(), any(), any(), any());
        verify(itemMapper, never()).updateById(any(GovAccessReviewItemEntity.class));
    }

    private GovAccessReviewItemEntity capturedItem() {
        ArgumentCaptor<GovAccessReviewItemEntity> captor = ArgumentCaptor.forClass(GovAccessReviewItemEntity.class);
        verify(itemMapper).updateById(captor.capture());
        return captor.getValue();
    }

    private static ReviewItemDecisionRequest modifyRequest(LocalDateTime expireAt, Long orgId) {
        ReviewItemDecisionRequest request = new ReviewItemDecisionRequest();
        request.setDecision(GovConstants.DECISION_MODIFY);
        request.setComment("收窄保留：只保留到本次审计结束");
        request.setModifyExpireAt(expireAt);
        request.setModifyOrgId(orgId);
        return request;
    }

    private static GovAccessReviewEntity review() {
        return GovAccessReviewEntity.builder()
                .id(REVIEW_ID)
                .tenantId(TENANT)
                .code("AR-20260101-001")
                .name("季度权限复审")
                .scopeType("TENANT")
                .status(GovConstants.REVIEW_IN_PROGRESS)
                .startedAt(LocalDateTime.now().minusDays(1))
                .durationDays(7)
                .build();
    }

    private static GovGrantSnapshot snapshot(Long orgId, LocalDateTime expireAt) {
        GovGrantSnapshot snapshot = new GovGrantSnapshot();
        snapshot.setId(BINDING_ID);
        snapshot.setTenantId(TENANT);
        snapshot.setSubjectType("USER");
        snapshot.setSubjectId(SUBJECT_ID);
        snapshot.setRoleId(ROLE_ID);
        snapshot.setOrgId(orgId);
        snapshot.setStatus(SubjectRoleService.STATUS_ACTIVE);
        snapshot.setExpireAt(expireAt);
        snapshot.setGrantTicketId(TICKET_ID);
        return snapshot;
    }
}