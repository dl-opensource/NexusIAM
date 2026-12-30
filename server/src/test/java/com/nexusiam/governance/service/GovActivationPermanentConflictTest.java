package com.nexusiam.governance.service;

import com.nexusiam.authz.entity.RoleEntity;
import com.nexusiam.authz.service.PermissionService;
import com.nexusiam.authz.service.RoleService;
import com.nexusiam.authz.service.SubjectRoleService;
import com.nexusiam.authz.vo.SubjectRoleVO;
import com.nexusiam.common.api.BizException;
import com.nexusiam.common.api.ErrorCode;
import com.nexusiam.governance.entity.TempPermissionEntity;
import com.nexusiam.governance.support.GovConstants;
import com.nexusiam.policy.mapper.PolicyMapper;
import com.nexusiam.policy.service.PolicyService;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.time.LocalDateTime;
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
 * 临时授权落地时不能覆盖主体已有的永久授权（纯 Mockito，无 Spring 上下文/DB）。
 *
 * <p>受理期（{@code TempPermissionService#validateTarget}）已经有一道守卫，但受理到审批通过之间
 * 有一段空窗：管理员手工授予、组继承变更、同步任务下发，都可能让主体在这段时间里拿到永久绑定。
 * 落地那一刻走的是 {@code SubjectRoleService#grant} 的 upsert——同一条 (主体, 角色, 组织) 行会被
 * 原地改写成带到期时间的绑定，于是到期回收把人家本来就有的权限一起收走。</p>
 *
 * <p>本类钉的是落地前的最后一道闸：拒绝落地，并且一句能照着做的话。</p>
 */
class GovActivationPermanentConflictTest {

    private static final Long TENANT = 7L;
    private static final Long SUBJECT_ID = 9L;
    private static final Long ROLE_ID = 41L;
    private static final Long OTHER_ROLE_ID = 42L;
    private static final Long TICKET_ID = 55L;
    private static final String OPERATOR = "alice";

    private SubjectRoleService subjectRoleService;
    private RoleService roleService;
    private GovActivationService service;

    @BeforeEach
    void setUp() {
        subjectRoleService = mock(SubjectRoleService.class);
        roleService = mock(RoleService.class);
        service = new GovActivationService(subjectRoleService, roleService,
                mock(PermissionService.class), mock(PolicyService.class), mock(PolicyMapper.class));
        when(roleService.requireGrantableRole(TENANT, ROLE_ID)).thenReturn(role(ROLE_ID, "DBA_READONLY"));
        when(subjectRoleService.grant(any(), any(), any(), any(), any(), any(), any(), any(), any(), any(),
                any(), anyBoolean())).thenReturn(101L);
    }

    @Test
    @DisplayName("主体已永久持有该角色：拒绝落地，不许 upsert 覆盖那条永久授权")
    void activateRejectsWhenSubjectAlreadyHoldsTheRolePermanently() {
        when(subjectRoleService.listEffective(TENANT, "USER", SUBJECT_ID))
                .thenReturn(List.of(binding(ROLE_ID, null)));

        BizException exception = assertThrows(BizException.class,
                () -> service.activate(TENANT, roleTicket(), OPERATOR));

        assertEquals(ErrorCode.OPERATION_NOT_ALLOWED, exception.getErrorCode());
        assertTrue(exception.getMessage().contains("DBA_READONLY"),
                "错误信息必须点名是哪个角色，否则管理员无从判断该先回收哪条授权：" + exception.getMessage());
        verify(subjectRoleService, never()).grant(any(), any(), any(), any(), any(), any(), any(), any(), any(),
                any(), any(), anyBoolean());
    }

    @Test
    @DisplayName("主体持有的是同一角色的限时绑定：不冲突，正常落地")
    void activateProceedsWhenExistingBindingIsTemporary() {
        when(subjectRoleService.listEffective(TENANT, "USER", SUBJECT_ID))
                .thenReturn(List.of(binding(ROLE_ID, LocalDateTime.now().plusHours(1))));

        String ref = service.activate(TENANT, roleTicket(), OPERATOR);

        assertEquals("ROLE:DBA_READONLY", ref);
        verify(subjectRoleService).grant(eq(TENANT), eq("USER"), eq(SUBJECT_ID), eq(ROLE_ID), isNull(),
                eq(GovConstants.SOURCE_APPROVAL), any(), any(), eq(TICKET_ID), anyString(), eq(OPERATOR),
                eq(false));
    }

    @Test
    @DisplayName("主体永久持有的是别的角色：不冲突，正常落地")
    void activateProceedsWhenPermanentRoleIsDifferent() {
        when(subjectRoleService.listEffective(TENANT, "USER", SUBJECT_ID))
                .thenReturn(List.of(binding(OTHER_ROLE_ID, null)));

        String ref = service.activate(TENANT, roleTicket(), OPERATOR);

        assertEquals("ROLE:DBA_READONLY", ref);
        verify(subjectRoleService).grant(any(), any(), any(), any(), any(), any(), any(), any(), any(),
                any(), any(), anyBoolean());
    }

    @Test
    @DisplayName("受理期守卫生效：主体永久持有目标角色时，申请当场就被拒")
    void submissionGuardRejectsPermanentHolder() {
        when(subjectRoleService.listEffective(TENANT, "USER", SUBJECT_ID))
                .thenReturn(List.of(binding(ROLE_ID, null)));

        assertTrue(service.hasPermanentRole(TENANT, roleTicket()),
                "受理期必须能识别出主体已永久持有目标角色，否则这张工单会被放进来");
    }

    private static TempPermissionEntity roleTicket() {
        return TempPermissionEntity.builder()
                .id(TICKET_ID)
                .tenantId(TENANT)
                .ticketNo("TP20260101000000abcd1234")
                .subjectType("USER")
                .subjectId(SUBJECT_ID)
                .grantType(GovConstants.GRANT_ROLE)
                .roleId(ROLE_ID)
                .reason("季度审计需要只读生产库")
                .durationMinutes(120)
                .effectiveAt(LocalDateTime.now())
                .expireAt(LocalDateTime.now().plusHours(2))
                .status(GovConstants.TEMP_APPROVED)
                .build();
    }

    private static RoleEntity role(Long id, String code) {
        return RoleEntity.builder()
                .id(id)
                .tenantId(TENANT)
                .code(code)
                .name(code)
                .status("ACTIVE")
                .build();
    }

    private static SubjectRoleVO binding(Long roleId, LocalDateTime expireAt) {
        SubjectRoleVO vo = new SubjectRoleVO();
        vo.setId(1L);
        vo.setTenantId(TENANT);
        vo.setSubjectType("USER");
        vo.setSubjectId(SUBJECT_ID);
        vo.setRoleId(roleId);
        vo.setStatus("ACTIVE");
        vo.setExpireAt(expireAt);
        return vo;
    }
}
