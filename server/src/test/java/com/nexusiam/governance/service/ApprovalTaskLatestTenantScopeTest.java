package com.nexusiam.governance.service;

import com.nexusiam.common.event.IdentityEventPublisher;
import com.nexusiam.common.tenant.TenantContext;
import com.nexusiam.governance.entity.GovApprovalTaskEntity;
import com.nexusiam.governance.mapper.GovApprovalFlowMapper;
import com.nexusiam.governance.mapper.GovApprovalRecordMapper;
import com.nexusiam.governance.mapper.GovApprovalTaskMapper;
import com.nexusiam.governance.mapper.GovApprovalTodoMapper;
import com.nexusiam.governance.support.GovAudit;
import com.nexusiam.governance.support.GovConstants;
import com.nexusiam.governance.support.GovTenants;
import com.nexusiam.session.impl.RedisLockSupport;
import org.apache.ibatis.annotations.Select;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.mockito.ArgumentCaptor;
import org.springframework.beans.factory.ObjectProvider;

import java.lang.reflect.Method;
import java.util.List;
import java.util.Optional;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.ArgumentMatchers.anyList;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

/**
 * 按业务单据回查最新审批实例时的租户范围（纯 Mockito，无 Spring 上下文/DB）。
 *
 * <p>{@code business_id} 只是业务表主键：全局唯一，但可枚举，而过去那条查询除了
 * {@code business_type} 之外不带任何租户条件，{@code latestOf} 连租户参数都没有——
 * 任何拿到工单 id 的调用方都能读到别的租户的审批实例（申请人、审批轨迹、单号）。</p>
 *
 * <p>范围刻意取 {@code GovTenants.readScope}（本租户 + 平台下发）而不是精确相等：
 * {@code ApprovalTaskService.start} 写入的就是这个口径，而查到实例之后紧接着的
 * {@code withdraw} / {@code approve} 走 {@code requireTask}，用的也是这个口径。
 * 三者一旦不同源，就会出现「这里查得到、下一步却报审批实例不存在」的自相矛盾。</p>
 */
class ApprovalTaskLatestTenantScopeTest {

    private static final Long TENANT = 7L;
    private static final Long TICKET_ID = 55L;

    private GovApprovalTaskMapper taskMapper;
    private ApprovalTaskService service;

    @BeforeEach
    @SuppressWarnings("unchecked")
    void setUp() {
        taskMapper = mock(GovApprovalTaskMapper.class);
        service = new ApprovalTaskService(taskMapper, mock(GovApprovalTodoMapper.class),
                mock(GovApprovalRecordMapper.class), mock(GovApprovalFlowMapper.class),
                mock(ApprovalFlowService.class), mock(GovDirectory.class), mock(GovNotifier.class),
                mock(GovAudit.class), mock(IdentityEventPublisher.class), mock(ObjectProvider.class),
                mock(RedisLockSupport.class));
    }

    @Test
    @DisplayName("业务租户回查：范围是本租户 + 平台下发，与 requireTask 同源")
    void latestOfScopesQueryToOwnTenantAndPlatform() {
        when(taskMapper.selectLatestByBusiness(eq(GovConstants.BIZ_TEMP_PERMISSION), eq(TICKET_ID), anyList()))
                .thenReturn(task());

        Optional<GovApprovalTaskEntity> found =
                service.latestOf(TENANT, GovConstants.BIZ_TEMP_PERMISSION, TICKET_ID);

        assertTrue(found.isPresent());
        assertEquals(GovTenants.readScope(TENANT), capturedTenantScope(),
                "查得到却改不动是最坏的结果：范围必须与 requireTask 一致");
        assertTrue(capturedTenantScope().contains(TENANT));
        assertTrue(capturedTenantScope().contains(TenantContext.PLATFORM_TENANT_ID));
    }

    @Test
    @DisplayName("平台租户回查：仅可见平台自身实例，范围不被放宽")
    void latestOfForPlatformTenantSeesOnlyPlatformRows() {
        when(taskMapper.selectLatestByBusiness(eq(GovConstants.BIZ_TEMP_PERMISSION), eq(TICKET_ID), anyList()))
                .thenReturn(task());

        service.latestOf(TenantContext.PLATFORM_TENANT_ID, GovConstants.BIZ_TEMP_PERMISSION, TICKET_ID);

        assertEquals(List.of(TenantContext.PLATFORM_TENANT_ID), capturedTenantScope());
    }

    @Test
    @DisplayName("tenantId 为 null（定时任务没有租户上下文）时按平台租户处理，不许退化成不加条件")
    void latestOfTreatsNullTenantAsPlatform() {
        when(taskMapper.selectLatestByBusiness(eq(GovConstants.BIZ_TEMP_PERMISSION), eq(TICKET_ID), anyList()))
                .thenReturn(task());

        service.latestOf(null, GovConstants.BIZ_TEMP_PERMISSION, TICKET_ID);

        assertEquals(List.of(TenantContext.PLATFORM_TENANT_ID), capturedTenantScope());
    }

    @Test
    @DisplayName("SQL 本身必须用上租户范围：服务层传了而查询不用，等于没传")
    void mapperQueryCarriesTenantCondition() throws Exception {
        Method method = GovApprovalTaskMapper.class.getMethod("selectLatestByBusiness",
                String.class, Long.class, List.class);
        String sql = String.join(" ", method.getAnnotation(Select.class).value());

        assertTrue(sql.contains("tenant_id IN"), "查询必须按租户范围过滤: " + sql);
        assertTrue(sql.contains("tenantIds"), "过滤用的必须是服务层传下来的那份范围: " + sql);
        assertTrue(sql.contains("business_type = #{businessType}"),
                "business_id 只在 business_type 之内才有意义，该条件不得移除: " + sql);
    }

    // ============================== 桩与断言辅助 ==============================

    private static GovApprovalTaskEntity task() {
        GovApprovalTaskEntity task = new GovApprovalTaskEntity();
        task.setId(900L);
        task.setTenantId(TENANT);
        task.setBusinessType(GovConstants.BIZ_TEMP_PERMISSION);
        task.setBusinessId(TICKET_ID);
        task.setStatus(GovConstants.TASK_PENDING);
        return task;
    }

    @SuppressWarnings("unchecked")
    private List<Long> capturedTenantScope() {
        ArgumentCaptor<List<Long>> captor = ArgumentCaptor.forClass(List.class);
        verify(taskMapper).selectLatestByBusiness(eq(GovConstants.BIZ_TEMP_PERMISSION), eq(TICKET_ID),
                captor.capture());
        return captor.getValue();
    }
}
