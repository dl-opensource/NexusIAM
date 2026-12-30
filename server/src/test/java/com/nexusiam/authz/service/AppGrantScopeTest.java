package com.nexusiam.authz.service;

import com.nexusiam.app.entity.AppEntity;
import com.nexusiam.app.mapper.AppMapper;
import com.nexusiam.audit.AuditEvent;
import com.nexusiam.audit.AuditService;
import com.nexusiam.authz.dto.AppGrantSaveRequest;
import com.nexusiam.authz.entity.AppGrantEntity;
import com.nexusiam.authz.mapper.AppGrantMapper;
import com.nexusiam.authz.support.SubjectScopeResolver;
import com.nexusiam.common.api.BizException;
import com.nexusiam.common.api.ErrorCode;
import com.nexusiam.common.event.IdentityEventPublisher;
import com.nexusiam.common.tenant.TenantContext;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.mockito.ArgumentCaptor;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

/**
 * 应用授权写入侧的租户校验。
 *
 * <p>这一条与读侧的口径必须对齐：读路径（{@code grantedAppIds} / {@code isGranted}）是按
 * <b>应用自己的租户</b>展开的（{@code tenantScope} = [0, 应用租户]）。于是「A 租户 + B 租户的应用」
 * 这一行写进去之后，在 A 和 B 两条读路径上都不会被命中——页面上显示「已授权」，
 * 用户却怎么都登不进去。授权模式开始真正拦人之后，这种行是最难解释的一类工单。</p>
 */
class AppGrantScopeTest {

    private static final Long TENANT_ID = 7L;
    private static final Long OTHER_TENANT_ID = 9L;
    private static final Long APP_ID = 31L;
    private static final String APP_CODE = "crm";
    private static final Long SUBJECT_ID = 42L;

    private AppGrantMapper appGrantMapper;
    private AuditService auditService;
    private IdentityEventPublisher eventPublisher;
    private AppMapper appMapper;
    private AppGrantService service;

    @BeforeEach
    void setUp() {
        appGrantMapper = mock(AppGrantMapper.class);
        auditService = mock(AuditService.class);
        eventPublisher = mock(IdentityEventPublisher.class);
        appMapper = mock(AppMapper.class);
        service = new AppGrantService(appGrantMapper, mock(SubjectRoleService.class),
                mock(SubjectScopeResolver.class), auditService, eventPublisher, appMapper);
    }

    @Test
    @DisplayName("给别的租户的应用授权：直接拒绝——这一行写下去在两个租户的读路径上都命中不了")
    void anAppOfAnotherTenantIsRejected() {
        when(appMapper.selectById(APP_ID)).thenReturn(app(OTHER_TENANT_ID));

        BizException error = assertThrows(BizException.class,
                () -> service.grant(TENANT_ID, request(), "admin"));

        assertEquals(ErrorCode.TENANT_FORBIDDEN.getCode(), error.getCode());
        // 匹配器必须带类型：BaseMapper.insert / updateById 都有 (T) 与 (Collection<T>) 两个重载，
        // 裸 any() 会让编译器无法在两个候选之间选址。
        verify(appGrantMapper, never()).insert(any(AppGrantEntity.class));
        verify(appGrantMapper, never()).updateById(any(AppGrantEntity.class));
    }

    @Test
    @DisplayName("应用不存在：报 APP_NOT_FOUND，而不是留一行指向空气的授权")
    void aMissingAppIsRejected() {
        when(appMapper.selectById(APP_ID)).thenReturn(null);

        BizException error = assertThrows(BizException.class,
                () -> service.grant(TENANT_ID, request(), "admin"));

        assertEquals(ErrorCode.APP_NOT_FOUND.getCode(), error.getCode());
        verify(appGrantMapper, never()).insert(any(AppGrantEntity.class));
    }

    @Test
    @DisplayName("平台下发（tenantId = 0）可以指向任意租户的应用：读侧的 tenantScope 本来就含 0")
    void aPlatformGrantMayTargetAnyTenantsApp() {
        when(appMapper.selectById(APP_ID)).thenReturn(app(OTHER_TENANT_ID));

        service.grant(TenantContext.PLATFORM_TENANT_ID, request(), "platform-admin");

        verify(appGrantMapper).insert(any(AppGrantEntity.class));
    }

    @Test
    @DisplayName("同租户：正常落库，并且仍留下审计")
    void aGrantWithinTheTenantIsWritten() {
        when(appMapper.selectById(APP_ID)).thenReturn(app(TENANT_ID));

        service.grant(TENANT_ID, request(), "admin");

        verify(appGrantMapper).insert(any(AppGrantEntity.class));
        ArgumentCaptor<AuditEvent> captor = ArgumentCaptor.forClass(AuditEvent.class);
        verify(auditService).record(captor.capture());
        assertEquals("app_grant.granted", captor.getValue().getEventType());
        assertEquals(TENANT_ID, captor.getValue().getTenantId());
    }

    // ============================== 夹具 ==============================

    private static AppGrantSaveRequest request() {
        AppGrantSaveRequest request = new AppGrantSaveRequest();
        request.setAppId(APP_ID);
        request.setSubjectType("USER");
        request.setSubjectId(SUBJECT_ID);
        return request;
    }

    private static AppEntity app(Long tenantId) {
        return AppEntity.builder()
                .id(APP_ID)
                .tenantId(tenantId)
                .code(APP_CODE)
                .status("ACTIVE")
                .authorizationMode("EXPLICIT")
                .build();
    }
}
