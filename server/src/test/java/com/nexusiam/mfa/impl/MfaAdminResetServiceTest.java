package com.nexusiam.mfa.impl;

import com.nexusiam.audit.AuditCategory;
import com.nexusiam.audit.AuditEvent;
import com.nexusiam.audit.AuditResult;
import com.nexusiam.audit.AuditSeverity;
import com.nexusiam.audit.AuditService;
import com.nexusiam.common.api.BizException;
import com.nexusiam.common.api.ErrorCode;
import com.nexusiam.identity.principal.UserPrincipal;
import com.nexusiam.mfa.impl.entity.MfaTotpEntity;
import com.nexusiam.mfa.impl.entity.MfaWebAuthnEntity;
import com.nexusiam.mfa.impl.entity.PushDeviceEntity;
import com.nexusiam.mfa.impl.factor.PushAuthService;
import com.nexusiam.mfa.impl.factor.RecoveryCodeService;
import com.nexusiam.mfa.impl.factor.TotpService;
import com.nexusiam.mfa.impl.factor.UserContactResolver;
import com.nexusiam.mfa.impl.factor.WebAuthnService;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.mockito.ArgumentCaptor;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.core.context.SecurityContextHolder;

import java.util.List;
import java.util.Map;
import java.util.Optional;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyBoolean;
import static org.mockito.ArgumentMatchers.anyLong;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.verifyNoInteractions;
import static org.mockito.Mockito.when;

/**
 * 服务台重置用户 MFA 的范围、前置校验与审计。
 *
 * <p>该通道移除某个账号的全部第二因子，是一次<b>降低认证强度</b>的操作。
 * 因此三项必须固定：理由必填且原样进审计、跨租户不可取得目标用户、
 * 范围只到因子与恢复码——不修改口令、不终止会话、不修改策略。</p>
 */
class MfaAdminResetServiceTest {

    private static final long TENANT = 7L;
    private static final long USER = 9L;

    private final TotpService totpService = mock(TotpService.class);
    private final WebAuthnService webAuthnService = mock(WebAuthnService.class);
    private final PushAuthService pushAuthService = mock(PushAuthService.class);
    private final RecoveryCodeService recoveryCodeService = mock(RecoveryCodeService.class);
    private final UserContactResolver contactResolver = mock(UserContactResolver.class);
    private final AuditService auditService = mock(AuditService.class);
    private final MfaAdminResetService service = new MfaAdminResetService(
            totpService, webAuthnService, pushAuthService, recoveryCodeService, contactResolver, auditService);

    @AfterEach
    void tearDown() {
        SecurityContextHolder.clearContext();
    }

    @Test
    @DisplayName("四类因子全部作废，回执给出各类实际条数")
    void resetsEveryFactorKindAndReportsCounts() {
        login(false);
        target(false);
        when(totpService.listActive(TENANT, USER, false)).thenReturn(List.of(totp(101L), totp(102L)));
        when(webAuthnService.listCredentials(TENANT, USER)).thenReturn(List.of(webauthn(201L)));
        when(pushAuthService.listDevices(TENANT, USER)).thenReturn(List.of(push(301L), push(302L), push(303L)));
        when(recoveryCodeService.remaining(TENANT, USER)).thenReturn(6);

        Map<String, Object> counts = service.reset(TENANT, USER, "员工手机丢失，工单 INC-2231");

        assertEquals(2, counts.get("totp"));
        assertEquals(1, counts.get("webauthn"));
        assertEquals(3, counts.get("pushDevices"));
        assertEquals(6, counts.get("recoveryCodes"));
        verify(totpService).unbind(TENANT, USER, 101L);
        verify(totpService).unbind(TENANT, USER, 102L);
        verify(webAuthnService).remove(TENANT, USER, 201L);
        verify(pushAuthService).removeDevice(TENANT, USER, 301L);
        verify(pushAuthService).removeDevice(TENANT, USER, 302L);
        verify(pushAuthService).removeDevice(TENANT, USER, 303L);
        verify(recoveryCodeService).revokeAll(TENANT, USER);
    }

    @Test
    @DisplayName("未验证的 TOTP 也要清掉：只清已验证的会留下一个下次登录就能激活的半成品因子")
    void unverifiedTotpIsAlsoCleared() {
        login(false);
        target(false);
        when(totpService.listActive(anyLong(), anyLong(), anyBoolean())).thenReturn(List.of());
        when(webAuthnService.listCredentials(anyLong(), anyLong())).thenReturn(List.of());
        when(pushAuthService.listDevices(anyLong(), anyLong())).thenReturn(List.of());

        service.reset(TENANT, USER, "认证器被误删");

        verify(totpService).listActive(TENANT, USER, false);
    }

    @Test
    @DisplayName("一个因子都没绑也照常成功：回执全零，审计仍然留痕")
    void noFactorsStillAudits() {
        login(false);
        target(false);
        when(totpService.listActive(anyLong(), anyLong(), anyBoolean())).thenReturn(List.of());
        when(webAuthnService.listCredentials(anyLong(), anyLong())).thenReturn(List.of());
        when(pushAuthService.listDevices(anyLong(), anyLong())).thenReturn(List.of());
        when(recoveryCodeService.remaining(TENANT, USER)).thenReturn(0);

        Map<String, Object> counts = service.reset(TENANT, USER, "用户要求重新绑定");

        assertEquals(0, counts.get("totp"));
        assertEquals(0, counts.get("recoveryCodes"));
        verify(auditService).record(any());
    }

    @Test
    @DisplayName("审计是 WARN 级、带各类条数与理由原文：这是事后唯一的依据")
    void auditCarriesSeverityCountsAndReason() {
        login(false);
        target(false);
        when(totpService.listActive(anyLong(), anyLong(), anyBoolean())).thenReturn(List.of(totp(101L)));
        when(webAuthnService.listCredentials(anyLong(), anyLong())).thenReturn(List.of());
        when(pushAuthService.listDevices(anyLong(), anyLong())).thenReturn(List.of());
        when(recoveryCodeService.remaining(TENANT, USER)).thenReturn(4);

        service.reset(TENANT, USER, "  手机丢失，已核验工牌  ");

        ArgumentCaptor<AuditEvent> captor = ArgumentCaptor.forClass(AuditEvent.class);
        verify(auditService).record(captor.capture());
        AuditEvent event = captor.getValue();
        assertEquals(AuditCategory.AUTHENTICATION, event.getCategory());
        assertEquals(AuditSeverity.WARN, event.getSeverity(), "降低认证强度的操作不能记成 INFO");
        assertEquals(AuditResult.SUCCESS, event.getResult());
        assertEquals("mfa.admin_reset", event.getEventType());
        assertEquals("USER", event.getTargetType());
        assertEquals(String.valueOf(USER), event.getTargetId());
        assertEquals("user:" + USER, event.getResource());
        assertEquals(Long.valueOf(TENANT), event.getTenantId());
        assertTrue(event.getDetail() instanceof Map, "明细必须是结构化 Map，便于审计检索");
        @SuppressWarnings("unchecked")
        Map<String, Object> detail = (Map<String, Object>) event.getDetail();
        assertEquals("手机丢失，已核验工牌", detail.get("reason"), "理由要 trim 后原样进审计，不做改写");
        assertEquals(1, detail.get("totp"));
        assertEquals(4, detail.get("recoveryCodes"));
    }

    @Test
    @DisplayName("理由留空直接拒绝，且一个因子都不动")
    void blankReasonIsRejectedBeforeAnyFactorIsTouched() {
        login(false);

        BizException error = assertThrows(BizException.class, () -> service.reset(TENANT, USER, "   "));

        assertEquals(ErrorCode.BAD_REQUEST, error.getErrorCode());
        verifyNoInteractions(totpService, webAuthnService, pushAuthService, recoveryCodeService, auditService);
    }

    @Test
    @DisplayName("理由为 null 同样拒绝")
    void nullReasonIsRejected() {
        login(false);

        assertEquals(ErrorCode.BAD_REQUEST,
                assertThrows(BizException.class, () -> service.reset(TENANT, USER, null)).getErrorCode());
        verifyNoInteractions(totpService, auditService);
    }

    @Test
    @DisplayName("拒绝理由超长：审计明细不得被无界文本占满")
    void overlongReasonIsRejected() {
        login(false);

        assertEquals(ErrorCode.BAD_REQUEST,
                assertThrows(BizException.class, () -> service.reset(TENANT, USER, "x".repeat(513))).getErrorCode());
        verifyNoInteractions(totpService, auditService);
    }

    @Test
    @DisplayName("用户不在本租户：回 USER_NOT_FOUND，不碰任何因子")
    void userOutsideTenantIsNotFound() {
        login(false);
        when(contactResolver.findUser(TENANT, USER)).thenReturn(Optional.empty());

        assertEquals(ErrorCode.USER_NOT_FOUND,
                assertThrows(BizException.class, () -> service.reset(TENANT, USER, "手机丢失")).getErrorCode());
        verifyNoInteractions(totpService, webAuthnService, pushAuthService, recoveryCodeService, auditService);
    }

    @Test
    @DisplayName("租户管理员不能拿掉平台管理员的第二因子：与口令重置同一条保护")
    void tenantAdminCannotResetPlatformAdminFactors() {
        login(false);
        target(true);

        assertEquals(ErrorCode.FORBIDDEN,
                assertThrows(BizException.class, () -> service.reset(TENANT, USER, "手机丢失")).getErrorCode());
        verifyNoInteractions(totpService, webAuthnService, pushAuthService, recoveryCodeService, auditService);
    }

    @Test
    @DisplayName("平台管理员可以重置平台管理员的因子")
    void platformAdminCanResetPlatformAdminFactors() {
        login(true);
        target(true);
        when(totpService.listActive(anyLong(), anyLong(), anyBoolean())).thenReturn(List.of());
        when(webAuthnService.listCredentials(anyLong(), anyLong())).thenReturn(List.of());
        when(pushAuthService.listDevices(anyLong(), anyLong())).thenReturn(List.of());

        service.reset(TENANT, USER, "平台运维本人换机");

        verify(recoveryCodeService).revokeAll(TENANT, USER);
        verify(auditService).record(any());
    }

    @Test
    @DisplayName("范围只到因子与恢复码：不碰口令、不踢会话、不改策略")
    void scopeStopsAtFactorsAndRecoveryCodes() {
        login(false);
        target(false);
        when(totpService.listActive(anyLong(), anyLong(), anyBoolean())).thenReturn(List.of(totp(101L)));
        when(webAuthnService.listCredentials(anyLong(), anyLong())).thenReturn(List.of());
        when(pushAuthService.listDevices(anyLong(), anyLong())).thenReturn(List.of());

        service.reset(TENANT, USER, "认证器丢失");

        // 终止会话属 session:revoke、修改策略属 mfa:write、重置口令属 user:reset-password，
        // 各有独立的权限点与审计。合并执行会使一次认证器更换变成范围不明确的多动作操作
        verify(recoveryCodeService).revokeAll(TENANT, USER);
        verify(recoveryCodeService, never()).regenerate(anyLong(), anyLong());
        verify(totpService, never()).rebind(anyLong(), anyLong(), any(), any(), any());
    }

    private MfaTotpEntity totp(long id) {
        MfaTotpEntity entity = new MfaTotpEntity();
        entity.setId(id);
        entity.setTenantId(TENANT);
        entity.setUserId(USER);
        return entity;
    }

    private MfaWebAuthnEntity webauthn(long id) {
        MfaWebAuthnEntity entity = new MfaWebAuthnEntity();
        entity.setId(id);
        entity.setTenantId(TENANT);
        entity.setUserId(USER);
        return entity;
    }

    private PushDeviceEntity push(long id) {
        PushDeviceEntity entity = new PushDeviceEntity();
        entity.setId(id);
        entity.setTenantId(TENANT);
        entity.setUserId(USER);
        return entity;
    }

    private void target(boolean platformAdmin) {
        when(contactResolver.findUser(TENANT, USER)).thenReturn(Optional.of(UserPrincipal.builder()
                .id(USER)
                .tenantId(TENANT)
                .tenantCode("default")
                .username("bob")
                .status("ACTIVE")
                .principalType(UserPrincipal.TYPE_USER)
                .platformAdmin(platformAdmin)
                .build()));
    }

    private void login(boolean platformAdmin) {
        UserPrincipal operator = UserPrincipal.builder()
                .id(1L)
                .tenantId(TENANT)
                .tenantCode("default")
                .username("helpdesk")
                .status("ACTIVE")
                .principalType(UserPrincipal.TYPE_USER)
                .platformAdmin(platformAdmin)
                .tenantAdmin(!platformAdmin)
                .permissionCodes(List.of("mfa:reset"))
                .build();
        SecurityContextHolder.getContext().setAuthentication(
                UsernamePasswordAuthenticationToken.authenticated(operator, null, operator.getAuthorities()));
    }
}