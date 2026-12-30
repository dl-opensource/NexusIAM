package com.nexusiam.mfa.impl;

import com.nexusiam.audit.AuditCategory;
import com.nexusiam.audit.AuditEvent;
import com.nexusiam.audit.AuditResult;
import com.nexusiam.audit.AuditSeverity;
import com.nexusiam.audit.AuditService;
import com.nexusiam.common.api.BizException;
import com.nexusiam.common.api.ErrorCode;
import com.nexusiam.common.security.SecurityUtils;
import com.nexusiam.identity.principal.UserPrincipal;
import com.nexusiam.mfa.impl.entity.MfaTotpEntity;
import com.nexusiam.mfa.impl.entity.MfaWebAuthnEntity;
import com.nexusiam.mfa.impl.entity.PushDeviceEntity;
import com.nexusiam.mfa.impl.factor.PushAuthService;
import com.nexusiam.mfa.impl.factor.RecoveryCodeService;
import com.nexusiam.mfa.impl.factor.TotpService;
import com.nexusiam.mfa.impl.factor.UserContactResolver;
import com.nexusiam.mfa.impl.factor.WebAuthnService;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.stereotype.Service;

import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/**
 * 管理员重置某个用户的全部 MFA 因子（服务台场景：手机遗失、认证器删除、恢复码耗尽）。
 *
 * <p>用户自助解绑因子需先通过 MFA，而认证器不可用正是需要解绑的原因。
 * 缺少管理员通道时，只能直接修改数据库或整体降级租户 MFA 策略，
 * 后者会同时关闭全租户的第二因子。{@code mfa:reset} 权限点已登记在目录中并绑定服务台角色，
 * 由本通道消费。</p>
 *
 * <p><b>重置的边界。</b>只作废因子与恢复码，<b>不</b>修改口令、<b>不</b>终止会话、<b>不</b>修改策略：
 * 终止会话属 {@code session:revoke}，修改策略属 {@code mfa:write}，各有独立的权限点与审计。
 * 合并执行会使一次认证器更换变成范围不明确的多动作操作。</p>
 *
 * <p><b>理由必填。</b>该操作降低账号认证强度，审计记录是事后回答
 * 「谁在何时依据什么移除了某用户的第二因子」的唯一来源。缺少理由的重置
 * 与一次社会工程攻击在日志中无法区分。</p>
 */
@Slf4j
@Service
@RequiredArgsConstructor
public class MfaAdminResetService {

    private static final int REASON_MAX = 512;

    private final TotpService totpService;
    private final WebAuthnService webAuthnService;
    private final PushAuthService pushAuthService;
    private final RecoveryCodeService recoveryCodeService;
    private final UserContactResolver contactResolver;
    private final AuditService auditService;

    /**
     * 作废该用户在 {@code tenantId} 下的全部 TOTP、WebAuthn / Passkey、推送设备与恢复码。
     *
     * @param reason 必填的操作理由，原样进审计明细
     * @return 各类因子实际作废的条数，供界面回执与调用方核对
     */
    public Map<String, Object> reset(long tenantId, long userId, String reason) {
        String trimmed = reason == null ? null : reason.trim();
        if (trimmed == null || trimmed.isEmpty()) {
            throw new BizException(ErrorCode.BAD_REQUEST, "重置 MFA 必须填写理由：这是一次降低认证强度的操作，理由是唯一的事后依据");
        }
        if (trimmed.length() > REASON_MAX) {
            throw new BizException(ErrorCode.BAD_REQUEST, "重置理由不能超过 " + REASON_MAX + " 字");
        }
        UserPrincipal user = contactResolver.findUser(tenantId, userId)
                .orElseThrow(() -> new BizException(ErrorCode.USER_NOT_FOUND, "用户不存在或不属于当前租户"));
        // 与口令重置同一条保护：租户管理员不得移除平台管理员的第二因子
        SecurityUtils.requireCanOperatePlatformAdmin(Boolean.TRUE.equals(user.getPlatformAdmin()) ? 1 : 0);

        List<MfaTotpEntity> totps = totpService.listActive(tenantId, userId, false);
        for (MfaTotpEntity totp : totps) {
            totpService.unbind(tenantId, userId, totp.getId());
        }
        List<MfaWebAuthnEntity> credentials = webAuthnService.listCredentials(tenantId, userId);
        for (MfaWebAuthnEntity credential : credentials) {
            webAuthnService.remove(tenantId, userId, credential.getId());
        }
        List<PushDeviceEntity> devices = pushAuthService.listDevices(tenantId, userId);
        for (PushDeviceEntity device : devices) {
            pushAuthService.removeDevice(tenantId, userId, device.getId());
        }
        int recoveryCodes = recoveryCodeService.remaining(tenantId, userId);
        recoveryCodeService.revokeAll(tenantId, userId);

        Map<String, Object> counts = new LinkedHashMap<>();
        counts.put("totp", totps.size());
        counts.put("webauthn", credentials.size());
        counts.put("pushDevices", devices.size());
        counts.put("recoveryCodes", recoveryCodes);

        Map<String, Object> detail = new LinkedHashMap<>(counts);
        detail.put("reason", trimmed);
        auditService.record(AuditEvent.builder()
                .tenantId(tenantId)
                .category(AuditCategory.AUTHENTICATION)
                .eventType("mfa.admin_reset")
                .action("mfa.admin_reset")
                .result(AuditResult.SUCCESS)
                .severity(AuditSeverity.WARN)
                .targetType("USER")
                .targetId(String.valueOf(userId))
                .targetName(user.getUsername())
                .resource("user:" + userId)
                .detail(detail)
                .build());
        log.warn("管理员重置用户 MFA: tenantId={}, userId={}, operator={}, counts={}",
                tenantId, userId, SecurityUtils.currentUsername(), counts);
        return counts;
    }
}