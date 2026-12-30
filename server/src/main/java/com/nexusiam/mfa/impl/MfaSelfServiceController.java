package com.nexusiam.mfa.impl;

import com.nexusiam.common.api.BizException;
import com.nexusiam.common.api.ErrorCode;
import com.nexusiam.common.api.R;
import com.nexusiam.common.security.SecurityUtils;
import com.nexusiam.mfa.impl.entity.MfaPolicyEntity;
import com.nexusiam.mfa.impl.entity.MfaTotpEntity;
import com.nexusiam.mfa.impl.entity.MfaWebAuthnEntity;
import com.nexusiam.mfa.impl.entity.PushChallengeEntity;
import com.nexusiam.mfa.impl.entity.PushDeviceEntity;
import com.nexusiam.mfa.impl.factor.ImPushSenders;
import com.nexusiam.mfa.impl.factor.MagicLinkService;
import com.nexusiam.mfa.impl.factor.PushAuthService;
import com.nexusiam.mfa.impl.factor.RecoveryCodeService;
import com.nexusiam.mfa.impl.factor.TotpService;
import com.nexusiam.mfa.impl.factor.UserContactResolver;
import com.nexusiam.mfa.impl.factor.WebAuthnService;
import com.nexusiam.mfa.spi.MfaPort;
import io.swagger.v3.oas.annotations.Operation;
import io.swagger.v3.oas.annotations.tags.Tag;
import jakarta.servlet.http.HttpServletRequest;
import lombok.Data;
import lombok.RequiredArgsConstructor;
import org.springframework.web.bind.annotation.DeleteMapping;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PatchMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;

import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/**
 * MFA 自助管理接口。全部需要登录态，只操作当前用户自己的因子。
 */
@Tag(name = "MFA 自助管理", description = "TOTP / Passkey / 推送设备 / 恢复码 / 魔法链接")
@RestController
@RequestMapping("/api/v1/mfa")
@RequiredArgsConstructor
public class MfaSelfServiceController {

    private final MfaEnrollmentService enrollmentService;
    private final MfaPolicyService mfaPolicyService;
    private final TotpService totpService;
    private final WebAuthnService webAuthnService;
    private final PushAuthService pushAuthService;
    private final RecoveryCodeService recoveryCodeService;
    private final MagicLinkService magicLinkService;
    private final UserContactResolver contactResolver;
    private final MfaPort mfaPort;

    @Data
    public static class TotpSetupRequest {
        private String deviceName;
        /** 重新绑定时作废的旧记录 ID */
        private Long replaceTotpId;
    }

    @Data
    public static class TotpVerifyRequest {
        private Long totpId;
        private String code;
    }

    @Data
    public static class WebAuthnRegistrationRequest {
        private String deviceName;
        /**
         * 认证器名称。浏览器的 navigator.credentials.create() 对话框不含本平台的输入框，
         * 名称只能在唤起仪式之前采集，留空则由后端按 AAGUID 派生。
         */
        private String authenticatorName;
        /** true 表示注册为 Passkey（可发现凭据，支持无用户名登录） */
        private boolean residentKey;
    }

    @Data
    public static class WebAuthnVerifyRequest {
        private String challengeId;
        /** navigator.credentials.create()/get() 返回值的 JSON */
        private String responseJson;
        private String deviceName;
        /** 用户在浏览器选出认证器后可能改名，此处的值优先于 options 阶段存下的值 */
        private String authenticatorName;
    }

    @Data
    public static class WebAuthnRenameRequest {
        private String authenticatorName;
    }

    @Data
    public static class PushApproveRequest {
        private Integer numberMatching;
    }

    /**
     * 本控制器全部操作当前用户自己的因子，租户必须取<b>主体自身的</b>租户。
     *
     * <p>用 {@code currentTenantId()} 会在平台管理员切换租户时取到目标租户，而下面的
     * {@link #userId()} 仍是管理员本人的 id，两个键组合在目标租户中并不存在：
     * 读取恒为空（「我的因子」列表为空），写入则在目标租户中留下一行归属其他租户用户的孤儿数据。
     * 「重新生成恢复码」尤其危险：界面返回一组新码，而本人实际可用的恢复码未发生变化。</p>
     */
    private long tenantId() {
        return SecurityUtils.homeTenantId();
    }

    private long userId() {
        Long userId = SecurityUtils.currentUserId();
        if (userId == null) {
            throw new BizException(ErrorCode.UNAUTHENTICATED);
        }
        return userId;
    }

    // ==================== 概览 ====================

    @Operation(summary = "我的因子注册状态")
    @GetMapping("/enrollments")
    public R<List<MfaEnrollmentService.EnrollmentStatus>> enrollments() {
        return R.ok(enrollmentService.describe(tenantId(), userId()));
    }

    @Operation(summary = "我已注册且当前策略允许的因子")
    @GetMapping("/factors")
    public R<List<String>> factors(@RequestParam(required = false) Long appId) {
        MfaPolicyEntity policy = mfaPolicyService.resolveEffective(tenantId(), appId, null);
        return R.ok(enrollmentService.enrolledFactors(tenantId(), userId(),
                MfaPolicyService.factorList(policy == null ? null : policy.getEnabledFactors())));
    }

    // ==================== TOTP ====================

    @Operation(summary = "生成 TOTP 绑定信息（密钥 + otpauth URI + 二维码）")
    @PostMapping("/totp/setup")
    public R<TotpService.SetupResult> totpSetup(@RequestBody(required = false) TotpSetupRequest request) {
        long tenantId = tenantId();
        long userId = userId();
        TotpSetupRequest body = request == null ? new TotpSetupRequest() : request;
        String accountName = contactResolver.resolveEmail(tenantId, userId,
                contactResolver.username(tenantId, userId, String.valueOf(userId)));
        TotpService.SetupResult result = body.getReplaceTotpId() != null
                ? totpService.rebind(tenantId, userId, accountName, body.getDeviceName(), body.getReplaceTotpId())
                : totpService.setup(tenantId, userId, accountName, body.getDeviceName());
        return R.ok(result);
    }

    @Operation(summary = "输入验证码完成 TOTP 绑定")
    @PostMapping("/totp/verify")
    public R<Map<String, Object>> totpVerify(@RequestBody TotpVerifyRequest request) {
        MfaTotpEntity entity = totpService.confirm(tenantId(), userId(), request.getTotpId(), request.getCode());
        Map<String, Object> result = new LinkedHashMap<>();
        result.put("totpId", entity.getId());
        result.put("verified", entity.getVerified());
        result.put("algorithm", entity.getAlgorithm());
        result.put("digits", entity.getDigits());
        result.put("period", entity.getPeriod());
        result.put("deviceName", entity.getDeviceName());
        return R.ok(result);
    }

    @Operation(summary = "我已绑定的 TOTP 认证器")
    @GetMapping("/totp")
    public R<List<MfaTotpEntity>> totpList() {
        List<MfaTotpEntity> list = totpService.listActive(tenantId(), userId(), false);
        list.forEach(entity -> entity.setSecretCipher(null));
        return R.ok(list);
    }

    @Operation(summary = "解绑 TOTP 认证器")
    @DeleteMapping("/totp/{id}")
    public R<Void> totpDelete(@PathVariable Long id) {
        totpService.unbind(tenantId(), userId(), id);
        return R.ok();
    }

    // ==================== WebAuthn / Passkey ====================

    @Operation(summary = "发起 WebAuthn 注册，返回 publicKey 选项")
    @PostMapping("/webauthn/registration/options")
    public R<WebAuthnService.WebAuthnOptions> webAuthnRegistrationOptions(
            @RequestBody(required = false) WebAuthnRegistrationRequest request) {
        long tenantId = tenantId();
        long userId = userId();
        WebAuthnRegistrationRequest body = request == null ? new WebAuthnRegistrationRequest() : request;
        String username = contactResolver.username(tenantId, userId, String.valueOf(userId));
        String displayName = contactResolver.displayName(tenantId, userId, username);
        return R.ok(webAuthnService.beginRegistration(tenantId, userId, username, displayName,
                body.isResidentKey(), body.getDeviceName(), body.getAuthenticatorName()));
    }

    @Operation(summary = "提交 WebAuthn 注册响应完成绑定")
    @PostMapping("/webauthn/registration/verify")
    public R<WebAuthnService.RegisteredCredential> webAuthnRegistrationVerify(
            @RequestBody WebAuthnVerifyRequest request, HttpServletRequest http) {
        long tenantId = tenantId();
        long userId = userId();
        String username = contactResolver.username(tenantId, userId, String.valueOf(userId));
        return R.ok(webAuthnService.finishRegistration(tenantId, userId, username,
                request.getChallengeId(), request.getResponseJson(), request.getDeviceName(),
                request.getAuthenticatorName(), http.getHeader("User-Agent")));
    }

    @Operation(summary = "我的 WebAuthn / Passkey 凭证")
    @GetMapping("/webauthn/credentials")
    public R<List<MfaWebAuthnEntity>> webAuthnCredentials() {
        List<MfaWebAuthnEntity> credentials = webAuthnService.listCredentials(tenantId(), userId());
        credentials.forEach(credential -> credential.setPublicKey(null));
        return R.ok(credentials);
    }

    @Operation(summary = "重命名 WebAuthn / Passkey 凭证")
    @PatchMapping("/webauthn/credentials/{id}/name")
    public R<MfaWebAuthnEntity> webAuthnRename(@PathVariable Long id,
                                               @RequestBody WebAuthnRenameRequest request) {
        MfaWebAuthnEntity credential = webAuthnService.rename(tenantId(), userId(), id,
                request == null ? null : request.getAuthenticatorName());
        credential.setPublicKey(null);
        return R.ok(credential);
    }

    @Operation(summary = "删除 WebAuthn / Passkey 凭证")
    @DeleteMapping("/webauthn/credentials/{id}")
    public R<Void> webAuthnDelete(@PathVariable Long id) {
        webAuthnService.remove(tenantId(), userId(), id);
        return R.ok();
    }

    // ==================== 推送认证 ====================

    @Operation(summary = "可选的推送下发通道",
            description = "控制台下拉的唯一取值来源。FCM/APNS 已摘除，理由见 MfaPolicyService.supportedPushProviders()")
    @GetMapping("/push/providers")
    public R<List<String>> pushProviders() {
        return R.ok(MfaPolicyService.supportedPushProviders());
    }

    @Operation(summary = "注册推送认证设备",
            description = "企业 IM 通道的 pushToken 填收件人在该厂商里的 userid，channelConfig 填应用凭据与 agentId")
    @PostMapping("/push/devices")
    public R<PushDeviceEntity> pushDeviceRegister(@RequestBody PushAuthService.PushDeviceForm form) {
        PushDeviceEntity entity = pushAuthService.registerDevice(tenantId(), userId(), form);
        redact(entity);
        return R.ok(entity);
    }

    @Operation(summary = "我的推送认证设备")
    @GetMapping("/push/devices")
    public R<List<PushDeviceEntity>> pushDevices() {
        List<PushDeviceEntity> devices = pushAuthService.listDevices(tenantId(), userId());
        devices.forEach(MfaSelfServiceController::redact);
        return R.ok(devices);
    }

    /**
     * 回显前的脱敏。{@code channel_config} 中含企业应用的 appSecret / corpSecret，
     * 原样返回浏览器等于把明文密钥交给每一个能打开个人安全页的用户，
     * 包括只应看到自己设备名的普通用户。路由参数（agentId、receiveIdType）不脱敏，供排障使用。
     */
    private static void redact(PushDeviceEntity device) {
        device.setPushTokenCipher(null);
        device.setChannelConfig(ImPushSenders.redactedChannelConfig(device.getChannelConfig()));
    }

    @Operation(summary = "删除推送认证设备")
    @DeleteMapping("/push/devices/{id}")
    public R<Void> pushDeviceDelete(@PathVariable Long id) {
        pushAuthService.removeDevice(tenantId(), userId(), id);
        return R.ok();
    }

    @Operation(summary = "待我处理的推送认证请求")
    @GetMapping("/push/challenges")
    public R<List<PushChallengeEntity>> pushChallenges() {
        List<PushChallengeEntity> challenges = pushAuthService.listPending(tenantId(), userId());
        // 数字匹配码只应出现在发起登录的一侧；返回浏览器即泄露匹配答案，数字匹配防护失效
        challenges.forEach(challenge -> challenge.setNumberMatching(null));
        return R.ok(challenges);
    }

    @Operation(summary = "批准推送认证请求（数字匹配码必须一致）")
    @PostMapping("/push/challenges/{challengeId}/approve")
    public R<PushChallengeEntity> pushApprove(@PathVariable String challengeId,
                                              @RequestBody(required = false) PushApproveRequest request) {
        Integer numberMatching = request == null ? null : request.getNumberMatching();
        return R.ok(pushAuthService.approve(tenantId(), userId(), challengeId, numberMatching));
    }

    @Operation(summary = "拒绝推送认证请求")
    @PostMapping("/push/challenges/{challengeId}/deny")
    public R<PushChallengeEntity> pushDeny(@PathVariable String challengeId) {
        return R.ok(pushAuthService.deny(tenantId(), userId(), challengeId));
    }

    // ==================== 恢复码 ====================

    @Operation(summary = "重新生成恢复码（明文仅本次可见）")
    @PostMapping("/recovery-codes/regenerate")
    public R<Map<String, Object>> recoveryCodesRegenerate() {
        List<String> codes = recoveryCodeService.regenerate(tenantId(), userId());
        Map<String, Object> result = new LinkedHashMap<>();
        result.put("codes", codes);
        result.put("count", codes.size());
        result.put("warning", "恢复码明文只展示这一次，请立即离线保存");
        return R.ok(result);
    }

    @Operation(summary = "恢复码剩余数量")
    @GetMapping("/recovery-codes/status")
    public R<Map<String, Object>> recoveryCodesStatus() {
        int remaining = recoveryCodeService.remaining(tenantId(), userId());
        Map<String, Object> result = new LinkedHashMap<>();
        result.put("remaining", remaining);
        result.put("enrolled", remaining > 0);
        return R.ok(result);
    }

    // ==================== 魔法链接 ====================

    @Operation(summary = "给自己发送一封魔法链接邮件")
    @PostMapping("/magic-link")
    public R<MfaPort.MfaChallenge> magicLink(@RequestParam(required = false) Long appId,
                                             HttpServletRequest request) {
        long tenantId = tenantId();
        long userId = userId();
        return R.ok(magicLinkService.issue(tenantId, userId, null, null, null, appId, null,
                com.nexusiam.common.util.IpUtils.clientIp(request), null, null));
    }

    @Operation(summary = "我已注册的因子编码（供其他模块调用）")
    @GetMapping("/enrolled-factors")
    public R<List<String>> enrolledFactors() {
        return R.ok(mfaPort.enrolledFactors(tenantId(), userId()));
    }
}
