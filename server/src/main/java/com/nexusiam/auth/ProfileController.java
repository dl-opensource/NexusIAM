package com.nexusiam.auth;

import com.nexusiam.asset.AssetService;
import com.nexusiam.asset.vo.AssetVO;
import com.nexusiam.common.api.BizException;
import com.nexusiam.common.api.ErrorCode;
import com.nexusiam.common.api.R;
import com.nexusiam.common.security.SecurityUtils;
import com.nexusiam.common.util.IpUtils;
import com.nexusiam.identity.principal.UserPrincipal;
import com.nexusiam.identity.service.UserService;
import com.nexusiam.mfa.impl.MfaFactors;
import com.nexusiam.mfa.impl.factor.OtpService;
import com.nexusiam.mfa.spi.MfaPort;
import io.swagger.v3.oas.annotations.Operation;
import io.swagger.v3.oas.annotations.tags.Tag;
import jakarta.servlet.http.HttpServletRequest;
import lombok.Data;
import lombok.RequiredArgsConstructor;
import org.springframework.web.bind.annotation.DeleteMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;
import org.springframework.web.multipart.MultipartFile;

import java.util.LinkedHashMap;
import java.util.Map;

/**
 * 本人自助维护头像与联系方式。
 *
 * <p>挂在 {@code /api/v1/auth/**} 下面是刻意的：{@code ApiAccessRules} 对这一整段是
 * {@code any(...)}（登录即可、不需要权限码），而 {@code SecurityConfig.PUBLIC_PATHS} 是逐条枚举、
 * 不含这个通配，因此本控制器落在「需要会话、不需要权限码、仍受 CSRF 保护」这一档，
 * 两处安全配置都无需修改。这也是普通用户唯一可用的路径：{@code asset} 模块只授予
 * {@code BRANDING_OPERATOR} 与超管，普通用户没有 {@code asset:write}，
 * 直接复用 {@code POST /api/v1/assets/upload} 会被 403 拒绝。</p>
 *
 * <p>所有写操作的 tenantId / userId 一律取自安全上下文，不接受请求体里传来的值，
 * 否则可修改其他主体的头像或把其他主体的邮箱绑定到自己账号。</p>
 */
@Tag(name = "个人资料自助维护", description = "本人维护头像、绑定/解绑邮箱与手机号，登录即可访问")
@RestController
@RequestMapping("/api/v1/auth/profile")
@RequiredArgsConstructor
public class ProfileController {

    /**
     * 对外的渠道词表。这里用 {@code MOBILE} 而不是 {@code OtpService.CHANNEL_SMS}：
     * 用户绑定的是「手机号」这个身份属性，短信只是这一次用来证明它的通道。
     */
    public static final String CHANNEL_EMAIL = "EMAIL";
    public static final String CHANNEL_MOBILE = "MOBILE";

    private final AssetService assetService;
    private final UserService userService;
    private final OtpService otpService;

    @Data
    public static class ContactCodeRequest {
        /** 要绑定的<b>新</b>地址。此刻它还没落库，由 UserContactResolver 原样采用。 */
        private String target;
        /** 仅 MOBILE 用。留空则沿用账号上已有的区号，再留空回落 {@code +86}。 */
        private String countryCode;
    }

    @Data
    public static class ContactBindRequest {
        private String challengeId;
        private String code;
        /**
         * 仅 MOBILE 用，且它<b>不是</b>被验证的对象 —— 被验证的是手机号本身。
         * 平台其它地方也一样把区号当成独立的展示/路由元数据（{@code nxi_user.mobile_country_code}），
         * 短信下发从来不做拼接。
         */
        private String countryCode;
    }

    // ============================== 头像 ==============================

    @Operation(summary = "上传并设置本人头像",
            description = "落库的是永久代理路径 /api/v1/assets/raw/{objectKey}，不是对象存储的预签名地址，"
                    + "因此切换存储实现或超过 7 天后头像依然可达")
    @PostMapping("/avatar")
    public R<Map<String, Object>> uploadAvatar(@RequestParam("file") MultipartFile file) {
        Long tenantId = SecurityUtils.currentTenantId();
        Long userId = SecurityUtils.currentUserId();
        AssetVO asset = assetService.upload(tenantId, file, AssetService.PURPOSE_AVATAR, null);
        // 用主对象的 rawUrl：它有 nxi_file_asset 行，AssetService.raw 能按它自己的 storageType 选实现。
        // 变体没有行，该路径在对象存储下必然 404，因此 buildVariants 对 avatar 不生成变体。
        String avatar = asset.getRawUrl();
        userService.updateAvatar(tenantId, userId, avatar);

        Map<String, Object> body = new LinkedHashMap<>();
        body.put("avatar", avatar);
        body.put("assetId", asset.getId());
        return R.ok(body);
    }

    @Operation(summary = "移除本人头像", description = "移除后顶栏与用户列表回落到首字母占位；已上传的文件仍留在「文件资产」里，可由管理员清理")
    @DeleteMapping("/avatar")
    public R<Void> clearAvatar() {
        userService.clearAvatar(SecurityUtils.currentTenantId(), SecurityUtils.currentUserId());
        return R.ok();
    }

    // ============================== 联系方式 ==============================

    @Operation(summary = "发送绑定验证码",
            description = "验证码按「多因素认证验证码」（MFA_CODE）内置模板发送，因此邮件标题是「您的登录验证码」；"
                    + "60 秒内不可重发，另有每分钟/每小时/每天三档上限")
    @PostMapping("/contacts/{channel}/code")
    public R<Map<String, Object>> sendContactCode(@PathVariable String channel,
                                                  @RequestBody ContactCodeRequest request,
                                                  HttpServletRequest http) {
        Long tenantId = SecurityUtils.currentTenantId();
        Long userId = SecurityUtils.currentUserId();
        String target = requireTarget(channel, request);

        MfaPortChallenge challenge = issue(channel, tenantId, userId, target, http);
        Map<String, Object> body = new LinkedHashMap<>();
        body.put("challengeId", challenge.challengeId());
                // 只回脱敏地址：完整地址由用户本次提交，后端无需再回显
        body.put("maskedTarget", challenge.maskedTarget());
        body.put("expiresInSeconds", challenge.expiresInSeconds());
        body.put("resendAfterSeconds", challenge.resendAfterSeconds());
        return R.ok(body);
    }

    @Operation(summary = "校验验证码并完成绑定",
            description = "绑定成功后 email_verified / mobile_verified 落 1；不会终止其它设备上的会话")
    @PostMapping("/contacts/{channel}/bind")
    public R<Map<String, Object>> bindContact(@PathVariable String channel,
                                              @RequestBody ContactBindRequest request) {
        Long tenantId = SecurityUtils.currentTenantId();
        Long userId = SecurityUtils.currentUserId();
        String wanted = normalizeChannel(channel);

        OtpService.VerifyOutcome outcome = otpService.verify(
                request == null ? null : request.getChallengeId(),
                request == null ? null : request.getCode(),
                tenantId, userId);

        Map<String, Object> body = new LinkedHashMap<>();
        if (!outcome.isSuccess()) {
            // 与二段认证的 MfaVerifyResult 同一套语义：校验失败不是异常，剩余次数要如实回传，
            // 前端才能显示剩余次数，而不是统一提示「验证码错误」
            body.put("success", false);
            body.put("message", outcome.getMessage());
            body.put("remainingAttempts", outcome.getRemainingAttempts());
            return R.ok(body);
        }

        Map<String, String> payload = outcome.getPayload();
        // target 只认校验通过的那份载荷，绝不接受客户端再传一次：
        // 否则「把验证码发到 A、却拿它去绑 B」就成立了。
        String target = payload.get("target");
        if (target == null || target.isBlank()) {
            throw new BizException(ErrorCode.OTP_INVALID, "验证码载荷缺少目标地址，请重新获取");
        }
        if (!otpChannelOf(wanted).equals(payload.get("channel"))) {
                        // 用邮箱验证码绑定手机号（或反向）：写入的将是一个从未证明可接收的地址
            throw new BizException(ErrorCode.BAD_REQUEST, "验证码与要绑定的联系方式类型不一致，请重新获取");
        }

        if (CHANNEL_EMAIL.equals(wanted)) {
            userService.bindEmail(tenantId, userId, target);
        } else {
            userService.bindMobile(tenantId, userId, request.getCountryCode(), target);
        }
        body.put("success", true);
        body.put("message", "绑定成功");
        body.put("remainingAttempts", 0);
        return R.ok(body);
    }

    @Operation(summary = "解绑联系方式",
            description = "解绑后无法再用该邮箱/手机号找回密码或接收验证码；不会终止其它设备上的会话")
    @DeleteMapping("/contacts/{channel}")
    public R<Void> unbindContact(@PathVariable String channel) {
        Long tenantId = SecurityUtils.currentTenantId();
        Long userId = SecurityUtils.currentUserId();
        if (CHANNEL_EMAIL.equals(normalizeChannel(channel))) {
            userService.unbindEmail(tenantId, userId);
        } else {
            userService.unbindMobile(tenantId, userId);
        }
        return R.ok();
    }

    // ============================== 内部 ==============================

    /** {@link MfaPort.MfaChallenge} 里本控制器真正用到的四个字段，避免把 SPI 类型透进出参。 */
    private record MfaPortChallenge(String challengeId, String maskedTarget,
                                    int expiresInSeconds, int resendAfterSeconds) {
    }

    private MfaPortChallenge issue(String channel, Long tenantId, Long userId, String target,
                                   HttpServletRequest http) {
        String normalized = normalizeChannel(channel);
        String userAgent = http.getHeader("User-Agent");
        UserPrincipal principal = SecurityUtils.currentPrincipal().orElse(null);
        // sessionId 传进载荷是为了让验证码与会话绑定；appName 传 null，
        // OtpService 会回落成平台名 —— 自助绑定本来就不属于任何接入应用。
        MfaPort.MfaChallenge challenge = otpService.issue(
                tenantId, userId, factorOf(normalized), target,
                principal == null ? null : principal.getLocale(),
                principal == null ? null : principal.getSessionId(),
                null,
                IpUtils.clientIp(http), null,
                userAgent == null ? null : IpUtils.userAgentBrowser(userAgent),
                userAgent == null ? null : IpUtils.userAgentBrowser(userAgent),
                null, false);
        if (challenge == null) {
            throw new BizException(ErrorCode.OTP_SEND_FAILED, "验证码下发失败，请稍后重试");
        }
        return new MfaPortChallenge(challenge.getChallengeId(), challenge.getMaskedTarget(),
                challenge.getExpiresInSeconds(), challenge.getResendAfterSeconds());
    }

    private String requireTarget(String channel, ContactCodeRequest request) {
        String normalized = normalizeChannel(channel);
        String target = request == null || request.getTarget() == null ? null : request.getTarget().trim();
        if (target == null || target.isEmpty()) {
            throw new BizException(ErrorCode.BAD_REQUEST,
                    CHANNEL_EMAIL.equals(normalized) ? "请填写要绑定的邮箱" : "请填写要绑定的手机号");
        }
        // 发码之前先做一次占用校验：地址已被其他主体占用时无需发送验证码，
        // 也避免用户填写验证码后才收到「已被占用」
        if (CHANNEL_EMAIL.equals(normalized)) {
            userService.requireEmailAvailable(SecurityUtils.currentTenantId(), SecurityUtils.currentUserId(), target);
        } else {
            userService.requireMobileAvailable(SecurityUtils.currentTenantId(), SecurityUtils.currentUserId(), target);
        }
        return target;
    }

    /** {@code EMAIL} → {@code OtpService.CHANNEL_EMAIL}，{@code MOBILE} → {@code OtpService.CHANNEL_SMS}。 */
    private static String otpChannelOf(String channel) {
        return CHANNEL_EMAIL.equals(channel) ? OtpService.CHANNEL_EMAIL : OtpService.CHANNEL_SMS;
    }

    private static String factorOf(String channel) {
        return CHANNEL_EMAIL.equals(channel) ? MfaFactors.EMAIL_OTP : MfaFactors.SMS_OTP;
    }

    private static String normalizeChannel(String channel) {
        String value = channel == null ? "" : channel.trim().toUpperCase();
        if (!CHANNEL_EMAIL.equals(value) && !CHANNEL_MOBILE.equals(value)) {
                        // 静默回落到某个渠道会导致「请求绑定邮箱、实际绑定手机号」，必须显式拒绝
            throw new BizException(ErrorCode.BAD_REQUEST, "不支持的联系方式渠道: " + channel);
        }
        return value;
    }
}
