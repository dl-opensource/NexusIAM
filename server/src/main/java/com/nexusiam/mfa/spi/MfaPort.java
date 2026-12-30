package com.nexusiam.mfa.spi;

import lombok.Builder;
import lombok.Data;

import java.util.List;
import java.util.Map;

/**
 * 多因素认证端口。登录流程只依赖此接口，不感知具体因子实现。
 */
public interface MfaPort {

    /** 判断本次登录是否需要 MFA，并给出可用因子列表。 */
    MfaRequirement evaluate(MfaEvaluationContext context);

    /** 校验用户提交的因子凭证。 */
    MfaVerifyResult verify(MfaVerifyRequest request);

    /** 下发验证码类因子（EMAIL_OTP / SMS_OTP / PUSH / MAGIC_LINK）。 */
    MfaChallenge issueChallenge(MfaChallengeRequest request);

    /**
     * 查询挑战当前状态，供推送类因子轮询：PENDING / APPROVED / DENIED / EXPIRED / NOT_FOUND。
     *
     * <p>缺少该接口时，客户端只能反复调用 {@link #verify} 试探结果，而每次未通过的校验都会消耗一次
     * 重试额度，用户在移动端批准之前即可能已被锁定。</p>
     *
     * <p>不支持状态查询的因子返回 {@code UNSUPPORTED}。</p>
     */
    String challengeStatus(String challengeId);

    /** 用户已注册的因子类型。 */
    List<String> enrolledFactors(Long tenantId, Long userId);

    @Data
    @Builder
    class MfaEvaluationContext {
        private Long tenantId;
        private Long userId;
        private String username;
        private Long appId;
        private String ip;
        private String userAgent;
        private String deviceFingerprint;
        private int riskScore;
        private boolean trustedDevice;
        private boolean firstFactorPasswordless;
        /** 应用级 MFA 策略覆盖租户默认策略 */
        private Long mfaPolicyId;
    }

    @Data
    @Builder
    class MfaRequirement {
        private boolean required;
        private List<String> availableFactors;
        private String preferredFactor;
        private String reason;
        private boolean enforceEnrollment;
        private Long policyId;
    }

    @Data
    @Builder
    class MfaVerifyRequest {
        private Long tenantId;
        private Long userId;
        private String factor;
        private String code;
        private String credentialId;
        private String authenticatorResponseJson;
        private String challengeId;
        private String sessionId;
        private String ip;
        private String userAgent;
        private String deviceFingerprint;
    }

    @Data
    @Builder
    class MfaVerifyResult {
        private boolean success;
        private String factor;
        private String failureReason;
        private int remainingAttempts;
        /**
         * 校验通过后确认的主体。二段认证时即调用方传入的 userId；
         * Passkey 无用户名登录与 Magic Link 场景下由凭证反查得到，调用方需要它才能建立会话。
         */
        private Long userId;
        private Long tenantId;
        /** 通过的凭证是否为平台级 Passkey（可发现凭证） */
        private boolean passkey;
    }

    @Data
    @Builder
    class MfaChallengeRequest {
        private Long tenantId;
        private Long userId;
        private String username;
        private String factor;
        /** 收件地址；为空时由实现方按用户资料推导 */
        private String target;
        private String locale;
        private Long appId;
        private String appName;
        private String sessionId;
        private boolean forceResend;
        /**
         * 无用户名挑战：不预置 allowCredentials，由认证器自行挑选可发现凭证。
         * 这是 Passkey 一段登录的入口，此时 userId 尚未知。
         */
        private boolean usernameless;
        /** 推送/验证码类因子展示给用户的上下文，用于防钓鱼 */
        private String ip;
        private String geoLocation;
        private String deviceName;
        private String browser;
        private String relatedEventId;
    }

    @Data
    @Builder
    class MfaChallenge {
        private String challengeId;
        private String factor;
        private String channel;
        /** 脱敏后的目标，如 a***@corp.com / 138****8000 */
        private String maskedTarget;
        private int expiresInSeconds;
        private int resendAfterSeconds;
        private String message;
        /** 推送类因子的数字匹配码 */
        private Integer numberMatching;
        private String qrCodeDataUrl;
        /**
         * WebAuthn / Passkey 因子的断言选项，即 navigator.credentials.get 需要的 publicKey 对象。
         * 不下发该对象，浏览器无法生成断言，Passkey 二段认证将停在等待确认状态。
         */
        private Map<String, Object> publicKeyOptions;
    }
}
