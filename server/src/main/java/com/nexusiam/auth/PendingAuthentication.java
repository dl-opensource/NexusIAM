package com.nexusiam.auth;

import lombok.AllArgsConstructor;
import lombok.Builder;
import lombok.Data;
import lombok.NoArgsConstructor;

import java.io.Serializable;
import java.time.LocalDateTime;
import java.util.List;

/**
 * 一段认证通过后、二段 MFA 完成前的中间态。
 * 存于 Redis，短 TTL，不构成有效会话，只允许用于完成 MFA 或改密。
 */
@Data
@Builder
@NoArgsConstructor
@AllArgsConstructor
public class PendingAuthentication implements Serializable {

    public static final String STAGE_MFA = "MFA";
    public static final String STAGE_PASSWORD_CHANGE = "PASSWORD_CHANGE";

    private String token;
    private Long tenantId;
    private Long userId;
    private String username;
    private String stage;

    /** 一段认证方式：PASSWORD / MAGIC_LINK / PASSKEY / UPSTREAM_IDP */
    private String firstFactor;

    private String ip;
    private String userAgent;
    private String deviceFingerprint;
    private boolean trustedDevice;
    private boolean rememberMe;
    private Long appId;
    private String locale;
    private String redirectUri;

    private int riskScore;
    private String riskLevel;
    private List<String> availableFactors;
    private String preferredFactor;
    /**
     * 策略引擎要求本次二段必须补齐的因子。
     *
     * <p>为空表示这次二段只受 MFA 策略约束，不做因子白名单复核。取值是一段认证那一刻算出来的，
     * 必须在 {@code verifyMfa} 里按原样复核：{@code MfaPortImpl} 只是把客户端报上来的因子回显一遍，
     * 不复核就等于让调用方自己声明「我用的是 PASSKEY」。</p>
     */
    private List<String> stepUpFactors;

    private int mfaAttempts;
    private LocalDateTime createdAt;
    private LocalDateTime expiresAt;
}
