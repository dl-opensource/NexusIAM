package com.nexusiam.mfa.impl;

/**
 * 本模块所有 Redis key 的统一定义，全部带 nexusiam: 前缀。
 */
public final class RedisKeys {

    private RedisKeys() {
    }

    // ===== OTP / 验证码 =====
    public static String otpChallenge(String challengeId) {
        return "nexusiam:otp:challenge:" + challengeId;
    }

    public static String otpResendGuard(long tenantId, long userId, String channel) {
        return "nexusiam:otp:resend:" + tenantId + ":" + userId + ":" + channel;
    }

    public static String otpLimit(long tenantId, long userId, String channel, String window) {
        return "nexusiam:otp:limit:" + tenantId + ":" + userId + ":" + channel + ":" + window;
    }

    // ===== 通用挑战（WebAuthn / Magic Link / Push） =====
    public static String webAuthnChallenge(String challengeId) {
        return "nexusiam:challenge:webauthn:" + challengeId;
    }

    public static String magicLink(String tokenHash) {
        return "nexusiam:challenge:magiclink:" + tokenHash;
    }

    public static String pushChallenge(String challengeId) {
        return "nexusiam:challenge:push:" + challengeId;
    }

    /**
     * 企业 IM 推送通道的 access_token 缓存。
     *
     * <p>{@code credentialFingerprint} 是凭据的 SHA-256，不是凭据本身：Redis key 会出现在
     * {@code KEYS}/{@code SCAN} 的输出、慢日志与监控面板中，直接拼入 appSecret 等于
     * 向所有能连接 Redis 的主体暴露明文密钥。带上 tenantId 与指纹两段，才能保证
     * 「同一份凭据的不同租户」与「同一租户的不同凭据」互不命中。</p>
     */
    public static String pushProviderToken(String provider, long tenantId, String credentialFingerprint) {
        return "nexusiam:mfa:push:token:" + provider + ":" + tenantId + ":" + credentialFingerprint;
    }

    // ===== TOTP 防重放 =====
    public static String totpUsedCounter(long tenantId, long totpId, long counter) {
        return "nexusiam:totp:used:" + tenantId + ":" + totpId + ":" + counter;
    }

    // ===== MFA 中间态与失败计数 =====
    public static String mfaPending(String sessionId) {
        return "nexusiam:mfa:pending:" + sessionId;
    }

    public static String mfaFailure(long tenantId, long userId) {
        return "nexusiam:mfa:fail:" + tenantId + ":" + userId;
    }

    // ===== 会话 =====
    public static String session(String sessionId) {
        return "nexusiam:session:" + sessionId;
    }

    public static String userSessions(long tenantId, long userId) {
        return "nexusiam:session:user:" + tenantId + ":" + userId;
    }

    public static String sessionApps(String sessionId) {
        return "nexusiam:session:apps:" + sessionId;
    }

    // ===== 分布式锁 =====
    public static String lock(String name) {
        return "nexusiam:lock:" + name;
    }

    // ===== 策略缓存 =====

    /**
     * 策略变更的跨节点信号。值是 {@code {tenantId}:{随机串}}，{@code *} 表示全量失效。
     *
     * <p>不设 TTL：它是各节点判断策略是否被修改的唯一依据，过期消失会使刚重启的节点
     * 把「读不到」误判为「未被修改」。随机串是必需的——同一租户被连续修改两次时，
     * 只存 tenantId 会使第二次的值与第一次相同，其它节点判定为无变化。</p>
     */
    public static String policyRevision() {
        return "nexusiam:policy:revision";
    }
}
