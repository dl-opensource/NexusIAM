package com.nexusiam.audit;

public enum AuditCategory {
    AUTHENTICATION,
    AUTHORIZATION,
    USER_ADMIN,
    ORG_ADMIN,
    POLICY,
    SYNC,
    SESSION,
    /**
     * OIDC / OAuth2 令牌：签发、刷新、吊销、授权同意与撤回。
     *
     * <p>与 {@link #SESSION} 分开是必要的——会话是 IAM 自己的登录态，令牌是发给应用的凭据，
     * 两者的生命周期与处置手段完全不同（吊销会话不会吊销令牌，反之亦然）。</p>
     */
    TOKEN,
    CONFIG,
    BRAND,
    TEMPLATE,
    NHI,
    AGENT,
    CRYPTO,
    COMPLIANCE,
    SYSTEM
}
