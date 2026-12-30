package com.nexusiam.common.event;

/**
 * 标准身份事件类型常量。Webhook 订阅、告警规则与审计均以此为准。
 */
public final class IdentityEvents {

    private IdentityEvents() {
    }

    // 用户生命周期
    public static final String USER_CREATED = "user.created";
    public static final String USER_UPDATED = "user.updated";
    public static final String USER_DELETED = "user.deleted";
    public static final String USER_ACTIVATED = "user.activated";
    public static final String USER_SUSPENDED = "user.suspended";
    public static final String USER_OFFBOARDED = "user.offboarded";
    public static final String USER_LOCKED = "user.locked";
    public static final String USER_UNLOCKED = "user.unlocked";
    public static final String USER_PASSWORD_CHANGED = "user.password.changed";
    public static final String USER_PASSWORD_RESET_REQUESTED = "user.password.reset_requested";
    public static final String USER_EMAIL_VERIFIED = "user.email.verified";
    public static final String USER_MOBILE_VERIFIED = "user.mobile.verified";

    // 认证
    public static final String LOGIN_SUCCESS = "login.success";
    public static final String LOGIN_FAILURE = "login.failure";
    public static final String LOGOUT = "logout";
    public static final String MFA_VERIFIED = "mfa.verified";
    public static final String MFA_FAILED = "mfa.failed";
    public static final String MFA_ENROLLED = "mfa.enrolled";
    public static final String MFA_REQUIRED = "mfa.required";
    public static final String MFA_CHALLENGE_ISSUED = "mfa.challenge_issued";
    public static final String PASSKEY_REGISTERED = "passkey.registered";

    // 会话
    public static final String SESSION_CREATED = "session.created";
    public static final String SESSION_REVOKED = "session.revoked";
    public static final String SESSION_EXPIRED = "session.expired";
    public static final String SESSION_HIJACK_SUSPECTED = "session.hijack_suspected";

    // 授权
    public static final String ROLE_GRANTED = "role.granted";
    public static final String ROLE_REVOKED = "role.revoked";
    public static final String PERMISSION_GRANTED = "permission.granted";
    public static final String PERMISSION_REVOKED = "permission.revoked";
    public static final String POLICY_CREATED = "policy.created";
    public static final String POLICY_UPDATED = "policy.updated";
    public static final String POLICY_PUBLISHED = "policy.published";
    public static final String POLICY_ROLLED_BACK = "policy.rolled_back";
    public static final String TEMP_PERMISSION_REQUESTED = "temp_permission.requested";
    public static final String TEMP_PERMISSION_APPROVED = "temp_permission.approved";
    public static final String TEMP_PERMISSION_REJECTED = "temp_permission.rejected";
    public static final String TEMP_PERMISSION_EXPIRED = "temp_permission.expired";
    public static final String ACCESS_REVIEW_STARTED = "access_review.started";
    public static final String ACCESS_REVIEW_COMPLETED = "access_review.completed";

    // 应用与协议
    public static final String APP_CREATED = "app.created";
    public static final String APP_UPDATED = "app.updated";
    public static final String APP_DELETED = "app.deleted";
    public static final String SSO_INITIATED = "sso.initiated";
    public static final String TOKEN_ISSUED = "token.issued";
    public static final String KEY_ROTATED = "key.rotated";

    // 同步
    public static final String SYNC_STARTED = "sync.started";
    public static final String SYNC_COMPLETED = "sync.completed";
    public static final String SYNC_FAILED = "sync.failed";

    // 非人类身份
    public static final String SERVICE_ACCOUNT_CREATED = "service_account.created";
    public static final String SERVICE_ACCOUNT_REVOKED = "service_account.revoked";
    public static final String API_KEY_ISSUED = "api_key.issued";
    public static final String API_KEY_ROTATED = "api_key.rotated";
    public static final String API_KEY_REVOKED = "api_key.revoked";
    public static final String AGENT_CREATED = "agent.created";
    public static final String AGENT_UPDATED = "agent.updated";
    public static final String AGENT_SUSPENDED = "agent.suspended";
    public static final String AGENT_DECOMMISSIONED = "agent.decommissioned";
    public static final String AGENT_TOOL_CALL = "agent.tool_call";
    public static final String AGENT_TOOL_DENIED = "agent.tool_denied";
    public static final String DELEGATION_GRANTED = "delegation.granted";
    public static final String DELEGATION_REVOKED = "delegation.revoked";

    // 安全态势
    public static final String ALERT_RAISED = "alert.raised";
    public static final String ALERT_RESOLVED = "alert.resolved";
    public static final String RISK_DETECTED = "risk.detected";

    // 配置
    public static final String BRAND_UPDATED = "brand.updated";
    public static final String LOGIN_PAGE_PUBLISHED = "login_page.published";
    public static final String TEMPLATE_UPDATED = "template.updated";
    public static final String CONFIG_CHANGED = "config.changed";
}
