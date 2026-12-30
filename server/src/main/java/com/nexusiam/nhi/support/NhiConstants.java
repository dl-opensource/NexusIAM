package com.nexusiam.nhi.support;

import com.nexusiam.common.event.IdentityEvents;
import com.nexusiam.identity.principal.UserPrincipal;

/**
 * NHI 模块的常量集合：状态机取值、凭证类型、审计事件类型与主体属性键。
 *
 * <p>集中在此而不是散落在各服务里，是为了让"某个字符串到底是状态还是类型"这件事只有一个答案，
 * 也方便前端与策略引擎对齐取值。</p>
 */
public final class NhiConstants {

    private NhiConstants() {
    }

    // ============================== 通用状态 ==============================

    public static final String STATUS_ACTIVE = "ACTIVE";
    public static final String STATUS_DISABLED = "DISABLED";
    public static final String STATUS_EXPIRED = "EXPIRED";
    public static final String STATUS_REVOKED = "REVOKED";
    public static final String STATUS_SUSPENDED = "SUSPENDED";

    // ============================== 服务账号 ==============================

    /** SERVICE/CICD/SCRIPT/WORKLOAD/BOT */
    public static final String SA_KIND_SERVICE = "SERVICE";

    public static final String KEY_PAIR_SYMMETRIC = "SYMMETRIC";
    public static final String KEY_PAIR_RSA = "RSA";
    public static final String KEY_PAIR_SM2 = "SM2";

    // ============================== API Key ==============================

    public static final String OWNER_TYPE_USER = "USER";
    public static final String OWNER_TYPE_SERVICE_ACCOUNT = "SERVICE_ACCOUNT";
    public static final String OWNER_TYPE_AGENT = "AGENT";

    public static final String ALG_SHA256 = "SHA256";
    public static final String ALG_SHA512 = "SHA512";
    public static final String ALG_SM3 = "SM3";

    public static final String USAGE_ALLOW = "ALLOW";
    public static final String USAGE_DENY = "DENY";
    public static final String USAGE_RATE_LIMITED = "RATE_LIMITED";

    // ============================== Agent ==============================

    public static final String AGENT_KIND_GENERIC = "GENERIC";

    /** CLIENT_SECRET/JWT_BEARER/MTLS/API_KEY */
    public static final String CRED_CLIENT_SECRET = "CLIENT_SECRET";
    public static final String CRED_JWT_BEARER = "JWT_BEARER";
    public static final String CRED_MTLS = "MTLS";
    public static final String CRED_API_KEY = "API_KEY";

    /** SANDBOX/STANDARD/TRUSTED */
    public static final String TRUST_SANDBOX = "SANDBOX";
    public static final String TRUST_STANDARD = "STANDARD";
    public static final String TRUST_TRUSTED = "TRUSTED";

    /** DRAFT/REVIEW/ACTIVE/SUSPENDED/DECOMMISSIONED */
    public static final String STAGE_DRAFT = "DRAFT";
    public static final String STAGE_REVIEW = "REVIEW";
    public static final String STAGE_ACTIVE = "ACTIVE";
    public static final String STAGE_SUSPENDED = "SUSPENDED";
    public static final String STAGE_DECOMMISSIONED = "DECOMMISSIONED";

    /** CREATE/REVIEW/APPROVE/SUSPEND/RESUME/DECOMMISSION/ROTATE/SCOPE_CHANGE */
    public static final String EVENT_CREATE = "CREATE";
    public static final String EVENT_REVIEW = "REVIEW";
    public static final String EVENT_APPROVE = "APPROVE";
    public static final String EVENT_SUSPEND = "SUSPEND";
    public static final String EVENT_RESUME = "RESUME";
    public static final String EVENT_DEREGISTER = "DECOMMISSION";
    public static final String EVENT_ROTATE = "ROTATE";
    public static final String EVENT_SCOPE_CHANGE = "SCOPE_CHANGE";

    /** API/DELEGATED_ACTION/TOOL */
    public static final String CALL_TOOL = "TOOL";
    public static final String CALL_API = "API";
    public static final String CALL_DELEGATED_ACTION = "DELEGATED_ACTION";

    /** ALLOW/DENY/STEP_UP/APPROVAL_REQUIRED */
    public static final String DECISION_ALLOW = "ALLOW";
    public static final String DECISION_DENY = "DENY";
    public static final String DECISION_STEP_UP = "STEP_UP";
    public static final String DECISION_APPROVAL_REQUIRED = "APPROVAL_REQUIRED";

    public static final String RESULT_SUCCESS = "SUCCESS";
    public static final String RESULT_ERROR = "ERROR";
    public static final String RESULT_TIMEOUT = "TIMEOUT";

    // ============================== 委派 ==============================

    /** ROLE/PERMISSION/RESOURCE/TOOL */
    public static final String SCOPE_ROLE = "ROLE";
    public static final String SCOPE_PERMISSION = "PERMISSION";
    public static final String SCOPE_RESOURCE = "RESOURCE";
    public static final String SCOPE_TOOL = "TOOL";

    public static final String DELEGATOR_USER = UserPrincipal.TYPE_USER;
    public static final String DELEGATOR_SERVICE_ACCOUNT = UserPrincipal.TYPE_SERVICE_ACCOUNT;
    public static final String DELEGATOR_AGENT = UserPrincipal.TYPE_AGENT;

    // ============================== 审计事件类型 ==============================

    /*
     * 与身份事件词汇表同名的这几条直接引用 IdentityEvents，不另写字面量：
     * 分别定义会在只改一处时出现审计写 "api_key.issued"、Webhook 发 "api_key.rotated"，
     * 订阅方按名字对不上且两边都不报错。词汇表是全平台对外承诺的那一份，
     * 审计事件名与它同名的以它为准。
     *
     * 下面几条是 Nhi 独有的细分事件（如 status_changed / secret_rotated），词汇表里没有，
     * 保持本地定义：那是本模块自己的粒度，不进对外词汇表。
     */

    public static final String AUDIT_SA_CREATED = IdentityEvents.SERVICE_ACCOUNT_CREATED;
    public static final String AUDIT_SA_UPDATED = "service_account.updated";
    public static final String AUDIT_SA_STATUS_CHANGED = "service_account.status_changed";
    public static final String AUDIT_SA_SECRET_ROTATED = "service_account.secret_rotated";
    public static final String AUDIT_SA_SECRET_REVEALED = "service_account.secret_revealed";
    public static final String AUDIT_SA_DELETED = "service_account.deleted";
    public static final String AUDIT_SA_AUTH_FAILED = "service_account.auth_failed";

    public static final String AUDIT_KEY_ISSUED = IdentityEvents.API_KEY_ISSUED;
    public static final String AUDIT_KEY_ROTATED = IdentityEvents.API_KEY_ROTATED;
    public static final String AUDIT_KEY_REVOKED = IdentityEvents.API_KEY_REVOKED;
    public static final String AUDIT_KEY_EXPIRED = "api_key.expired";
    public static final String AUDIT_KEY_DELETED = "api_key.deleted";
    public static final String AUDIT_KEY_AUTH_FAILED = "api_key.auth_failed";

    public static final String AUDIT_AGENT_REGISTERED = "agent.registered";
    public static final String AUDIT_AGENT_UPDATED = IdentityEvents.AGENT_UPDATED;
    public static final String AUDIT_AGENT_LIFECYCLE = "agent.lifecycle";
    public static final String AUDIT_AGENT_CREDENTIAL_ROTATED = "agent.credential_rotated";
    public static final String AUDIT_AGENT_DEREGISTERED = "agent.deregistered";
    public static final String AUDIT_AGENT_AUTH_FAILED = "agent.auth_failed";

    public static final String AUDIT_DELEGATION_GRANTED = IdentityEvents.DELEGATION_GRANTED;
    public static final String AUDIT_DELEGATION_REVOKED = IdentityEvents.DELEGATION_REVOKED;
    public static final String AUDIT_DELEGATION_SUSPENDED = "delegation.suspended";
    public static final String AUDIT_DELEGATION_RESUMED = "delegation.resumed";
    public static final String AUDIT_DELEGATION_DENIED = "delegation.denied";
    public static final String AUDIT_DELEGATION_USED = "delegation.used";

    public static final String AUDIT_TARGET_SERVICE_ACCOUNT = "SERVICE_ACCOUNT";
    public static final String AUDIT_TARGET_API_KEY = "API_KEY";
    public static final String AUDIT_TARGET_AGENT = "AGENT";
    public static final String AUDIT_TARGET_DELEGATION = "DELEGATION";

    // ============================== 主体属性键 ==============================

    /**
     * 机器主体的 attributes 里携带凭证溯源信息。值只允许 Long / String / Boolean ——
     * 主体会随 SecurityContext 序列化，Spring Security 的 Jackson 白名单不接受任意类型。
     */
    public static final String ATTR_CREDENTIAL_KIND = "nhiCredentialKind";
    public static final String ATTR_API_KEY_PK = "nhiApiKeyId";
    public static final String ATTR_API_KEY_REF = "nhiApiKeyRef";
    public static final String ATTR_SERVICE_ACCOUNT_PK = "nhiServiceAccountId";
    public static final String ATTR_SERVICE_ACCOUNT_CLIENT_ID = "nhiServiceAccountClientId";
    public static final String ATTR_AGENT_PK = "nhiAgentId";
    public static final String ATTR_AGENT_REF = "nhiAgentRef";
    public static final String ATTR_DELEGATION_ID = "nhiDelegationId";
    public static final String ATTR_ON_BEHALF_OF = "nhiOnBehalfOfUserId";

    /** 凭证形态：API_KEY / CLIENT_SECRET / JWT_BEARER / MTLS / DELEGATION */
    public static final String CREDENTIAL_KIND_API_KEY = "API_KEY";
    public static final String CREDENTIAL_KIND_CLIENT_SECRET = "CLIENT_SECRET";
    public static final String CREDENTIAL_KIND_JWT_BEARER = "JWT_BEARER";
    public static final String CREDENTIAL_KIND_MTLS = "MTLS";
    public static final String CREDENTIAL_KIND_DELEGATION = "DELEGATION";
}
