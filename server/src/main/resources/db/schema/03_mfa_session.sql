-- =====================================================================
-- NexusIAM v1.0 - Schema 03: 多因素认证、风险与会话
-- =====================================================================

-- TOTP 密钥
CREATE TABLE IF NOT EXISTS nxi_mfa_totp (
    id              BIGINT UNSIGNED NOT NULL AUTO_INCREMENT,
    tenant_id       BIGINT UNSIGNED NOT NULL,
    user_id         BIGINT UNSIGNED NOT NULL,
    secret_cipher   VARCHAR(512)    NOT NULL COMMENT '加密存储的 Base32 密钥',
    algorithm       VARCHAR(16)     NOT NULL DEFAULT 'HmacSHA1',
    digits          INT             NOT NULL DEFAULT 6,
    period          INT             NOT NULL DEFAULT 30,
    device_name     VARCHAR(128)    DEFAULT NULL,
    verified        TINYINT         NOT NULL DEFAULT 0,
    last_used_at    DATETIME        DEFAULT NULL,
    status          VARCHAR(16)     NOT NULL DEFAULT 'ACTIVE',
    created_at      DATETIME        NOT NULL DEFAULT CURRENT_TIMESTAMP,
    updated_at      DATETIME        NOT NULL DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,
    deleted         TINYINT         NOT NULL DEFAULT 0,
    PRIMARY KEY (id),
    KEY idx_totp_user (user_id, status)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COMMENT='TOTP 认证因子';

-- WebAuthn / Passkey 凭证
CREATE TABLE IF NOT EXISTS nxi_mfa_webauthn (
    id                  BIGINT UNSIGNED NOT NULL AUTO_INCREMENT,
    tenant_id           BIGINT UNSIGNED NOT NULL,
    user_id             BIGINT UNSIGNED NOT NULL,
    credential_id       VARCHAR(512)    NOT NULL COMMENT 'Base64URL 编码的 credentialId',
    credential_id_hash  CHAR(64)        NOT NULL,
    public_key          VARCHAR(1024)   NOT NULL COMMENT 'Base64URL 编码的 COSE 公钥',
    signature_count     BIGINT          NOT NULL DEFAULT 0,
    algorithm           VARCHAR(32)     NOT NULL DEFAULT 'ES256',
    aaguid              VARCHAR(64)     DEFAULT NULL,
    authenticator_name  VARCHAR(128)    DEFAULT NULL,
    device_name         VARCHAR(128)    DEFAULT NULL,
    transports          VARCHAR(128)    DEFAULT NULL,
    attestation_format  VARCHAR(32)     DEFAULT NULL,
    backup_eligible     TINYINT         NOT NULL DEFAULT 0,
    backup_state        TINYINT         NOT NULL DEFAULT 0,
    is_primary          TINYINT         NOT NULL DEFAULT 0,
    last_used_at        DATETIME        DEFAULT NULL,
    expire_at           DATETIME        DEFAULT NULL,
    status              VARCHAR(16)     NOT NULL DEFAULT 'ACTIVE',
    created_at          DATETIME        NOT NULL DEFAULT CURRENT_TIMESTAMP,
    updated_at          DATETIME        NOT NULL DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,
    deleted             TINYINT         NOT NULL DEFAULT 0,
    PRIMARY KEY (id),
    UNIQUE KEY uk_webauthn_cred (credential_id_hash, (IF(deleted = 0, 0, NULL))),
    KEY idx_webauthn_user (user_id, status)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COMMENT='WebAuthn/Passkey 凭证';

-- 恢复码
CREATE TABLE IF NOT EXISTS nxi_mfa_recovery_code (
    id              BIGINT UNSIGNED NOT NULL AUTO_INCREMENT,
    tenant_id       BIGINT UNSIGNED NOT NULL,
    user_id         BIGINT UNSIGNED NOT NULL,
    code_hash       VARCHAR(255)    NOT NULL,
    used            TINYINT         NOT NULL DEFAULT 0,
    used_at         DATETIME        DEFAULT NULL,
    expire_at       DATETIME        DEFAULT NULL,
    created_at      DATETIME        NOT NULL DEFAULT CURRENT_TIMESTAMP,
    PRIMARY KEY (id),
    KEY idx_recovery_user (user_id, used)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COMMENT='MFA 恢复码';

-- 推送认证设备（类 Okta Verify / Duo Push）
CREATE TABLE IF NOT EXISTS nxi_push_device (
    id                  BIGINT UNSIGNED NOT NULL AUTO_INCREMENT,
    tenant_id           BIGINT UNSIGNED NOT NULL,
    user_id             BIGINT UNSIGNED NOT NULL,
    device_name         VARCHAR(128)    DEFAULT NULL,
    platform            VARCHAR(32)     DEFAULT NULL COMMENT 'iOS/Android/Web',
    push_token_cipher   VARCHAR(1024)   DEFAULT NULL,
    provider            VARCHAR(32)     NOT NULL DEFAULT 'INTERNAL' COMMENT 'INTERNAL/DINGTALK/FEISHU/WECOM',
    channel_config      JSON            DEFAULT NULL,
    last_used_at        DATETIME        DEFAULT NULL,
    status              VARCHAR(16)     NOT NULL DEFAULT 'ACTIVE',
    created_at          DATETIME        NOT NULL DEFAULT CURRENT_TIMESTAMP,
    updated_at          DATETIME        NOT NULL DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,
    deleted             TINYINT         NOT NULL DEFAULT 0,
    PRIMARY KEY (id),
    KEY idx_push_user (user_id, status)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COMMENT='推送认证设备';

-- 推送认证挑战
CREATE TABLE IF NOT EXISTS nxi_push_challenge (
    id              BIGINT UNSIGNED NOT NULL AUTO_INCREMENT,
    tenant_id       BIGINT UNSIGNED NOT NULL,
    user_id         BIGINT UNSIGNED NOT NULL,
    push_device_id  BIGINT UNSIGNED NOT NULL,
    challenge_id    VARCHAR(64)     NOT NULL,
    number_matching INT             DEFAULT NULL COMMENT '数字匹配码',
    context         JSON            DEFAULT NULL COMMENT '登录上下文（IP/地点/应用）',
    status          VARCHAR(16)     NOT NULL DEFAULT 'PENDING' COMMENT 'PENDING/APPROVED/DENIED/EXPIRED',
    responded_at    DATETIME        DEFAULT NULL,
    expire_at       DATETIME        NOT NULL,
    created_at      DATETIME        NOT NULL DEFAULT CURRENT_TIMESTAMP,
    PRIMARY KEY (id),
    UNIQUE KEY uk_push_challenge (challenge_id),
    KEY idx_push_chal_user (user_id, status)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COMMENT='推送认证挑战';

-- 设备指纹库
CREATE TABLE IF NOT EXISTS nxi_device (
    id                  BIGINT UNSIGNED NOT NULL AUTO_INCREMENT,
    tenant_id           BIGINT UNSIGNED NOT NULL,
    user_id             BIGINT UNSIGNED DEFAULT NULL,
    fingerprint         VARCHAR(128)    NOT NULL COMMENT '设备指纹哈希',
    device_name         VARCHAR(128)    DEFAULT NULL,
    browser             VARCHAR(64)     DEFAULT NULL,
    os                  VARCHAR(64)     DEFAULT NULL,
    platform            VARCHAR(32)     DEFAULT NULL,
    user_agent          VARCHAR(512)    DEFAULT NULL,
    trusted             TINYINT         NOT NULL DEFAULT 0,
    trusted_until       DATETIME        DEFAULT NULL,
    blocked             TINYINT         NOT NULL DEFAULT 0,
    compliance_status   VARCHAR(16)     NOT NULL DEFAULT 'UNKNOWN' COMMENT 'COMPLIANT/NON_COMPLIANT/UNKNOWN',
    compliance_detail   JSON            DEFAULT NULL,
    first_seen_at       DATETIME        NOT NULL DEFAULT CURRENT_TIMESTAMP,
    last_seen_at        DATETIME        NOT NULL DEFAULT CURRENT_TIMESTAMP,
    last_seen_ip        VARCHAR(64)     DEFAULT NULL,
    seen_count          INT             NOT NULL DEFAULT 1,
    created_at          DATETIME        NOT NULL DEFAULT CURRENT_TIMESTAMP,
    updated_at          DATETIME        NOT NULL DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,
    deleted             TINYINT         NOT NULL DEFAULT 0,
    PRIMARY KEY (id),
    UNIQUE KEY uk_device_fp (tenant_id, fingerprint, (IF(deleted = 0, 0, NULL))),
    KEY idx_device_user (user_id)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COMMENT='设备指纹';

-- 登录/认证尝试记录（风险评分输入）
CREATE TABLE IF NOT EXISTS nxi_auth_attempt (
    id              BIGINT UNSIGNED NOT NULL AUTO_INCREMENT,
    tenant_id       BIGINT UNSIGNED NOT NULL,
    user_id         BIGINT UNSIGNED DEFAULT NULL,
    username        VARCHAR(128)    DEFAULT NULL,
    app_id          BIGINT UNSIGNED DEFAULT NULL,
    auth_type       VARCHAR(32)     NOT NULL COMMENT 'PASSWORD/TOTP/WEBAUTHN/OTP/SOCIAL/MAGIC_LINK/CAS/SAML/OIDC',
    result          VARCHAR(16)     NOT NULL COMMENT 'SUCCESS/FAILURE/CHALLENGE',
    failure_reason  VARCHAR(128)    DEFAULT NULL,
    risk_score      INT             NOT NULL DEFAULT 0,
    risk_factors    JSON            DEFAULT NULL COMMENT '命中的风险因子明细',
    ip              VARCHAR(64)     DEFAULT NULL,
    geo_country     VARCHAR(64)     DEFAULT NULL,
    geo_region      VARCHAR(64)     DEFAULT NULL,
    geo_city        VARCHAR(64)     DEFAULT NULL,
    device_fp       VARCHAR(128)    DEFAULT NULL,
    user_agent      VARCHAR(512)    DEFAULT NULL,
    created_at      DATETIME        NOT NULL DEFAULT CURRENT_TIMESTAMP,
    PRIMARY KEY (id),
    KEY idx_attempt_user (user_id, created_at),
    KEY idx_attempt_ip (ip, created_at),
    KEY idx_attempt_time (created_at)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COMMENT='认证尝试与风险记录';

-- 会话（活跃会话注册表；令牌态在 Redis，此处为可查询镜像）
CREATE TABLE IF NOT EXISTS nxi_session (
    id                  VARCHAR(64)     NOT NULL,
    tenant_id           BIGINT UNSIGNED NOT NULL,
    user_id             BIGINT UNSIGNED DEFAULT NULL,
    principal_name      VARCHAR(128)    NOT NULL,
    principal_type      VARCHAR(16)     NOT NULL DEFAULT 'USER' COMMENT 'USER/SERVICE_ACCOUNT/AGENT',
    session_type        VARCHAR(16)     NOT NULL DEFAULT 'WEB' COMMENT 'WEB/API/PROTOCOL',
    ip                  VARCHAR(64)     DEFAULT NULL,
    geo_location        VARCHAR(128)    DEFAULT NULL,
    device_fp           VARCHAR(128)    DEFAULT NULL,
    device_name         VARCHAR(128)    DEFAULT NULL,
    user_agent          VARCHAR(512)    DEFAULT NULL,
    browser             VARCHAR(64)     DEFAULT NULL,
    os                  VARCHAR(64)     DEFAULT NULL,
    auth_method         VARCHAR(64)     DEFAULT NULL,
    mfa_used            VARCHAR(64)     DEFAULT NULL,
    risk_level          VARCHAR(16)     NOT NULL DEFAULT 'LOW' COMMENT 'LOW/MEDIUM/HIGH/CRITICAL',
    hijack_suspected    TINYINT         NOT NULL DEFAULT 0,
    login_at            DATETIME        NOT NULL DEFAULT CURRENT_TIMESTAMP,
    last_access_at      DATETIME        NOT NULL DEFAULT CURRENT_TIMESTAMP,
    absolute_expire_at  DATETIME        NOT NULL,
    idle_expire_at      DATETIME        NOT NULL,
    logout_at           DATETIME        DEFAULT NULL,
    logout_reason       VARCHAR(64)     DEFAULT NULL COMMENT '下线原因，取值以 SessionPort.REASONS 为准：USER/ADMIN/TIMEOUT/SLO/HIJACK/CONCURRENT/PASSWORD_CHANGED/RP_LOGOUT/FORCE_AUTHN/TENANT_SWITCH/ALERT',
    status              VARCHAR(16)     NOT NULL DEFAULT 'ACTIVE' COMMENT 'ACTIVE/EXPIRED/REVOKED',
    PRIMARY KEY (id),
    KEY idx_session_user (user_id, status),
    KEY idx_session_tenant (tenant_id, status),
    KEY idx_session_active (status, last_access_at)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COMMENT='会话注册表';

-- 会话超时策略
CREATE TABLE IF NOT EXISTS nxi_session_policy (
    id                      BIGINT UNSIGNED NOT NULL AUTO_INCREMENT,
    tenant_id               BIGINT UNSIGNED NOT NULL,
    name                    VARCHAR(64)     NOT NULL,
    scope_type              VARCHAR(16)     NOT NULL DEFAULT 'TENANT' COMMENT 'TENANT/APP/ROLE',
    scope_id                BIGINT UNSIGNED DEFAULT NULL,
    absolute_timeout_minutes INT            NOT NULL DEFAULT 480,
    idle_timeout_minutes    INT             NOT NULL DEFAULT 30,
    max_concurrent_sessions INT             NOT NULL DEFAULT 5 COMMENT '0 表示不限',
    concurrent_strategy     VARCHAR(16)     NOT NULL DEFAULT 'KICK_OLDEST' COMMENT 'KICK_OLDEST/REJECT_NEW/KICK_NEWEST',
    remember_me_days        INT             NOT NULL DEFAULT 0,
    hijack_detection        TINYINT         NOT NULL DEFAULT 1,
    slo_enabled             TINYINT         NOT NULL DEFAULT 1,
    slo_mode                VARCHAR(16)     NOT NULL DEFAULT 'BACK_CHANNEL' COMMENT 'BACK_CHANNEL/FRONT_CHANNEL',
    -- 只有 TENANT 作用域的行会被标成默认：APP/ROLE 档按 scopeId 精确命中，不存在「谁赢」的问题。
    -- NOT NULL 是必须的——MySQL 的唯一索引把多个 NULL 视为互不相同，可空的 is_default
    -- 会允许无限条「默认」并存，uk_session_default 就拦不住任何东西。
    is_default              TINYINT         NOT NULL DEFAULT 0 COMMENT 'TENANT 作用域的默认策略，同租户内至多一条',
    status                  VARCHAR(16)     NOT NULL DEFAULT 'ACTIVE',
    created_at              DATETIME        NOT NULL DEFAULT CURRENT_TIMESTAMP,
    updated_at              DATETIME        NOT NULL DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,
    deleted                 TINYINT         NOT NULL DEFAULT 0,
    PRIMARY KEY (id),
    UNIQUE KEY uk_session_policy (tenant_id, name, (IF(deleted = 0, 0, NULL))),
    UNIQUE KEY uk_session_default (tenant_id, (IF(is_default = 1 AND deleted = 0, 1, NULL))),
    KEY idx_session_scope (tenant_id, scope_type, scope_id, status)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COMMENT='会话超时与并发策略';
