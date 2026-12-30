-- =====================================================================
-- NexusIAM v1.0 - Schema 08: 平台系统配置、密钥、定时任务与一次性令牌
-- =====================================================================

-- 系统/平台配置（键值，支持租户级覆盖）
CREATE TABLE IF NOT EXISTS nxi_system_config (
    id              BIGINT UNSIGNED NOT NULL AUTO_INCREMENT,
    tenant_id       BIGINT UNSIGNED NOT NULL DEFAULT 0 COMMENT '0 表示平台全局',
    config_group    VARCHAR(64)     NOT NULL DEFAULT 'system',
    config_key      VARCHAR(128)    NOT NULL,
    config_value    TEXT            DEFAULT NULL,
    value_type      VARCHAR(16)     NOT NULL DEFAULT 'STRING' COMMENT 'STRING/NUMBER/BOOLEAN/JSON/SECRET',
    encrypted       TINYINT         NOT NULL DEFAULT 0,
    description     VARCHAR(512)    DEFAULT NULL,
    editable        TINYINT         NOT NULL DEFAULT 1,
    visible_in_ui   TINYINT         NOT NULL DEFAULT 1,
    version         INT             NOT NULL DEFAULT 1,
    created_at      DATETIME        NOT NULL DEFAULT CURRENT_TIMESTAMP,
    updated_at      DATETIME        NOT NULL DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,
    updated_by      VARCHAR(64)     DEFAULT NULL,
    deleted         TINYINT         NOT NULL DEFAULT 0,
    PRIMARY KEY (id),
    UNIQUE KEY uk_sys_config (tenant_id, config_group, config_key, (IF(deleted = 0, 0, NULL)))
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COMMENT='系统配置';

-- 主密钥（KEK）注册，用于加密所有 *_cipher 字段
CREATE TABLE IF NOT EXISTS nxi_master_key (
    id              BIGINT UNSIGNED NOT NULL AUTO_INCREMENT,
    tenant_id       BIGINT UNSIGNED NOT NULL DEFAULT 0,
    key_id          VARCHAR(64)     NOT NULL,
    algorithm       VARCHAR(24)     NOT NULL DEFAULT 'SM4' COMMENT 'SM4/AES256',
    key_cipher      TEXT            NOT NULL COMMENT '由引导密钥包裹后的 DEK',
    usage_scope     VARCHAR(32)     NOT NULL DEFAULT 'DATA_ENCRYPTION',
    version         INT             NOT NULL DEFAULT 1,
    active          TINYINT         NOT NULL DEFAULT 1,
    rotated_at      DATETIME        DEFAULT NULL,
    created_at      DATETIME        NOT NULL DEFAULT CURRENT_TIMESTAMP,
    updated_at      DATETIME        NOT NULL DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,
    PRIMARY KEY (id),
    UNIQUE KEY uk_master_key (tenant_id, key_id),
    KEY idx_master_active (active)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COMMENT='主密钥注册';

-- 定时任务注册（同步/审查/到期回收/密钥轮换）
CREATE TABLE IF NOT EXISTS nxi_scheduled_job (
    id                  BIGINT UNSIGNED NOT NULL AUTO_INCREMENT,
    tenant_id           BIGINT UNSIGNED NOT NULL DEFAULT 0,
    job_key             VARCHAR(64)     NOT NULL,
    job_name            VARCHAR(128)    NOT NULL,
    job_type            VARCHAR(32)     NOT NULL
        COMMENT 'ID_SOURCE_SYNC/DYNAMIC_GROUP_REFRESH/PERMISSION_EXPIRE/APPROVAL_TIMEOUT/KEY_ROTATION/UEBA_COMPUTE/ACCESS_REVIEW/SESSION_CLEANUP',
    target_id           BIGINT UNSIGNED DEFAULT NULL COMMENT '作用对象（身份源/组/审查任务等）',
    cron_expression     VARCHAR(64)     NOT NULL,
    fixed_delay_ms      BIGINT          DEFAULT NULL,
    job_params          JSON            DEFAULT NULL,
    concurrent_allowed  TINYINT         NOT NULL DEFAULT 0,
    last_run_at         DATETIME        DEFAULT NULL,
    last_run_status     VARCHAR(16)     DEFAULT NULL,
    last_run_message    VARCHAR(512)    DEFAULT NULL,
    next_run_at         DATETIME        DEFAULT NULL,
    run_count           BIGINT          NOT NULL DEFAULT 0,
    fail_count          BIGINT          NOT NULL DEFAULT 0,
    enabled             TINYINT         NOT NULL DEFAULT 1,
    created_at          DATETIME        NOT NULL DEFAULT CURRENT_TIMESTAMP,
    updated_at          DATETIME        NOT NULL DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,
    deleted             TINYINT         NOT NULL DEFAULT 0,
    PRIMARY KEY (id),
    UNIQUE KEY uk_job_key (tenant_id, job_key, (IF(deleted = 0, 0, NULL))),
    KEY idx_job_enabled (enabled, next_run_at)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COMMENT='定时任务注册';

-- 平台操作令牌 / 一次性凭证（注册激活、密码重置、Magic Link）
CREATE TABLE IF NOT EXISTS nxi_one_time_token (
    id              BIGINT UNSIGNED NOT NULL AUTO_INCREMENT,
    tenant_id       BIGINT UNSIGNED NOT NULL,
    token_hash      VARCHAR(255)    NOT NULL,
    token_type      VARCHAR(32)     NOT NULL
        COMMENT 'EMAIL_VERIFY/MOBILE_VERIFY/PASSWORD_RESET/MAGIC_LINK/ADMIN_INVITE/STEP_UP/DEVICE_APPROVAL/LOGIN_OTP',
    user_id         BIGINT UNSIGNED DEFAULT NULL,
    target          VARCHAR(255)    DEFAULT NULL COMMENT '邮箱或手机号',
    channel         VARCHAR(16)     DEFAULT NULL COMMENT 'EMAIL/SMS',
    payload         JSON            DEFAULT NULL,
    max_uses        INT             NOT NULL DEFAULT 1,
    used_count      INT             NOT NULL DEFAULT 0,
    consumed_at     DATETIME        DEFAULT NULL,
    expire_at       DATETIME        NOT NULL,
    ip              VARCHAR(64)     DEFAULT NULL,
    created_at      DATETIME        NOT NULL DEFAULT CURRENT_TIMESTAMP,
    PRIMARY KEY (id),
    UNIQUE KEY uk_ott_hash (token_hash),
    KEY idx_ott_user (user_id, token_type),
    KEY idx_ott_expire (expire_at)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COMMENT='一次性令牌';
