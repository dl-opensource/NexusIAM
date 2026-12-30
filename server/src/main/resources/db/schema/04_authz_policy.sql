-- =====================================================================
-- NexusIAM v1.0 - Schema 04: 授权、策略引擎与审批流
-- =====================================================================

-- 权限点（资源 + 操作）
-- app_id = 0 表示 IAM 平台自身：与 tenant_id = 0 表示平台级是同一条约定的第二维。
-- 刻意用 NOT NULL DEFAULT 0 而不是可空——MySQL 的唯一索引把多个 NULL 视为互不相同，
-- 一个可空的 app_id 会让 uk_perm_code 允许无限重复的平台权限码。
CREATE TABLE IF NOT EXISTS nxi_permission (
    id              BIGINT UNSIGNED NOT NULL AUTO_INCREMENT,
    tenant_id       BIGINT UNSIGNED NOT NULL,
    app_id          BIGINT UNSIGNED NOT NULL DEFAULT 0 COMMENT '所属应用，0 表示 IAM 平台自身',
    code            VARCHAR(128)    NOT NULL COMMENT '权限编码，如 app:finance:approve',
    name            VARCHAR(128)    NOT NULL,
    description     VARCHAR(512)    DEFAULT NULL,
    resource_type   VARCHAR(64)     NOT NULL DEFAULT 'GENERIC' COMMENT '资源类型',
    resource_pattern VARCHAR(255)   DEFAULT NULL COMMENT '资源匹配模式，支持通配',
    action          VARCHAR(64)     NOT NULL DEFAULT '*' COMMENT 'read/write/delete/approve/*',
    category        VARCHAR(64)     DEFAULT NULL,
    risk_level      VARCHAR(16)     NOT NULL DEFAULT 'LOW' COMMENT 'LOW/MEDIUM/HIGH/CRITICAL',
    system_builtin  TINYINT         NOT NULL DEFAULT 0,
    status          VARCHAR(16)     NOT NULL DEFAULT 'ACTIVE',
    external_id     VARCHAR(128)    DEFAULT NULL COMMENT '上游身份源中的ID',
    id_source_id    BIGINT UNSIGNED DEFAULT NULL,
    created_at      DATETIME        NOT NULL DEFAULT CURRENT_TIMESTAMP,
    updated_at      DATETIME        NOT NULL DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,
    deleted         TINYINT         NOT NULL DEFAULT 0,
    PRIMARY KEY (id),
    UNIQUE KEY uk_perm_code (tenant_id, app_id, code, (IF(deleted = 0, 0, NULL))),
    KEY idx_perm_external (id_source_id, external_id)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COMMENT='权限点';

-- 角色
-- app_id = 0 表示 IAM 平台自身，与 nxi_permission 同一约定，同样必须 NOT NULL：
-- 它参与 uk_role_code，可空的话唯一键对平台角色就形同不存在。
CREATE TABLE IF NOT EXISTS nxi_role (
    id              BIGINT UNSIGNED NOT NULL AUTO_INCREMENT,
    tenant_id       BIGINT UNSIGNED NOT NULL,
    code            VARCHAR(64)     NOT NULL,
    name            VARCHAR(128)    NOT NULL,
    description     VARCHAR(512)    DEFAULT NULL,
    type            VARCHAR(16)     NOT NULL DEFAULT 'CUSTOM' COMMENT 'SYSTEM/CUSTOM/APP',
    scope_type      VARCHAR(16)     NOT NULL DEFAULT 'TENANT' COMMENT 'TENANT/ORG/APP',
    scope_id        BIGINT UNSIGNED DEFAULT NULL,
    app_id          BIGINT UNSIGNED NOT NULL DEFAULT 0 COMMENT '所属应用，0 表示 IAM 平台自身',
    inherit_role_ids VARCHAR(512)   DEFAULT NULL COMMENT '继承的角色ID，逗号分隔',
    mutually_exclusive VARCHAR(512) DEFAULT NULL COMMENT '互斥角色（SoD 职责分离）',
    max_members     INT             NOT NULL DEFAULT 0,
    risk_level      VARCHAR(16)     NOT NULL DEFAULT 'LOW',
    review_interval_days INT        NOT NULL DEFAULT 0 COMMENT '定期审查间隔，0 表示不审查',
    system_builtin  TINYINT         NOT NULL DEFAULT 0,
    status          VARCHAR(16)     NOT NULL DEFAULT 'ACTIVE',
    external_id     VARCHAR(128)    DEFAULT NULL COMMENT '上游身份源中的ID',
    id_source_id    BIGINT UNSIGNED DEFAULT NULL,
    created_at      DATETIME        NOT NULL DEFAULT CURRENT_TIMESTAMP,
    updated_at      DATETIME        NOT NULL DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,
    created_by      VARCHAR(64)     DEFAULT NULL,
    deleted         TINYINT         NOT NULL DEFAULT 0,
    PRIMARY KEY (id),
    UNIQUE KEY uk_role_code (tenant_id, app_id, code, (IF(deleted = 0, 0, NULL))),
    KEY idx_role_external (id_source_id, external_id)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COMMENT='角色';

CREATE TABLE IF NOT EXISTS nxi_role_permission (
    id              BIGINT UNSIGNED NOT NULL AUTO_INCREMENT,
    tenant_id       BIGINT UNSIGNED NOT NULL,
    role_id         BIGINT UNSIGNED NOT NULL,
    permission_id   BIGINT UNSIGNED NOT NULL,
    effect          VARCHAR(8)      NOT NULL DEFAULT 'ALLOW' COMMENT 'ALLOW/DENY',
    condition_expr  TEXT            DEFAULT NULL COMMENT 'ABAC 条件表达式',
    created_at      DATETIME        NOT NULL DEFAULT CURRENT_TIMESTAMP,
    PRIMARY KEY (id),
    UNIQUE KEY uk_role_perm (role_id, permission_id),
    KEY idx_rp_perm (permission_id)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COMMENT='角色-权限';

-- 主体-角色绑定。source 里的 'SYNC' 至今没有任何代码写入：
-- DATABASE 同步器同步的是授权目录本身（角色、权限点、角色-权限关系），
-- 不同步角色成员关系：上游的业务角色与 IAM 的控制台授权语义不同。
CREATE TABLE IF NOT EXISTS nxi_subject_role (
    id              BIGINT UNSIGNED NOT NULL AUTO_INCREMENT,
    tenant_id       BIGINT UNSIGNED NOT NULL,
    subject_type    VARCHAR(16)     NOT NULL COMMENT 'USER/GROUP/SERVICE_ACCOUNT/AGENT',
    subject_id      BIGINT UNSIGNED NOT NULL,
    role_id         BIGINT UNSIGNED NOT NULL,
    org_id          BIGINT UNSIGNED DEFAULT NULL COMMENT '角色生效的组织范围',
    source          VARCHAR(16)     NOT NULL DEFAULT 'MANUAL' COMMENT 'MANUAL/RULE/APPROVAL/SYNC',
    grant_ticket_id BIGINT UNSIGNED DEFAULT NULL COMMENT '来源审批单',
    effective_at    DATETIME        NOT NULL DEFAULT CURRENT_TIMESTAMP,
    expire_at       DATETIME        DEFAULT NULL COMMENT '到期自动回收',
    status          VARCHAR(16)     NOT NULL DEFAULT 'ACTIVE',
    created_at      DATETIME        NOT NULL DEFAULT CURRENT_TIMESTAMP,
    created_by      VARCHAR(64)     DEFAULT NULL,
    revoked_at      DATETIME        DEFAULT NULL,
    revoked_by      VARCHAR(64)     DEFAULT NULL,
    revoke_reason   VARCHAR(255)    DEFAULT NULL,
    deleted         TINYINT         NOT NULL DEFAULT 0,
    PRIMARY KEY (id),
    UNIQUE KEY uk_subject_role (subject_type, subject_id, role_id, org_id, (IF(deleted = 0, 0, NULL))),
    KEY idx_sr_role (role_id),
    KEY idx_sr_expire (status, expire_at)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COMMENT='主体-角色绑定（用户/组/服务账号/Agent）';

-- PBAC 策略（策略即代码）
CREATE TABLE IF NOT EXISTS nxi_policy (
    id                  BIGINT UNSIGNED NOT NULL AUTO_INCREMENT,
    tenant_id           BIGINT UNSIGNED NOT NULL,
    code                VARCHAR(64)     NOT NULL,
    name                VARCHAR(128)    NOT NULL,
    description         VARCHAR(512)    DEFAULT NULL,
    model               VARCHAR(16)     NOT NULL DEFAULT 'PBAC' COMMENT 'ACL/RBAC/ABAC/PBAC',
    definition_type     VARCHAR(16)     NOT NULL DEFAULT 'DSL' COMMENT 'DSL/JSON',
    definition          MEDIUMTEXT      NOT NULL COMMENT '策略正文（类 Rego DSL 或 Casbin 风格）',
    definition_json     JSON            DEFAULT NULL COMMENT '可视化编辑器产出的结构化策略',
    resource_scope      VARCHAR(255)    DEFAULT NULL COMMENT '适用资源前缀',
    action_scope        VARCHAR(255)    DEFAULT NULL,
    priority            INT             NOT NULL DEFAULT 100 COMMENT '数字越小优先级越高',
    effect_on_match     VARCHAR(16)     NOT NULL DEFAULT 'ALLOW' COMMENT 'ALLOW/DENY/STEP_UP',
    step_up_factors     VARCHAR(128)    DEFAULT NULL COMMENT 'STEP_UP 时要求的因子',
    enabled             TINYINT         NOT NULL DEFAULT 1,
    dry_run             TINYINT         NOT NULL DEFAULT 0 COMMENT '影子模式：只记录不生效',
    current_version     INT             NOT NULL DEFAULT 1,
    system_builtin      TINYINT         NOT NULL DEFAULT 0,
    created_at          DATETIME        NOT NULL DEFAULT CURRENT_TIMESTAMP,
    updated_at          DATETIME        NOT NULL DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,
    created_by          VARCHAR(64)     DEFAULT NULL,
    updated_by          VARCHAR(64)     DEFAULT NULL,
    deleted             TINYINT         NOT NULL DEFAULT 0,
    PRIMARY KEY (id),
    UNIQUE KEY uk_policy_code (tenant_id, code, (IF(deleted = 0, 0, NULL))),
    KEY idx_policy_enabled (tenant_id, enabled, priority)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COMMENT='PBAC 策略定义';

-- 策略版本（支持回滚与 Diff）
CREATE TABLE IF NOT EXISTS nxi_policy_version (
    id              BIGINT UNSIGNED NOT NULL AUTO_INCREMENT,
    tenant_id       BIGINT UNSIGNED NOT NULL,
    policy_id       BIGINT UNSIGNED NOT NULL,
    version         INT             NOT NULL,
    definition      MEDIUMTEXT      NOT NULL,
    definition_json JSON            DEFAULT NULL,
    change_summary  VARCHAR(512)    DEFAULT NULL,
    diff            MEDIUMTEXT      DEFAULT NULL COMMENT '与上一版本的差异',
    published       TINYINT         NOT NULL DEFAULT 1,
    created_at      DATETIME        NOT NULL DEFAULT CURRENT_TIMESTAMP,
    created_by      VARCHAR(64)     DEFAULT NULL,
    PRIMARY KEY (id),
    UNIQUE KEY uk_policy_version (policy_id, version),
    KEY idx_pv_time (tenant_id, created_at)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COMMENT='策略版本历史';

-- 策略决策日志（PDP 输出）
CREATE TABLE IF NOT EXISTS nxi_authz_decision_log (
    id                  BIGINT UNSIGNED NOT NULL AUTO_INCREMENT,
    tenant_id           BIGINT UNSIGNED NOT NULL,
    request_id          VARCHAR(64)     NOT NULL,
    subject_type        VARCHAR(16)     NOT NULL,
    subject_id          VARCHAR(64)     NOT NULL,
    subject_name        VARCHAR(128)    DEFAULT NULL,
    resource            VARCHAR(512)    NOT NULL,
    action              VARCHAR(64)     NOT NULL,
    environment         JSON            DEFAULT NULL COMMENT '时间/IP/设备/风险等环境属性',
    decision            VARCHAR(16)     NOT NULL COMMENT 'ALLOW/DENY/STEP_UP/INDETERMINATE',
    obligation          VARCHAR(128)    DEFAULT NULL COMMENT '如 REQUIRE_MFA',
    matched_policy_id   BIGINT UNSIGNED DEFAULT NULL,
    matched_policy_code VARCHAR(64)     DEFAULT NULL,
    matched_version     INT             DEFAULT NULL,
    reason              VARCHAR(512)    DEFAULT NULL,
    evaluation_path     JSON            DEFAULT NULL COMMENT '命中的规则链，可解释性',
    risk_score          INT             NOT NULL DEFAULT 0,
    duration_ms         INT             NOT NULL DEFAULT 0,
    pep_source          VARCHAR(32)     DEFAULT NULL COMMENT 'GATEWAY/SDK/API',
    created_at          DATETIME(3)     NOT NULL DEFAULT CURRENT_TIMESTAMP(3),
    PRIMARY KEY (id),
    KEY idx_decision_time (created_at),
    KEY idx_decision_subject (subject_type, subject_id, created_at),
    KEY idx_decision_res (resource(191), action)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COMMENT='授权决策日志';

-- 临时权限申请（时限授权）
CREATE TABLE IF NOT EXISTS nxi_temp_permission (
    id                  BIGINT UNSIGNED NOT NULL AUTO_INCREMENT,
    tenant_id           BIGINT UNSIGNED NOT NULL,
    ticket_no           VARCHAR(64)     NOT NULL,
    applicant_id        BIGINT UNSIGNED NOT NULL,
    applicant_type      VARCHAR(16)     NOT NULL DEFAULT 'USER',
    subject_type        VARCHAR(16)     NOT NULL DEFAULT 'USER' COMMENT '授权给谁（可为他人代申请）',
    subject_id          BIGINT UNSIGNED NOT NULL,
    grant_type          VARCHAR(16)     NOT NULL DEFAULT 'ROLE' COMMENT 'ROLE/PERMISSION/RESOURCE',
    role_id             BIGINT UNSIGNED DEFAULT NULL,
    permission_id       BIGINT UNSIGNED DEFAULT NULL,
    resource            VARCHAR(255)    DEFAULT NULL,
    action              VARCHAR(64)     DEFAULT NULL,
    reason              VARCHAR(512)    NOT NULL,
    duration_minutes    INT             NOT NULL,
    effective_at        DATETIME        DEFAULT NULL,
    expire_at           DATETIME        DEFAULT NULL,
    status              VARCHAR(16)     NOT NULL DEFAULT 'PENDING'
        COMMENT 'PENDING/APPROVED/REJECTED/ACTIVE/EXPIRED/REVOKED/CANCELLED',
    approval_flow_id    BIGINT UNSIGNED DEFAULT NULL,
    risk_level          VARCHAR(16)     NOT NULL DEFAULT 'LOW',
    auto_approved       TINYINT         NOT NULL DEFAULT 0,
    notified_before     TINYINT         NOT NULL DEFAULT 0,
    revoked_at          DATETIME        DEFAULT NULL,
    revoke_reason       VARCHAR(255)    DEFAULT NULL,
    created_at          DATETIME        NOT NULL DEFAULT CURRENT_TIMESTAMP,
    updated_at          DATETIME        NOT NULL DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,
    deleted             TINYINT         NOT NULL DEFAULT 0,
    PRIMARY KEY (id),
    UNIQUE KEY uk_ticket_no (ticket_no),
    KEY idx_temp_status (status, expire_at),
    KEY idx_temp_subject (subject_type, subject_id)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COMMENT='临时权限申请';

-- 审批流定义
CREATE TABLE IF NOT EXISTS nxi_approval_flow (
    id                  BIGINT UNSIGNED NOT NULL AUTO_INCREMENT,
    tenant_id           BIGINT UNSIGNED NOT NULL,
    code                VARCHAR(64)     NOT NULL,
    name                VARCHAR(128)    NOT NULL,
    business_type       VARCHAR(32)     NOT NULL DEFAULT 'TEMP_PERMISSION' COMMENT 'TEMP_PERMISSION/ACCESS_REVIEW/ROLE_CHANGE',
    match_conditions    JSON            DEFAULT NULL COMMENT '命中该审批流的条件（风险等级/资源类型等）',
    steps               JSON            NOT NULL COMMENT '审批节点数组：审批人类型/角色/是否或签/超时策略',
    auto_approve_rules  JSON            DEFAULT NULL COMMENT '自动审批规则',
    timeout_minutes     INT             NOT NULL DEFAULT 1440,
    timeout_action      VARCHAR(16)     NOT NULL DEFAULT 'REJECT' COMMENT 'REJECT/ESCALATE/AUTO_APPROVE',
    notify_channels     VARCHAR(128)    DEFAULT 'INBOX,EMAIL',
    priority            INT             NOT NULL DEFAULT 100,
    status              VARCHAR(16)     NOT NULL DEFAULT 'ACTIVE',
    created_at          DATETIME        NOT NULL DEFAULT CURRENT_TIMESTAMP,
    updated_at          DATETIME        NOT NULL DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,
    deleted             TINYINT         NOT NULL DEFAULT 0,
    PRIMARY KEY (id),
    UNIQUE KEY uk_flow_code (tenant_id, code, (IF(deleted = 0, 0, NULL)))
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COMMENT='审批流定义';

-- 审批实例
CREATE TABLE IF NOT EXISTS nxi_approval_task (
    id                  BIGINT UNSIGNED NOT NULL AUTO_INCREMENT,
    tenant_id           BIGINT UNSIGNED NOT NULL,
    flow_id             BIGINT UNSIGNED DEFAULT NULL,
    business_type       VARCHAR(32)     NOT NULL,
    business_id         BIGINT UNSIGNED NOT NULL,
    business_no         VARCHAR(64)     DEFAULT NULL,
    applicant_id        BIGINT UNSIGNED NOT NULL,
    current_step        INT             NOT NULL DEFAULT 1,
    total_steps         INT             NOT NULL DEFAULT 1,
    approver_snapshot   JSON            DEFAULT NULL COMMENT '各步骤审批人快照',
    status              VARCHAR(16)     NOT NULL DEFAULT 'PENDING' COMMENT 'PENDING/APPROVED/REJECTED/TIMEOUT/CANCELLED',
    due_at              DATETIME        DEFAULT NULL,
    finished_at         DATETIME        DEFAULT NULL,
    created_at          DATETIME        NOT NULL DEFAULT CURRENT_TIMESTAMP,
    updated_at          DATETIME        NOT NULL DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,
    PRIMARY KEY (id),
    KEY idx_task_status (tenant_id, status, due_at),
    KEY idx_task_business (business_type, business_id)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COMMENT='审批实例';

-- 审批记录（每一步）
CREATE TABLE IF NOT EXISTS nxi_approval_record (
    id              BIGINT UNSIGNED NOT NULL AUTO_INCREMENT,
    tenant_id       BIGINT UNSIGNED NOT NULL,
    task_id         BIGINT UNSIGNED NOT NULL,
    step            INT             NOT NULL,
    approver_id     BIGINT UNSIGNED DEFAULT NULL,
    approver_name   VARCHAR(128)    DEFAULT NULL,
    action          VARCHAR(16)     NOT NULL COMMENT 'APPROVE/REJECT/TRANSFER/COMMENT/TIMEOUT/AUTO',
    comment         VARCHAR(512)    DEFAULT NULL,
    acted_at        DATETIME        NOT NULL DEFAULT CURRENT_TIMESTAMP,
    PRIMARY KEY (id),
    KEY idx_record_task (task_id, step)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COMMENT='审批记录';

-- 待办审批（审批人视角的索引表）
CREATE TABLE IF NOT EXISTS nxi_approval_todo (
    id              BIGINT UNSIGNED NOT NULL AUTO_INCREMENT,
    tenant_id       BIGINT UNSIGNED NOT NULL,
    task_id         BIGINT UNSIGNED NOT NULL,
    step            INT             NOT NULL,
    approver_id     BIGINT UNSIGNED NOT NULL,
    approve_mode    VARCHAR(16)     NOT NULL DEFAULT 'ANY' COMMENT 'ANY/ALL',
    status          VARCHAR(16)     NOT NULL DEFAULT 'PENDING' COMMENT 'PENDING/DONE/EXPIRED',
    due_at          DATETIME        DEFAULT NULL,
    created_at      DATETIME        NOT NULL DEFAULT CURRENT_TIMESTAMP,
    acted_at        DATETIME        DEFAULT NULL,
    PRIMARY KEY (id),
    UNIQUE KEY uk_todo (task_id, step, approver_id),
    KEY idx_todo_approver (approver_id, status)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COMMENT='审批待办';

-- 访问审查任务
CREATE TABLE IF NOT EXISTS nxi_access_review (
    id                  BIGINT UNSIGNED NOT NULL AUTO_INCREMENT,
    tenant_id           BIGINT UNSIGNED NOT NULL,
    code                VARCHAR(64)     NOT NULL,
    name                VARCHAR(128)    NOT NULL,
    scope_type          VARCHAR(16)     NOT NULL DEFAULT 'ORG' COMMENT 'ORG/ROLE/APP/TENANT',
    scope_ids           VARCHAR(512)    DEFAULT NULL,
    reviewer_strategy   VARCHAR(16)     NOT NULL DEFAULT 'ORG_LEADER' COMMENT 'ORG_LEADER/ROLE_OWNER/FIXED_USER/APP_OWNER',
    reviewer_ids        VARCHAR(512)    DEFAULT NULL,
    schedule_cron       VARCHAR(64)     DEFAULT NULL,
    duration_days       INT             NOT NULL DEFAULT 7,
    auto_revoke_on_timeout TINYINT      NOT NULL DEFAULT 0,
    status              VARCHAR(16)     NOT NULL DEFAULT 'DRAFT' COMMENT 'DRAFT/IN_PROGRESS/COMPLETED/CANCELLED',
    started_at          DATETIME        DEFAULT NULL,
    finished_at         DATETIME        DEFAULT NULL,
    total_items         INT             NOT NULL DEFAULT 0,
    reviewed_items      INT             NOT NULL DEFAULT 0,
    revoked_items       INT             NOT NULL DEFAULT 0,
    created_at          DATETIME        NOT NULL DEFAULT CURRENT_TIMESTAMP,
    updated_at          DATETIME        NOT NULL DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,
    created_by          VARCHAR(64)     DEFAULT NULL,
    deleted             TINYINT         NOT NULL DEFAULT 0,
    PRIMARY KEY (id),
    UNIQUE KEY uk_review_code (tenant_id, code, (IF(deleted = 0, 0, NULL)))
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COMMENT='访问审查任务';

CREATE TABLE IF NOT EXISTS nxi_access_review_item (
    id                  BIGINT UNSIGNED NOT NULL AUTO_INCREMENT,
    tenant_id           BIGINT UNSIGNED NOT NULL,
    review_id           BIGINT UNSIGNED NOT NULL,
    subject_type        VARCHAR(16)     NOT NULL,
    subject_id          BIGINT UNSIGNED NOT NULL,
    subject_name        VARCHAR(128)    DEFAULT NULL,
    grant_type          VARCHAR(16)     NOT NULL COMMENT 'ROLE/PERMISSION/APP',
    grant_id            BIGINT UNSIGNED DEFAULT NULL COMMENT '对应 nxi_subject_role / nxi_app_grant 主键',
    grant_name          VARCHAR(128)    DEFAULT NULL,
    reviewer_id         BIGINT UNSIGNED DEFAULT NULL,
    decision            VARCHAR(16)     NOT NULL DEFAULT 'PENDING' COMMENT 'PENDING/KEEP/REVOKE/MODIFY',
    comment             VARCHAR(512)    DEFAULT NULL,
    decided_at          DATETIME        DEFAULT NULL,
    applied             TINYINT         NOT NULL DEFAULT 0,
    created_at          DATETIME        NOT NULL DEFAULT CURRENT_TIMESTAMP,
    updated_at          DATETIME        NOT NULL DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,
    PRIMARY KEY (id),
    KEY idx_ari_review (review_id, decision),
    KEY idx_ari_reviewer (reviewer_id, decision)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COMMENT='访问审查明细';
