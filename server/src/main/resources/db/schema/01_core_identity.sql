-- =====================================================================
-- NexusIAM v1.0 - Schema 01: 核心身份存储与多租户
-- =====================================================================
--
-- 【软删除与唯一索引的写法，九个 schema 文件通用，不要"简化"回去】
--
-- 凡是业务列可被复用的 UNIQUE KEY，最后一个键部分都写成函数索引
--     UNIQUE KEY uk_xxx (tenant_id, code, (IF(deleted = 0, 0, NULL)))
-- 而不是朴素形式
--     UNIQUE KEY uk_xxx (tenant_id, code, deleted)          -- 错误，别这么写
--
-- 朴素形式为什么是坏的：MyBatis-Plus 的 @TableLogic 只把 deleted 在 0/1 之间翻转，
-- 所以「同一个自然键最多只能被软删除一次」。用户名、组织编码、角色编码、应用编码、
-- 上游身份 open_id 这些都是会复用的：员工离职删号 → 新人用同名入职 → 再次离职删号，
-- 第二次删除就会撞上第一条墓碑记录，报出与 DELETE 语义毫不相干的
-- "Duplicate entry '1-xxx-1'"，这条记录从此再也删不掉。
--
-- 函数形式为什么对：MySQL 的唯一索引只要有一个键部分为 NULL 就不参与唯一性比较，
-- 于是 deleted<>0 的墓碑行彼此不冲突、可以有任意多条；deleted=0 的在用行
-- 表达式恒为 0，唯一性照常强制（两条在用的同名记录仍然报 1062）。
-- 前导列没变，按 tenant_id / code 的查询仍使用索引，只是少用一个区分度极低的键部分。
--
-- 例外：nxi_delegation.uk_delegation_id 与 nxi_temp_permission.uk_ticket_no 等
-- 索引的是系统生成的随机标识（uniqueDelegationId() / newTicketNo()），天然不复用，
-- 因此保留朴素写法；审计与版本历史类表不做逻辑删除，也就没有 deleted 列。
--
-- 需要 MySQL 8.0.13+（函数索引）。本项目基线为 MySQL 8.4。

-- 租户
CREATE TABLE IF NOT EXISTS nxi_tenant (
    id              BIGINT UNSIGNED NOT NULL AUTO_INCREMENT,
    code            VARCHAR(64)     NOT NULL COMMENT '租户唯一编码，用于路径/域名识别',
    name            VARCHAR(128)    NOT NULL,
    display_name    VARCHAR(128)    DEFAULT NULL,
    -- 主体身份三件套：类型、证件类型、证件号码。三者要同时看才有意义——
    -- 只存一个「社会信用代码」列，境外与个人主体要么留空要么填假号，字段立刻失去可信度。
    -- 号码存归一后的原值（大写、无空白），展示格式化交给前端，库里不留两种写法。
    -- 不变式：号码为空时 credential_type 只能是 NONE（TenantService 写入前归一），
    -- 所以列默认值也是 NONE。一个 USCC 配空号码的行分不清是「还没登记」还是「登记了没填」。
    --
    -- 不加 industry 之类的自由文本属性：没有权威词表时它既筛不动也聚不动，
    -- 只会变成第二个 remark。「能存但不能用」的字段是负资产，要加就得连词表一起加。
    tenant_type     VARCHAR(24)     NOT NULL DEFAULT 'ENTERPRISE'
        COMMENT 'ENTERPRISE/GOVERNMENT/PUBLIC_INSTITUTION/SOCIAL_ORG/INDIVIDUAL/OTHER',
    credential_type VARCHAR(24)     NOT NULL DEFAULT 'NONE'
        COMMENT 'USCC(大陆统一社会信用代码,18位带校验位)/OVERSEAS(境外注册号码)/NONE(无登记号码)',
    social_credit_code VARCHAR(32)  DEFAULT NULL COMMENT '主体登记号码，按 credential_type 解释；空表示未登记',
    legal_name      VARCHAR(128)    DEFAULT NULL COMMENT '登记全称：营业执照/登记证书上的名称，与 name 可以不同',
    -- 信用代码与登记全称是工商登记上的公开信息，不属PII；它们的全部价值就在于能被精确比对，
    -- 加密之后唯一索引算不了、人工对账对不上，所以这两列不跟着下面那组联系方式走密文。
    -- contact_name 与邮箱/电话同一组，仍加密：它能直接定位到一个具体的人。
    status          VARCHAR(16)     NOT NULL DEFAULT 'ACTIVE' COMMENT 'ACTIVE/SUSPENDED/ARCHIVED',
    plan            VARCHAR(32)     NOT NULL DEFAULT 'STANDARD',
    default_locale  VARCHAR(16)     NOT NULL DEFAULT 'zh-CN',
    domain          VARCHAR(255)    DEFAULT NULL COMMENT '主域名，如 acme.nexusiam.local',
    contact_email   VARCHAR(128)    DEFAULT NULL,
    contact_phone   VARCHAR(32)     DEFAULT NULL,
    contact_name    VARCHAR(64)     DEFAULT NULL COMMENT '联系人姓名，与邮箱/电话构成可用的联系方式',
    is_default      TINYINT         NOT NULL DEFAULT 0,
    federation_enabled TINYINT      NOT NULL DEFAULT 0 COMMENT '是否允许跨租户联邦',
    -- 四类配额：0 一律表示不限（平台租户 tenant_id = 0 没有这一行，天然不受限）。
    max_users       INT             NOT NULL DEFAULT 0 COMMENT '用户数配额，0 表示不限',
    max_apps        INT             NOT NULL DEFAULT 0 COMMENT '应用数配额，0 表示不限',
    max_storage_bytes BIGINT        NOT NULL DEFAULT 0 COMMENT '存储量配额（字节），0 表示不限',
    max_api_rpm     INT             NOT NULL DEFAULT 0 COMMENT '接口速率配额（每分钟请求数），0 表示不限',
    expire_at       DATETIME        DEFAULT NULL,
    remark          VARCHAR(512)    DEFAULT NULL,
    created_at      DATETIME        NOT NULL DEFAULT CURRENT_TIMESTAMP,
    updated_at      DATETIME        NOT NULL DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,
    created_by      VARCHAR(64)     DEFAULT NULL,
    updated_by      VARCHAR(64)     DEFAULT NULL,
    deleted         TINYINT         NOT NULL DEFAULT 0,
    PRIMARY KEY (id),
    UNIQUE KEY uk_tenant_code (code, (IF(deleted = 0, 0, NULL))),
    -- 信用代码用函数唯一键，而不是「普通索引 + 应用层查重」：裸 selectCount 查重没有事务也没有锁，
    -- 两个并发提交可以同时通过，把重复号码双双写进去。数据库这层是唯一站得住的兜底。
    -- 可空值不参与约束（NULL 在 MySQL 唯一索引里互不相同），没登记号码的租户照常建。
    UNIQUE KEY uk_tenant_credit (social_credit_code, (IF(deleted = 0, 0, NULL))),
    KEY idx_tenant_domain (domain)
    -- 刻意不给 tenant_type 建索引：租户表是平台级的配置表，量级在百行以内，
    -- 控制台的类型筛选走全表扫描比走索引还快，加一个键只会让每次写入多维护一份统计。
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COMMENT='租户';

-- 跨租户联邦授权（B2B 协作）
CREATE TABLE IF NOT EXISTS nxi_tenant_federation (
    id                  BIGINT UNSIGNED NOT NULL AUTO_INCREMENT,
    home_tenant_id      BIGINT UNSIGNED NOT NULL COMMENT '用户所属租户',
    guest_tenant_id     BIGINT UNSIGNED NOT NULL COMMENT '被访问租户',
    allowed_app_ids     VARCHAR(1024)   DEFAULT NULL COMMENT '允许访问的应用ID，逗号分隔，空表示全部',
    allowed_role_codes  VARCHAR(512)    DEFAULT NULL COMMENT '受限身份可携带的角色',
    session_ttl_seconds INT             NOT NULL DEFAULT 3600,
    status              VARCHAR(16)     NOT NULL DEFAULT 'ACTIVE',
    created_at          DATETIME        NOT NULL DEFAULT CURRENT_TIMESTAMP,
    updated_at          DATETIME        NOT NULL DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,
    deleted             TINYINT         NOT NULL DEFAULT 0,
    PRIMARY KEY (id),
    UNIQUE KEY uk_federation (home_tenant_id, guest_tenant_id, (IF(deleted = 0, 0, NULL)))
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COMMENT='跨租户联邦授权';

-- 组织架构（租户 → 组织 → 部门/团队，统一树形表）
CREATE TABLE IF NOT EXISTS nxi_org (
    id              BIGINT UNSIGNED NOT NULL AUTO_INCREMENT,
    tenant_id       BIGINT UNSIGNED NOT NULL,
    parent_id       BIGINT UNSIGNED NOT NULL DEFAULT 0,
    code            VARCHAR(64)     NOT NULL,
    name            VARCHAR(128)    NOT NULL,
    type            VARCHAR(16)     NOT NULL DEFAULT 'DEPARTMENT' COMMENT 'COMPANY/DIVISION/DEPARTMENT/TEAM',
    path            VARCHAR(512)    NOT NULL DEFAULT '' COMMENT '物化路径 /1/4/9/',
    level           INT             NOT NULL DEFAULT 1,
    sort_no         INT             NOT NULL DEFAULT 0,
    leader_user_id  BIGINT UNSIGNED DEFAULT NULL,
    phone           VARCHAR(32)     DEFAULT NULL,
    email           VARCHAR(128)    DEFAULT NULL,
    status          VARCHAR(16)     NOT NULL DEFAULT 'ACTIVE',
    external_id     VARCHAR(128)    DEFAULT NULL COMMENT '上游身份源中的ID',
    id_source_id    BIGINT UNSIGNED DEFAULT NULL,
    extra           JSON            DEFAULT NULL,
    created_at      DATETIME        NOT NULL DEFAULT CURRENT_TIMESTAMP,
    updated_at      DATETIME        NOT NULL DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,
    created_by      VARCHAR(64)     DEFAULT NULL,
    updated_by      VARCHAR(64)     DEFAULT NULL,
    deleted         TINYINT         NOT NULL DEFAULT 0,
    PRIMARY KEY (id),
    UNIQUE KEY uk_org_code (tenant_id, code, (IF(deleted = 0, 0, NULL))),
    KEY idx_org_parent (tenant_id, parent_id),
    KEY idx_org_path (path),
    KEY idx_org_external (id_source_id, external_id)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COMMENT='组织/部门树';

-- 用户自定义扩展字段 Schema
CREATE TABLE IF NOT EXISTS nxi_user_attr_schema (
    id              BIGINT UNSIGNED NOT NULL AUTO_INCREMENT,
    tenant_id       BIGINT UNSIGNED NOT NULL,
    field_key       VARCHAR(64)     NOT NULL,
    field_label     VARCHAR(128)    NOT NULL,
    field_type      VARCHAR(16)     NOT NULL DEFAULT 'STRING' COMMENT 'STRING/NUMBER/BOOLEAN/DATE/ENUM/JSON',
    enum_options    JSON            DEFAULT NULL,
    required        TINYINT         NOT NULL DEFAULT 0,
    unique_field    TINYINT         NOT NULL DEFAULT 0,
    masked          TINYINT         NOT NULL DEFAULT 0 COMMENT '是否脱敏展示',
    editable_by_user TINYINT        NOT NULL DEFAULT 1,
    show_in_profile TINYINT         NOT NULL DEFAULT 1,
    show_on_register TINYINT        NOT NULL DEFAULT 0,
    sort_no         INT             NOT NULL DEFAULT 0,
    validation_regex VARCHAR(512)   DEFAULT NULL,
    status          VARCHAR(16)     NOT NULL DEFAULT 'ACTIVE',
    created_at      DATETIME        NOT NULL DEFAULT CURRENT_TIMESTAMP,
    updated_at      DATETIME        NOT NULL DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,
    deleted         TINYINT         NOT NULL DEFAULT 0,
    PRIMARY KEY (id),
    UNIQUE KEY uk_attr_schema (tenant_id, field_key, (IF(deleted = 0, 0, NULL)))
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COMMENT='用户扩展字段定义';

-- 用户
CREATE TABLE IF NOT EXISTS nxi_user (
    id                  BIGINT UNSIGNED NOT NULL AUTO_INCREMENT,
    uuid                VARCHAR(32)     NOT NULL COMMENT '对外主体标识，系统生成、不可复用、不随改名变化',
    tenant_id           BIGINT UNSIGNED NOT NULL,
    username            VARCHAR(64)     NOT NULL,
    email               VARCHAR(128)    DEFAULT NULL,
    email_verified      TINYINT         NOT NULL DEFAULT 0,
    mobile              VARCHAR(32)     DEFAULT NULL,
    mobile_verified     TINYINT         NOT NULL DEFAULT 0,
    mobile_country_code VARCHAR(8)      NOT NULL DEFAULT '+86',
    nickname            VARCHAR(64)     DEFAULT NULL,
    display_name        VARCHAR(128)    DEFAULT NULL,
    real_name           VARCHAR(64)     DEFAULT NULL,
    avatar              VARCHAR(512)    DEFAULT NULL,
    gender              VARCHAR(16)     DEFAULT NULL,
    birth_date          DATE            DEFAULT NULL,
    locale              VARCHAR(16)     NOT NULL DEFAULT 'zh-CN',
    timezone            VARCHAR(64)     DEFAULT 'Asia/Shanghai',
    employee_no         VARCHAR(64)     DEFAULT NULL,
    job_title           VARCHAR(128)    DEFAULT NULL,
    hire_date           DATE            DEFAULT NULL,
    leave_date          DATE            DEFAULT NULL,
    primary_org_id      BIGINT UNSIGNED DEFAULT NULL,
    status              VARCHAR(32)     NOT NULL DEFAULT 'PENDING_ACTIVATION'
        COMMENT 'PENDING_ACTIVATION/ACTIVE/SUSPENDED/OFFBOARDED/LOCKED',
    user_type           VARCHAR(16)     NOT NULL DEFAULT 'EMPLOYEE' COMMENT 'EMPLOYEE/CONTRACTOR/SERVICE/GUEST',
    is_platform_admin   TINYINT         NOT NULL DEFAULT 0,
    password_changed_at DATETIME        DEFAULT NULL,
    password_expired_at DATETIME        DEFAULT NULL,
    must_change_password TINYINT        NOT NULL DEFAULT 0,
    failed_login_count  INT             NOT NULL DEFAULT 0,
    locked_until        DATETIME        DEFAULT NULL,
    last_login_at       DATETIME        DEFAULT NULL,
    last_login_ip       VARCHAR(64)     DEFAULT NULL,
    mfa_enabled         TINYINT         NOT NULL DEFAULT 0,
    mfa_enrolled_factors VARCHAR(255)   DEFAULT NULL COMMENT 'TOTP,WEBAUTHN,...',
    external_id         VARCHAR(128)    DEFAULT NULL,
    id_source_id        BIGINT UNSIGNED DEFAULT NULL,
    attributes          JSON            DEFAULT NULL COMMENT '扩展属性键值',
    extra               JSON            DEFAULT NULL,
    remark              VARCHAR(512)    DEFAULT NULL,
    created_at          DATETIME        NOT NULL DEFAULT CURRENT_TIMESTAMP,
    updated_at          DATETIME        NOT NULL DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,
    created_by          VARCHAR(64)     DEFAULT NULL,
    updated_by          VARCHAR(64)     DEFAULT NULL,
    deleted             TINYINT         NOT NULL DEFAULT 0,
    PRIMARY KEY (id),
    UNIQUE KEY uk_user_username (tenant_id, username, (IF(deleted = 0, 0, NULL))),
    -- 朴素写法，不带 (IF(deleted = 0, 0, NULL))：uuid 是系统生成的随机标识，天然不复用，
    -- 属于本文件开头记下的那条例外（与 nxi_delegation.uk_delegation_id 同构）。
    -- 写成函数索引反而会让「软删一个用户后 uuid 被重新分配给另一个人」成为可能，
    -- 而那正是 uuid 存在的意义要排除的事：接入方按 sub 建立的账号关联会静默指向别人。
    UNIQUE KEY uk_user_uuid (uuid),
    KEY idx_user_email (tenant_id, email),
    KEY idx_user_mobile (tenant_id, mobile),
    KEY idx_user_org (tenant_id, primary_org_id),
    KEY idx_user_status (tenant_id, status),
    KEY idx_user_external (id_source_id, external_id)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COMMENT='用户';

-- 用户凭证（密码等，支持国密与多种算法）
CREATE TABLE IF NOT EXISTS nxi_credential (
    id              BIGINT UNSIGNED NOT NULL AUTO_INCREMENT,
    tenant_id       BIGINT UNSIGNED NOT NULL,
    user_id         BIGINT UNSIGNED NOT NULL,
    type            VARCHAR(32)     NOT NULL DEFAULT 'PASSWORD' COMMENT 'PASSWORD/SM3_PASSWORD/CERTIFICATE',
    algorithm       VARCHAR(64)     NOT NULL DEFAULT 'bcrypt',
    secret          VARCHAR(512)    NOT NULL,
    salt            VARCHAR(128)    DEFAULT NULL,
    status          VARCHAR(16)     NOT NULL DEFAULT 'ACTIVE',
    primary_flag    TINYINT         NOT NULL DEFAULT 1,
    expires_at      DATETIME        DEFAULT NULL,
    created_at      DATETIME        NOT NULL DEFAULT CURRENT_TIMESTAMP,
    updated_at      DATETIME        NOT NULL DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,
    deleted         TINYINT         NOT NULL DEFAULT 0,
    PRIMARY KEY (id),
    UNIQUE KEY uk_credential (user_id, type, primary_flag, (IF(deleted = 0, 0, NULL)))
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COMMENT='用户凭证';

-- 密码历史（防复用）
CREATE TABLE IF NOT EXISTS nxi_password_history (
    id              BIGINT UNSIGNED NOT NULL AUTO_INCREMENT,
    tenant_id       BIGINT UNSIGNED NOT NULL,
    user_id         BIGINT UNSIGNED NOT NULL,
    algorithm       VARCHAR(64)     NOT NULL DEFAULT 'bcrypt',
    secret          VARCHAR(512)    NOT NULL,
    created_at      DATETIME        NOT NULL DEFAULT CURRENT_TIMESTAMP,
    PRIMARY KEY (id),
    KEY idx_pwd_hist_user (user_id, created_at)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COMMENT='密码历史';

-- 密码策略
CREATE TABLE IF NOT EXISTS nxi_password_policy (
    id                      BIGINT UNSIGNED NOT NULL AUTO_INCREMENT,
    tenant_id               BIGINT UNSIGNED NOT NULL,
    name                    VARCHAR(64)     NOT NULL,
    min_length              INT             NOT NULL DEFAULT 8,
    max_length              INT             NOT NULL DEFAULT 64,
    require_uppercase       TINYINT         NOT NULL DEFAULT 1,
    require_lowercase       TINYINT         NOT NULL DEFAULT 1,
    require_digit           TINYINT         NOT NULL DEFAULT 1,
    require_special         TINYINT         NOT NULL DEFAULT 1,
    disallow_username       TINYINT         NOT NULL DEFAULT 1,
    history_count           INT             NOT NULL DEFAULT 5 COMMENT '禁止复用最近N个密码',
    expire_days             INT             NOT NULL DEFAULT 0 COMMENT '0 表示永不过期',
    warn_before_days        INT             NOT NULL DEFAULT 7,
    max_failed_attempts     INT             NOT NULL DEFAULT 5,
    lock_duration_minutes   INT             NOT NULL DEFAULT 30,
    breach_check_enabled    TINYINT         NOT NULL DEFAULT 0 COMMENT '弱密码/泄露密码库校验',
    custom_regex            VARCHAR(512)    DEFAULT NULL,
    is_default              TINYINT         NOT NULL DEFAULT 0,
    status                  VARCHAR(16)     NOT NULL DEFAULT 'ACTIVE',
    created_at              DATETIME        NOT NULL DEFAULT CURRENT_TIMESTAMP,
    updated_at              DATETIME        NOT NULL DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,
    deleted                 TINYINT         NOT NULL DEFAULT 0,
    PRIMARY KEY (id),
    UNIQUE KEY uk_pwd_policy (tenant_id, name, (IF(deleted = 0, 0, NULL)))
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COMMENT='密码策略';

-- 用户组
CREATE TABLE IF NOT EXISTS nxi_user_group (
    id              BIGINT UNSIGNED NOT NULL AUTO_INCREMENT,
    tenant_id       BIGINT UNSIGNED NOT NULL,
    code            VARCHAR(64)     NOT NULL,
    name            VARCHAR(128)    NOT NULL,
    description     VARCHAR(512)    DEFAULT NULL,
    type            VARCHAR(16)     NOT NULL DEFAULT 'STATIC' COMMENT 'STATIC/DYNAMIC',
    rule_expression TEXT            DEFAULT NULL COMMENT '动态组规则，PBAC 表达式',
    rule_json       JSON            DEFAULT NULL COMMENT '动态组规则（结构化）',
    refresh_interval_minutes INT    NOT NULL DEFAULT 60,
    last_sync_at    DATETIME        DEFAULT NULL,
    member_count    INT             NOT NULL DEFAULT 0,
    status          VARCHAR(16)     NOT NULL DEFAULT 'ACTIVE',
    created_at      DATETIME        NOT NULL DEFAULT CURRENT_TIMESTAMP,
    updated_at      DATETIME        NOT NULL DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,
    created_by      VARCHAR(64)     DEFAULT NULL,
    deleted         TINYINT         NOT NULL DEFAULT 0,
    PRIMARY KEY (id),
    UNIQUE KEY uk_group_code (tenant_id, code, (IF(deleted = 0, 0, NULL)))
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COMMENT='用户组（静态/动态）';

-- 用户组成员
CREATE TABLE IF NOT EXISTS nxi_group_member (
    id              BIGINT UNSIGNED NOT NULL AUTO_INCREMENT,
    tenant_id       BIGINT UNSIGNED NOT NULL,
    group_id        BIGINT UNSIGNED NOT NULL,
    user_id         BIGINT UNSIGNED NOT NULL,
    source          VARCHAR(16)     NOT NULL DEFAULT 'MANUAL' COMMENT 'MANUAL/RULE/SYNC',
    expire_at       DATETIME        DEFAULT NULL,
    created_at      DATETIME        NOT NULL DEFAULT CURRENT_TIMESTAMP,
    PRIMARY KEY (id),
    UNIQUE KEY uk_group_member (group_id, user_id),
    KEY idx_member_user (user_id)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COMMENT='用户组成员';

-- 用户-组织关系（支持兼职多部门）
CREATE TABLE IF NOT EXISTS nxi_user_org (
    id              BIGINT UNSIGNED NOT NULL AUTO_INCREMENT,
    tenant_id       BIGINT UNSIGNED NOT NULL,
    user_id         BIGINT UNSIGNED NOT NULL,
    org_id          BIGINT UNSIGNED NOT NULL,
    primary_flag    TINYINT         NOT NULL DEFAULT 0,
    -- 归属的来源分域。没有这一列就无法知道一条归属是谁写的，而登录链路的 FOLLOW 模式要
    -- 「撤销本次没解析到的归属」，不认识来源就会删掉同步链路刚建立的权威归属。
    -- 默认 MANUAL：存量行与控制台手工建的行都归到人工维护，自动逻辑一律不碰它们。
    origin          VARCHAR(32)     NOT NULL DEFAULT 'MANUAL'
        COMMENT '归属来源：MANUAL 手工维护 / SYNC:{idSourceId} 身份源同步 / FEDERATION:{idpId} 上游登录',
    job_title       VARCHAR(128)    DEFAULT NULL,
    sort_no         INT             NOT NULL DEFAULT 0,
    created_at      DATETIME        NOT NULL DEFAULT CURRENT_TIMESTAMP,
    PRIMARY KEY (id),
    UNIQUE KEY uk_user_org (user_id, org_id),
    KEY idx_uo_org (org_id),
    KEY idx_uo_origin (user_id, origin)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COMMENT='用户与组织关系';

-- 身份源
CREATE TABLE IF NOT EXISTS nxi_id_source (
    id                  BIGINT UNSIGNED NOT NULL AUTO_INCREMENT,
    tenant_id           BIGINT UNSIGNED NOT NULL,
    code                VARCHAR(64)     NOT NULL,
    name                VARCHAR(128)    NOT NULL,
    type                VARCHAR(32)     NOT NULL
        COMMENT 'LDAP/AD/DINGTALK/FEISHU/WECOM/SCIM/CSV/DATABASE',
    direction           VARCHAR(16)     NOT NULL DEFAULT 'INBOUND' COMMENT 'INBOUND/OUTBOUND/BIDIRECTIONAL',
    -- 同步数据类型的分类开关。逗号分隔，取值与 nxi_sync_log.object_type 同一词表。
    -- 刻意允许 NULL 且 NULL 表示「不按分类过滤」：本列新增前建的身份源没有任何一种方式表达
    -- 「我只同步组织」，把 NULL 解释成「全不跑」会让所有存量身份源升级后静默停摆。
    data_types          VARCHAR(64)     DEFAULT NULL
        COMMENT 'USER/ORG/USER_ORG/ROLE/PERMISSION/ROLE_PERMISSION 逗号分隔；NULL=按连接器能力全部同步',
    config              JSON            NOT NULL COMMENT '连接配置（密码字段加密存储）',
    field_mapping       JSON            DEFAULT NULL COMMENT '源字段 -> IAM 字段映射',
    sync_mode           VARCHAR(16)     NOT NULL DEFAULT 'FULL' COMMENT 'FULL/INCREMENTAL/REALTIME',
    conflict_strategy   VARCHAR(24)     NOT NULL DEFAULT 'SOURCE_WINS'
        COMMENT 'SOURCE_WINS/IAM_WINS/FIELD_MERGE',
    merge_fields        JSON            DEFAULT NULL COMMENT 'FIELD_MERGE 模式下的字段级规则',
    cron_expression     VARCHAR(64)     DEFAULT NULL,
    auto_create_user    TINYINT         NOT NULL DEFAULT 1,
    auto_disable_user   TINYINT         NOT NULL DEFAULT 1,
    auto_delete_user    TINYINT         NOT NULL DEFAULT 0,
    target_org_id       BIGINT UNSIGNED DEFAULT NULL COMMENT '同步落地的根组织',
    target_app_id       BIGINT UNSIGNED DEFAULT NULL COMMENT '角色/权限点同步落地的应用，空表示平台级(app_id=0)',
    reverse_push_enabled TINYINT        NOT NULL DEFAULT 0 COMMENT '反向推送到下游系统',
    reverse_push_config JSON            DEFAULT NULL,
    webhook_secret      VARCHAR(128)    DEFAULT NULL COMMENT '实时回调验签密钥',
    last_sync_at        DATETIME        DEFAULT NULL,
    last_sync_status    VARCHAR(16)     DEFAULT NULL,
    status              VARCHAR(16)     NOT NULL DEFAULT 'ACTIVE',
    created_at          DATETIME        NOT NULL DEFAULT CURRENT_TIMESTAMP,
    updated_at          DATETIME        NOT NULL DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,
    created_by          VARCHAR(64)     DEFAULT NULL,
    deleted             TINYINT         NOT NULL DEFAULT 0,
    PRIMARY KEY (id),
    UNIQUE KEY uk_idsource_code (tenant_id, code, (IF(deleted = 0, 0, NULL)))
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COMMENT='身份源';

-- 同步任务
CREATE TABLE IF NOT EXISTS nxi_sync_job (
    id                  BIGINT UNSIGNED NOT NULL AUTO_INCREMENT,
    tenant_id           BIGINT UNSIGNED NOT NULL,
    id_source_id        BIGINT UNSIGNED NOT NULL,
    direction           VARCHAR(16)     NOT NULL DEFAULT 'INBOUND',
    mode                VARCHAR(16)     NOT NULL DEFAULT 'FULL',
    trigger_type        VARCHAR(16)     NOT NULL DEFAULT 'MANUAL' COMMENT 'MANUAL/SCHEDULE/WEBHOOK',
    status              VARCHAR(16)     NOT NULL DEFAULT 'RUNNING' COMMENT 'RUNNING/SUCCESS/PARTIAL/FAILED/CANCELLED',
    total_count         INT             NOT NULL DEFAULT 0,
    created_count       INT             NOT NULL DEFAULT 0,
    updated_count       INT             NOT NULL DEFAULT 0,
    disabled_count      INT             NOT NULL DEFAULT 0,
    deleted_count       INT             NOT NULL DEFAULT 0,
    skipped_count       INT             NOT NULL DEFAULT 0,
    failed_count        INT             NOT NULL DEFAULT 0,
    started_at          DATETIME        NOT NULL DEFAULT CURRENT_TIMESTAMP,
    finished_at         DATETIME        DEFAULT NULL,
    duration_ms         BIGINT          DEFAULT NULL,
    error_message       TEXT            DEFAULT NULL,
    triggered_by        VARCHAR(64)     DEFAULT NULL,
    PRIMARY KEY (id),
    KEY idx_sync_job_source (id_source_id, started_at)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COMMENT='同步任务';

-- 同步明细审计（可追溯"某个用户为什么被删除/禁用"）
CREATE TABLE IF NOT EXISTS nxi_sync_log (
    id              BIGINT UNSIGNED NOT NULL AUTO_INCREMENT,
    tenant_id       BIGINT UNSIGNED NOT NULL,
    sync_job_id     BIGINT UNSIGNED NOT NULL,
    id_source_id    BIGINT UNSIGNED NOT NULL,
    action          VARCHAR(16)     NOT NULL COMMENT 'CREATE/UPDATE/DISABLE/DELETE/SKIP/FAIL',
    object_type     VARCHAR(16)     NOT NULL DEFAULT 'USER' COMMENT 'USER/ORG/USER_ORG/ROLE/PERMISSION/ROLE_PERMISSION',
    object_id       BIGINT UNSIGNED DEFAULT NULL,
    external_id     VARCHAR(128)    DEFAULT NULL,
    object_name     VARCHAR(255)    DEFAULT NULL,
    reason          VARCHAR(512)    DEFAULT NULL,
    diff            JSON            DEFAULT NULL COMMENT '字段级变更前后值',
    created_at      DATETIME        NOT NULL DEFAULT CURRENT_TIMESTAMP,
    PRIMARY KEY (id),
    KEY idx_sync_log_job (sync_job_id),
    KEY idx_sync_log_object (object_type, object_id)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COMMENT='同步明细审计';

-- 身份同步出站推送的投递台账。
--
-- 与上面的 nxi_sync_log 分工不同：明细是审计（这一行当时发生了什么），台账是队列（还欠哪一行没推成）。
-- 只有明细时，一次下游抖动之后没有任何路径会把那一行再推一次——作业以 PARTIAL 收尾，
-- 管理员只能靠肉眼比对失败明细再手工触发一轮全量。
--
-- 口径与 nxi_app_provisioning_delivery 一致：重试在**同一行**上累加 attempts，不另插新行。
-- 推送的语义是「这个对象在外部系统里应该是什么样」，反复尝试收敛到同一个结果，
-- 每次尝试一行会让同一个人的同一次变更在台账里出现 5 行。
--
-- request_body 是**入队那一刻**的载荷快照（OutboundUser / OutboundObject 的 JSON）。
-- 重试必须可复现同一份载荷：装配要读用户、组织、绑定与字段映射，其中任何一项在两次尝试之间
-- 被改动或删除，重推出来的就是另一份内容；顺带让台账能回答「当时到底发了什么」。
--
-- object_id 只有 USER 有值（nxi_user.id），其余五类与 nxi_sync_log 同口径记 NULL，
-- 靠 external_id / object_name 定位。response_status 恒为 NULL：同步 SPI 只回失败原因文本，
-- 没有 HTTP 状态码可填。
CREATE TABLE IF NOT EXISTS nxi_sync_push_delivery (
    id              BIGINT UNSIGNED NOT NULL AUTO_INCREMENT,
    tenant_id       BIGINT UNSIGNED NOT NULL,
    id_source_id    BIGINT UNSIGNED NOT NULL,
    object_type     VARCHAR(16)     NOT NULL DEFAULT 'USER' COMMENT 'USER/ORG/USER_ORG/ROLE/PERMISSION/ROLE_PERMISSION',
    object_id       BIGINT UNSIGNED DEFAULT NULL COMMENT '仅 USER 有值，其余五类为 NULL',
    external_id     VARCHAR(128)    DEFAULT NULL COMMENT '入队时快照：对端主键，冗余便于人工比对',
    object_name     VARCHAR(255)    DEFAULT NULL COMMENT '入队时快照：对象被删后台账仍要可读',
    request_body    MEDIUMTEXT      DEFAULT NULL COMMENT '载荷快照，重推时反序列化回 OutboundUser/OutboundObject',
    status          VARCHAR(16)     NOT NULL DEFAULT 'PENDING'
        COMMENT 'PENDING/SUCCESS/FAILED/DEAD/SKIPPED',
    attempts        INT             NOT NULL DEFAULT 0,
    response_status INT             DEFAULT NULL COMMENT '同步 SPI 无状态码，恒为 NULL',
    error_message   VARCHAR(1000)   DEFAULT NULL,
    duration_ms     INT             NOT NULL DEFAULT 0,
    next_retry_at   DATETIME        DEFAULT NULL COMMENT '非空且已到期即可被扫描；调度器据此挑选',
    -- 认领租约。用「清空 next_retry_at」当认领标记的代价是进程在出站途中被杀那一行就永远丢了；
    -- 这里多一列，认领后到期自动可再认领，崩溃能自愈。
    locked_until    DATETIME        DEFAULT NULL,
    created_at      DATETIME        NOT NULL DEFAULT CURRENT_TIMESTAMP,
    PRIMARY KEY (id),
    KEY idx_sync_push_scan (status, next_retry_at),
    KEY idx_sync_push_source (tenant_id, id_source_id, id)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COMMENT='身份同步出站推送投递台账';

-- 用户外部身份绑定（社交登录 / 上游 IdP / 身份源）
--
-- provider_id 是一个多态列：同步链路把它指向 nxi_id_source，联邦链路把它指向 nxi_upstream_idp。
-- 两张表各自 AUTO_INCREMENT，数值空间完全重叠，因此光看 provider_id 无法判断这行绑定是谁写的，
-- 而钉钉/飞书/企微三个 provider_type 取值在两侧词表里是共用的。没有 provider_kind 这一列时，
-- 「按 (provider_type, provider_id, open_id) 命中一条绑定」这件事在两套系统之间是含糊的：
-- 一轮全量同步会把同租户里那条数值撞上 id 的联邦绑定读成自己的，按 auto_disable_user
-- （出厂默认为 1）把人停用甚至软删，并 removeLink 掉他的上游登录方式；反过来，联邦登录
-- 也会把一个不认识的上游身份匹配到同步建的那行上，直接登进同步出来的账号。
-- 所以这一列必须 NOT NULL 且进唯一键：默认值会把同步行错标成联邦行，而错标的列比没有列更危险。
CREATE TABLE IF NOT EXISTS nxi_user_link (
    id                  BIGINT UNSIGNED NOT NULL AUTO_INCREMENT,
    tenant_id           BIGINT UNSIGNED NOT NULL,
    user_id             BIGINT UNSIGNED NOT NULL,
    provider_type       VARCHAR(32)     NOT NULL
        COMMENT 'LDAP/DINGTALK/FEISHU/WECOM/GOOGLE/ENTRA/GITHUB/WECHAT/QQ/WEIBO/SCIM/OIDC/SAML；
                 纯展示语义，判别归属看 provider_kind',
    provider_kind       VARCHAR(16)     NOT NULL
        COMMENT 'provider_id 属于哪张表：ID_SOURCE 身份源（同步器）/ UPSTREAM_IDP 上游身份提供方',
    provider_id         BIGINT UNSIGNED DEFAULT NULL COMMENT '按 provider_kind 指向 nxi_id_source 或 nxi_upstream_idp',
    open_id             VARCHAR(255)    NOT NULL,
    union_id            VARCHAR(255)    DEFAULT NULL,
    display_name        VARCHAR(128)    DEFAULT NULL,
    email               VARCHAR(128)    DEFAULT NULL,
    avatar              VARCHAR(512)    DEFAULT NULL,
    raw_profile         JSON            DEFAULT NULL,
    bind_mode           VARCHAR(16)     NOT NULL DEFAULT 'AUTO' COMMENT 'AUTO/MANUAL/ADMIN',
    status              VARCHAR(16)     NOT NULL DEFAULT 'ACTIVE',
    last_login_at       DATETIME        DEFAULT NULL,
    created_at          DATETIME        NOT NULL DEFAULT CURRENT_TIMESTAMP,
    updated_at          DATETIME        NOT NULL DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,
    deleted             TINYINT         NOT NULL DEFAULT 0,
    PRIMARY KEY (id),
    -- 键里必须带 tenant_id：open_id 是上游断言的外部标识，业务上天然可跨租户复用（同一家
    -- Google Workspace 给两个租户回的 sub 就是同一个字符串），少一个维度就让 B 租户的用户
    -- 永远插不进这行绑定。provider_type 不再进键：(tenant_id, provider_kind, provider_id)
    -- 已经定位到唯一的那个来源方，它的 type 是这一个值，留在键里只会挡住改类型。
    UNIQUE KEY uk_user_link (tenant_id, provider_kind, provider_id, open_id, (IF(deleted = 0, 0, NULL))),
    KEY idx_link_user (user_id)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COMMENT='用户外部身份绑定';

-- 注册邀请码。与 nxi_one_time_token 刻意分开：那张表把令牌哈希后存、用完即焚、7 天后硬删，
-- 因为它是「证明你是这个人」的一次性凭据；邀请码是「允许你注册」的授权，必须能反复展示、
-- 分享、查用量、按次数配额，所以明文存、软删、留台账。两者的消费机制相同（原子条件更新）。
CREATE TABLE IF NOT EXISTS nxi_invitation (
    id                BIGINT UNSIGNED NOT NULL AUTO_INCREMENT,
    tenant_id         BIGINT UNSIGNED NOT NULL,
    code              VARCHAR(64)     NOT NULL COMMENT '邀请码明文，随机生成；注册时按 (tenant_id, code) 查',
    name              VARCHAR(128)    NOT NULL COMMENT '用途备注名，如「2026 春招」「合作伙伴接入」',
    quota             INT             NOT NULL DEFAULT 1 COMMENT '可用次数；0 = 不限次数',
    used_count        INT             NOT NULL DEFAULT 0,
    -- 落地组织与默认角色：与上游 IdP 的 target_org_id / default_roles 同一语义。
    -- 邀请码是管理员发出的，所以这两项由管理员决定，而不是由注册者自填（自填就能把自己挂进任意组织）。
    default_org_id    BIGINT UNSIGNED DEFAULT NULL,
    default_roles     VARCHAR(512)    DEFAULT NULL COMMENT '角色编码，逗号分隔',
    user_type         VARCHAR(32)     DEFAULT NULL COMMENT 'EMPLOYEE/CONTRACTOR/SERVICE/GUEST；NULL = 用注册流程默认值',
    expire_at         DATETIME        DEFAULT NULL COMMENT 'NULL = 不过期',
    status            VARCHAR(16)     NOT NULL DEFAULT 'ACTIVE' COMMENT 'ACTIVE/DISABLED',
    remark            VARCHAR(512)    DEFAULT NULL,
    created_at        DATETIME        NOT NULL DEFAULT CURRENT_TIMESTAMP,
    updated_at        DATETIME        NOT NULL DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,
    created_by        VARCHAR(64)     DEFAULT NULL,
    deleted           TINYINT         NOT NULL DEFAULT 0,
    PRIMARY KEY (id),
    UNIQUE KEY uk_invitation_code (tenant_id, code, (IF(deleted = 0, 0, NULL))),
    KEY idx_invitation_status (tenant_id, status)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COMMENT='注册邀请码';
